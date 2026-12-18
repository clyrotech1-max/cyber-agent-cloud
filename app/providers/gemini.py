"""Gemini provider abstraction. No hardcoded success: a failed call raises.

v0.7.2: generate_stream() via :streamGenerateContent?alt=sse for fast
chat, so the reply starts appearing in ~1s instead of after the full
~4s call. v0.7.1 latency: one shared httpx.AsyncClient (connection reuse instead of a
fresh client + TLS handshake per call), generationConfig output caps, and
per-model thinking levels so flash-lite answers without long thinking.
No temperature: deprecated/ignored on these models."""
import httpx, json
# REST loop models only. gemini-3.8-live is NOT here on purpose: Google returns
# HTTP 400 "only supports real-time bidirectional streaming via WebSocket
# (bidiGenerateContent)" - it can never answer a REST generateContent call.
# DEFAULT is gemini-3.5-flash-lite (live-verified, high free allowance).
# Fallback order matters for latency: default first, then the stronger
# flash; unverified/retired names only as last resorts (404/429 fall
# through immediately, no retry sleep).
MODELS = ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-3.8-flash-lite", "gemini-3-flash-preview"]
# Thinking level per model family; unknown models get no thinkingConfig.
_THINKING = {
    "gemini-3.5-flash-lite": "minimal",
    "gemini-3.8-flash-lite": "minimal",
    "gemini-3.8-flash": "low",
}

_client = None

def _shared_client():
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5))
    return _client


class GeminiProvider:
    def __init__(self, api_key, model="gemini-3.5-flash-lite"):
        self.key = api_key; self.model = model

    def _body(self, model, prompt, images=None, max_output_tokens=None,
              json_mode=False):
        parts = [{"text": prompt}]
        for mime, b64 in (images or []):
            parts.append({"inlineData": {"mimeType": mime, "data": b64}})
        gen = {}
        if max_output_tokens:
            gen["maxOutputTokens"] = int(max_output_tokens)
        if model in _THINKING:
            gen["thinkingConfig"] = {"thinkingLevel": _THINKING[model]}
        if json_mode:
            gen["responseMimeType"] = "application/json"
        body = {"contents": [{"parts": parts}]}
        if gen:
            body["generationConfig"] = gen
        return body

    @staticmethod
    def _chunk_text(payload):
        """Text from one generateContent payload; thought parts skipped."""
        parts = (payload.get("candidates", [{}])[0]
                 .get("content", {}).get("parts", []))
        return "".join(p.get("text", "") for p in parts if not p.get("thought"))
    async def generate(self, prompt, timeout=20, images=None,
                       max_output_tokens=None, json_mode=False):
        """images: optional list of (mime_type, base64_data) for multimodal
        inlineData parts. max_output_tokens caps generation length (fast
        chat ~900, agent ~2200). json_mode asks for application/json."""
        if not self.key:
            raise RuntimeError("GEMINI_API_KEY not set - set it in the cloud backend env, never in chat/repo")
        errors = {}
        client = _shared_client()
        for m in dict.fromkeys(MODELS + [self.model]):
            body = self._body(m, prompt, images, max_output_tokens, json_mode)
            try:
                r = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent",
                    headers={"Content-Type": "application/json", "x-goog-api-key": self.key},
                    json=body, timeout=timeout)
                j = r.json()
                text = self._chunk_text(j)
                if r.status_code == 200 and text: return text, m
                err = str(j.get("error", {}).get("message", r.status_code))
                errors[m] = f"HTTP {r.status_code}: {err[:160]}"
                if "API key not valid" in err: raise RuntimeError(f"Gemini key invalid: {err}")
                # 429/404/5xx: move to the next model immediately, no sleep.
            except RuntimeError: raise
            except Exception as e: errors[m] = f"EXC {type(e).__name__}: {str(e)[:160]}"
        raise RuntimeError("Gemini failed on all models: " + " | ".join(f"{m} -> {str(e)[:250]}" for m, e in errors.items())[:1500])


    async def generate_stream(self, prompt, timeout=15, images=None,
                              max_output_tokens=None, json_mode=False,
                              on_text=None):
        """Streaming twin of generate(): POST :streamGenerateContent?alt=sse,
        parse `data:` lines, accumulate candidate text, and call
        on_text(accumulated) after every chunk so the UI can show the reply
        growing. Same model fallback + thinking config. Fallback to the
        next model only while NO text has arrived yet; if the stream dies
        after partial text, raise so the caller can fall back to a plain
        generate() and never lose the reply."""
        if not self.key:
            raise RuntimeError("GEMINI_API_KEY not set - set it in the cloud backend env, never in chat/repo")
        errors = {}
        client = _shared_client()
        for m in dict.fromkeys(MODELS + [self.model]):
            body = self._body(m, prompt, images, max_output_tokens, json_mode)
            text = ""
            try:
                async with client.stream(
                        "POST",
                        f"https://generativelanguage.googleapis.com/v1beta/models/{m}:streamGenerateContent?alt=sse",
                        headers={"Content-Type": "application/json",
                                 "x-goog-api-key": self.key},
                        json=body,
                        timeout=httpx.Timeout(timeout, connect=5)) as r:
                    if r.status_code != 200:
                        raw = (await r.aread()).decode("utf-8", "replace")
                        try:
                            err = str(json.loads(raw).get("error", {})
                                      .get("message", r.status_code))
                        except Exception:
                            err = raw[:160] or str(r.status_code)
                        errors[m] = f"HTTP {r.status_code}: {err[:160]}"
                        if "API key not valid" in err:
                            raise RuntimeError(f"Gemini key invalid: {err}")
                        continue
                    async for line in r.aiter_lines():
                        line = line.strip()
                        if not line.startswith("data:"):
                            continue
                        data = line[5:].strip()
                        if not data or data == "[DONE]":
                            continue
                        try:
                            payload = json.loads(data)
                        except Exception:
                            continue
                        piece = self._chunk_text(payload)
                        if piece:
                            text += piece
                            if on_text:
                                on_text(text)
                if text:
                    return text, m
                errors[m] = "empty stream"
            except RuntimeError:
                raise
            except Exception as e:
                if text:
                    raise RuntimeError(
                        f"Gemini stream interrupted after {len(text)} chars "
                        f"({type(e).__name__}: {str(e)[:120]})")
                errors[m] = f"EXC {type(e).__name__}: {str(e)[:160]}"
        raise RuntimeError("Gemini stream failed on all models: " + " | ".join(
            f"{m} -> {str(e)[:250]}" for m, e in errors.items())[:1500])
