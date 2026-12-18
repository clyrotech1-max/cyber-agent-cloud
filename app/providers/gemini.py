"""Gemini provider abstraction. No hardcoded success: a failed call raises.

v0.7.1 latency: one shared httpx.AsyncClient (connection reuse instead of a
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
    async def generate(self, prompt, timeout=20, images=None,
                       max_output_tokens=None, json_mode=False):
        """images: optional list of (mime_type, base64_data) for multimodal
        inlineData parts. max_output_tokens caps generation length (fast
        chat ~900, agent ~2200). json_mode asks for application/json."""
        if not self.key:
            raise RuntimeError("GEMINI_API_KEY not set - set it in the cloud backend env, never in chat/repo")
        parts = [{"text": prompt}]
        for mime, b64 in (images or []):
            parts.append({"inlineData": {"mimeType": mime, "data": b64}})
        errors = {}
        client = _shared_client()
        for m in dict.fromkeys(MODELS + [self.model]):
            gen = {}
            if max_output_tokens:
                gen["maxOutputTokens"] = int(max_output_tokens)
            if m in _THINKING:
                gen["thinkingConfig"] = {"thinkingLevel": _THINKING[m]}
            if json_mode:
                gen["responseMimeType"] = "application/json"
            body = {"contents": [{"parts": parts}]}
            if gen:
                body["generationConfig"] = gen
            try:
                r = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent",
                    headers={"Content-Type": "application/json", "x-goog-api-key": self.key},
                    json=body, timeout=timeout)
                j = r.json()
                text = "".join(p.get("text", "") for p in j.get("candidates", [{}])[0].get("content", {}).get("parts", []))
                if r.status_code == 200 and text: return text, m
                err = str(j.get("error", {}).get("message", r.status_code))
                errors[m] = f"HTTP {r.status_code}: {err[:160]}"
                if "API key not valid" in err: raise RuntimeError(f"Gemini key invalid: {err}")
                # 429/404/5xx: move to the next model immediately, no sleep.
            except RuntimeError: raise
            except Exception as e: errors[m] = f"EXC {type(e).__name__}: {str(e)[:160]}"
        raise RuntimeError("Gemini failed on all models: " + " | ".join(f"{m} -> {str(e)[:250]}" for m, e in errors.items())[:1500])
