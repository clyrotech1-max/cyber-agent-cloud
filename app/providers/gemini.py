"""Gemini provider abstraction. No hardcoded success: a failed call raises.

v0.7.3: hedged streaming for fast chat. Live measurement showed Gemini
time-to-first-text ~4.4s on the primary model, so streaming alone did not
fix perceived latency. Fast chat now races: primary stream starts, and if
no first text arrives within ~900ms a second stream starts on the hedge
model; first to produce text wins and the loser is cancelled immediately.
Quota note: hedging doubles the call count ONLY when the primary is slow
past the threshold; a fast primary never starts the hedge. Max 2
concurrent streams, fast chat only (agent loop stays sequential).
Hedge model choice: gemini-3.8-flash (thinking low) - already in MODELS
and known to answer on this key. gemini-3.1-flash-lite was considered
(older lite, thinking minimal) but is not verified in this repo or on
this key; an unverified hedge that 404s just wastes the race, so it is
NOT used until someone live-verifies it. HEDGE_MODEL is the one-line
change if that happens.
v0.7.2: generate_stream() via :streamGenerateContent?alt=sse for fast
chat. v0.7.1 latency: one shared httpx.AsyncClient (connection reuse instead of a
fresh client + TLS handshake per call), generationConfig output caps, and
per-model thinking levels so flash-lite answers without long thinking.
No temperature: deprecated/ignored on these models."""
import asyncio
import httpx, json
# REST loop models only. gemini-3.8-live is NOT here on purpose: Google returns
# HTTP 400 "only supports real-time bidirectional streaming via WebSocket
# (bidiGenerateContent)" - it can never answer a REST generateContent call.
# DEFAULT is gemini-3.5-flash-lite (live-verified, high free allowance).
# Fallback order matters for latency: configured model first, then MODELS
# in list order (see _model_order).
MODELS = ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-3.8-flash-lite", "gemini-3-flash-preview"]
HEDGE_MODEL = "gemini-3.8-flash"
HEDGE_AFTER_S = 0.9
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


class _StreamError(RuntimeError):
    """One model's stream failed. partial=True means text had already
    arrived, so the caller must fall back to a plain generate() instead
    of silently switching models mid-reply."""

    def __init__(self, message, partial=False):
        super().__init__(message)
        self.partial = partial


class GeminiProvider:
    def __init__(self, api_key, model="gemini-3.5-flash-lite"):
        self.key = api_key; self.model = model

    def _model_order(self):
        """Configured model FIRST, then the rest of MODELS in order.
        (Bug fixed in v0.7.3: MODELS + [model] dedupe left a configured
        model in its list position, so GEMINI_MODEL never actually led.)"""
        return list(dict.fromkeys([self.model] + MODELS))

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
        for m in self._model_order():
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

    async def _stream_one(self, model, prompt, timeout=15, images=None,
                          max_output_tokens=None, json_mode=False,
                          on_text=None):
        """Stream from ONE model. Returns accumulated text (non-empty).
        Raises _StreamError(partial=False) if it failed before any text
        (safe to try another model), _StreamError(partial=True) if it
        died after partial text, RuntimeError on invalid API key."""
        body = self._body(model, prompt, images, max_output_tokens, json_mode)
        text = ""
        client = _shared_client()
        try:
            async with client.stream(
                    "POST",
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model}:streamGenerateContent?alt=sse",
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
                    if "API key not valid" in err:
                        raise RuntimeError(f"Gemini key invalid: {err}")
                    raise _StreamError(f"HTTP {r.status_code}: {err[:160]}")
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
        except (RuntimeError, asyncio.CancelledError):
            raise
        except Exception as e:
            if text:
                raise _StreamError(
                    f"Gemini stream interrupted after {len(text)} chars "
                    f"({type(e).__name__}: {str(e)[:120]})", partial=True)
            raise _StreamError(f"EXC {type(e).__name__}: {str(e)[:160]}")
        if not text:
            raise _StreamError("empty stream")
        return text

    async def generate_stream(self, prompt, timeout=15, images=None,
                              max_output_tokens=None, json_mode=False,
                              on_text=None, hedge=False,
                              hedge_after_s=HEDGE_AFTER_S):
        """Streaming twin of generate(): POST :streamGenerateContent?alt=sse,
        parse `data:` lines, accumulate candidate text, and call
        on_text(accumulated) after every chunk so the UI can show the reply
        growing. Same model fallback + thinking config. Fallback to the
        next model only while NO text has arrived yet; if the stream dies
        after partial text, raise so the caller can fall back to a plain
        generate() and never lose the reply.

        hedge=True (fast chat only): race the primary against HEDGE_MODEL
        if no first text within hedge_after_s. First text wins, loser is
        cancelled at once, on_text only ever sees the winner's text."""
        if not self.key:
            raise RuntimeError("GEMINI_API_KEY not set - set it in the cloud backend env, never in chat/repo")
        if hedge:
            return await self._generate_stream_hedged(
                prompt, timeout=timeout, images=images,
                max_output_tokens=max_output_tokens, json_mode=json_mode,
                on_text=on_text, hedge_after_s=hedge_after_s)
        errors = {}
        for m in self._model_order():
            try:
                text = await self._stream_one(
                    m, prompt, timeout=timeout, images=images,
                    max_output_tokens=max_output_tokens,
                    json_mode=json_mode, on_text=on_text)
                return text, m
            except _StreamError as e:
                if e.partial:
                    raise RuntimeError(str(e))
                errors[m] = str(e)
        raise RuntimeError("Gemini stream failed on all models: " + " | ".join(
            f"{m} -> {str(e)[:250]}" for m, e in errors.items())[:1500])

    async def _generate_stream_hedged(self, prompt, timeout=15, images=None,
                                      max_output_tokens=None,
                                      json_mode=False, on_text=None,
                                      hedge_after_s=HEDGE_AFTER_S):
        order = self._model_order()
        primary = order[0]
        hedge_model = HEDGE_MODEL if HEDGE_MODEL != primary else order[1]
        events = asyncio.Queue()
        tasks = {}

        def start(model):
            async def racer():
                try:
                    text = await self._stream_one(
                        model, prompt, timeout=timeout, images=images,
                        max_output_tokens=max_output_tokens,
                        json_mode=json_mode,
                        on_text=lambda acc, m=model: events.put_nowait(
                            ("text", m, acc)))
                    events.put_nowait(("done", model, text))
                except asyncio.CancelledError:
                    events.put_nowait(("cancelled", model, None))
                    raise
                except BaseException as e:  # _StreamError / key error
                    events.put_nowait(("error", model, e))
            tasks[model] = asyncio.ensure_future(racer())

        winner = None
        errors = {}
        finished = set()
        start(primary)
        loop = asyncio.get_running_loop()
        hedge_deadline = loop.time() + hedge_after_s
        try:
            while True:
                wait = None
                if winner is None and hedge_model not in tasks:
                    wait = max(0.0, hedge_deadline - loop.time())
                try:
                    kind, model, payload = await asyncio.wait_for(
                        events.get(), wait)
                except asyncio.TimeoutError:
                    # Primary produced no first text in time: hedge.
                    if winner is None and hedge_model not in tasks:
                        start(hedge_model)
                    continue
                if kind in ("done", "error", "cancelled"):
                    finished.add(model)
                if kind == "text":
                    if winner is None:
                        winner = model
                        # Cancel the loser immediately; its text is
                        # never forwarded, so on_text cannot mix models.
                        for m, t in tasks.items():
                            if m != winner and not t.done():
                                t.cancel()
                    if model == winner and on_text:
                        on_text(payload)
                elif kind == "done":
                    if winner is None:
                        winner = model
                    if model == winner:
                        return payload, model
                    # Loser finished first with no text event seen first:
                    # cannot happen (done implies text was emitted), but
                    # never return a non-winner's reply.
                elif kind == "error":
                    if model == winner:
                        # Winner died (possibly after partial): raise so
                        # caller falls back to plain generate().
                        raise RuntimeError(str(payload))
                    errors[model] = str(payload)
                    if isinstance(payload, RuntimeError) and \
                            "API key not valid" in str(payload):
                        raise payload
                    if hedge_model not in tasks:
                        # Primary failed before threshold: hedge now,
                        # don't wait out the timer.
                        start(hedge_model)
                    elif finished >= set(tasks):
                        raise RuntimeError(
                            "Gemini hedged stream failed on both models: "
                            + " | ".join(f"{m} -> {e[:250]}"
                                         for m, e in errors.items())[:1500])
                # "cancelled" events are just loser cleanup; ignore.
        finally:
            for t in tasks.values():
                if not t.done():
                    t.cancel()
            if tasks:
                await asyncio.gather(*tasks.values(),
                                     return_exceptions=True)
