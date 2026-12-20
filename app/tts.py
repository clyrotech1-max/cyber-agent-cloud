"""Natural text-to-speech via Gemini TTS (v0.7.28).

Uses the SAME Gemini API key already configured on the backend - no new
account, no card. Gemini TTS preview models return raw PCM
(24 kHz, mono, 16-bit); we wrap it in a WAV container so browsers can
play it directly. If the key/model/quota refuses (e.g. billing-gated
like the image models on this key), we raise TTSError and the frontend
falls back to the browser's best natural voice - the speaker button
never just dies.
"""
import base64
import io
import re
import time
import wave

import httpx

from .config import settings

# Newest first; a 404 (model not on this key/region) moves to the next.
TTS_MODELS = ["gemini-3.1-flash-tts-preview", "gemini-2.5-flash-preview-tts"]
VOICE = "Kore"  # firm, clear, conversational prebuilt voice
MAX_CHARS = 1500
SAMPLE_RATE = 24000

# Simple per-user rate limit: 30 read-alouds/hour is plenty for a human,
# stops a script burning quota.
_hits = {}


class TTSError(RuntimeError):
    pass


def clean_for_speech(text):
    """Strip markdown/code/URLs so the voice reads words, not symbols."""
    t = str(text or "")
    t = re.sub(r"```.*?```", " ", t, flags=re.S)          # code blocks
    t = re.sub(r"`([^`]*)`", r"\1", t)                    # inline code
    t = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", t)       # images
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)        # links
    t = re.sub(r"https?://\S+", " ", t)                   # bare URLs
    t = re.sub(r"(?m)^\s{0,3}#{1,6}\s*", "", t)           # headings
    t = re.sub(r"(?m)^\s*[-*+]\s+", "", t)                # bullets
    t = re.sub(r"(?m)^\s*\d+[.)]\s+", "", t)              # numbered list
    t = re.sub(r"[*_~|>#]", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t[:MAX_CHARS]


def pcm_to_wav(pcm, rate=SAMPLE_RATE):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(pcm)
    return buf.getvalue()


def _rate_ok(user_id):
    now = time.time()
    lst = [t for t in _hits.get(user_id, []) if now - t < 3600]
    if len(lst) >= 30:
        _hits[user_id] = lst
        return False
    lst.append(now)
    _hits[user_id] = lst
    return True


async def synthesize(text, lang="auto", user_id=""):
    """Return WAV bytes. Raises TTSError on any refusal/failure."""
    if not settings.gemini_api_key:
        raise TTSError("tts not configured")
    if user_id and not _rate_ok(user_id):
        raise TTSError("rate limited")
    spoken = clean_for_speech(text)
    if not spoken:
        raise TTSError("empty text")
    # Style direction is NOT read aloud by Gemini TTS; it steers delivery.
    style = (
        "Read the following aloud like a friendly human assistant: natural "
        "pace, warm intonation, small pauses between sentences, never "
        "robotic. Speak in the language of the text; Roman Urdu text must "
        "be pronounced as spoken Urdu. Text:\n\n"
    )
    body = {
        "contents": [{"parts": [{"text": style + spoken}]}],
        "generationConfig": {
            "responseModalities": ["AUDIO"],
            "speechConfig": {
                "voiceConfig": {
                    "prebuiltVoiceConfig": {"voiceName": VOICE}
                }
            },
        },
    }
    errors = []
    async with httpx.AsyncClient(timeout=httpx.Timeout(45, connect=8)) as client:
        for model in TTS_MODELS:
            try:
                r = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                    headers={"Content-Type": "application/json",
                             "x-goog-api-key": settings.gemini_api_key},
                    json=body)
                if r.status_code != 200:
                    errors.append(f"{model} HTTP {r.status_code}")
                    continue
                j = r.json()
                parts = (j.get("candidates", [{}])[0]
                         .get("content", {}).get("parts", []))
                for p in parts:
                    data = (p.get("inlineData") or {}).get("data")
                    if data:
                        pcm = base64.b64decode(data)
                        if len(pcm) > 1000:
                            return pcm_to_wav(pcm)
                errors.append(f"{model} no audio")
            except Exception as e:  # network etc: try next, then give up
                errors.append(f"{model} {type(e).__name__}")
    raise TTSError("gemini tts unavailable: " + "; ".join(errors))
