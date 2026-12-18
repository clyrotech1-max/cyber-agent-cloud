"""Image generation (v0.7.7): Gemini image models first (existing server
key), free Pollinations fallback. Honest failure - never a fake image.
Free-tier Gemini image quota may be 0 / billing-gated; that is exactly
why the fallback exists. Which provider served is reported to the UI."""
import base64
import io
import asyncio
import random
import re
import urllib.parse

import httpx

GEMINI_IMAGE_MODELS = ["gemini-3.1-flash-lite-image", "gemini-3.1-flash-image"]
ASPECTS = {"1:1": (1024, 1024), "16:9": (1280, 720), "9:16": (720, 1280)}
MAX_IMAGE_BYTES = 8 * 1024 * 1024

_IMAGE_PATTERNS = [
    r"\b(generate|create|make|draw|design|render)\b.{0,24}\b(image|picture|photo|illustration|artwork|poster|logo|wallpaper)\b",
    r"\b(image|picture|photo|tasveer|taswir)\b.{0,16}\b(banao|bana|banado|bana\s*do|generate|create)\b",
    r"\b(banao|bana\s*do|banado)\b.{0,30}\b(image|picture|photo|tasveer|taswir|poster|logo)\b",
    r"\b(poster|logo|wallpaper|illustration)\b.{0,16}\b(banao|bana\s*do|banado|generate|create|design)\b",
    r"\b(tasveer|taswir|تصویر)\b.{0,20}\b(banao|bana|بناؤ|بنا)\b",
    r"^\s*(image|tasveer|taswir)\s*[:\-]",
    r"\bedit\b.{0,20}\b(this|the|attached)?\s*(image|photo|picture|tasveer)\b",
    r"\b(is|ye|yeh)\b.{0,14}\b(image|photo|tasveer)\b.{0,20}\b(edit|change|badlo|badal)\b",
]
_QUESTION_RE = re.compile(
    r"^\s*(what|how|why|when|kya|kaise|kyun|image\s+kya|tasveer\s+kya)\b"
    r"|\b(kya\s+hot[ai]|what\s+is|how\s+does|explain|samjhao|batao\s+ke)\b", re.I)


def detect_image_prompt(prompt):
    """(is_image, cleaned_prompt, aspect). Questions about images stay chat."""
    text = (prompt or "").strip()
    if not text or _QUESTION_RE.search(text):
        return False, text, "1:1"
    low = text.lower()
    if not any(re.search(p, low) for p in _IMAGE_PATTERNS):
        return False, text, "1:1"
    aspect = "1:1"
    m = re.search(r"\b(1:1|16:9|9:16)\b", text)
    if m:
        aspect = m.group(1)
    elif re.search(r"\b(wide|landscape|horizontal)\b", low):
        aspect = "16:9"
    elif re.search(r"\b(portrait|vertical|story|reel)\b", low):
        aspect = "9:16"
    clean = re.sub(r"^\s*(please\s+)?(generate|create|make|draw|design|render)\s+(an?\s+)?(image|picture|photo|illustration|artwork|poster|logo|wallpaper)\s*(of|for|:|-)?\s*",
                   "", text, flags=re.I)
    clean = re.sub(r"^\s*(image|tasveer|taswir)\s*(banao|bana\s*do|banado)?\s*[:\-]?\s*",
                   "", clean, flags=re.I)
    clean = re.sub(r"\b(1:1|16:9|9:16)\b", "", clean).strip(" ,.-") or text
    return True, clean, aspect


def _magic_ok(data):
    return (data[:3] == b"\xff\xd8\xff" or data[:8] == b"\x89PNG\r\n\x1a\n"
            or (data[:4] == b"RIFF" and data[8:12] == b"WEBP"))


def _downscale_data_url(data):
    """Cap stored size: max 1024px, JPEG, shrink until data URL sane."""
    try:
        from PIL import Image
        im = Image.open(io.BytesIO(data)).convert("RGB")
        im.thumbnail((1024, 1024))
        for q in (84, 74, 64, 54):
            buf = io.BytesIO()
            im.save(buf, "JPEG", quality=q)
            raw = buf.getvalue()
            if len(raw) <= 520_000 or q == 54:
                return "data:image/jpeg;base64," + base64.b64encode(raw).decode()
    except Exception:
        pass
    if len(data) > 700_000:
        raise RuntimeError("generated image too large to store")
    mime = "image/png" if data[:8] == b"\x89PNG\r\n\x1a\n" else "image/jpeg"
    return f"data:{mime};base64," + base64.b64encode(data).decode()


async def _gemini_image(api_key, prompt, aspect, edit_images=None, timeout=60):
    if not api_key:
        raise RuntimeError("no Gemini key")
    parts = [{"text": f"{prompt} (aspect ratio {aspect})"}]
    for mime, b64 in (edit_images or [])[:1]:
        parts.append({"inlineData": {"mimeType": mime, "data": b64}})
    errors = []
    async with httpx.AsyncClient() as client:
        for model in GEMINI_IMAGE_MODELS:
            try:
                r = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                    headers={"Content-Type": "application/json",
                             "x-goog-api-key": api_key},
                    json={"contents": [{"parts": parts}],
                          "generationConfig": {"responseModalities": ["IMAGE"]}},
                    timeout=timeout)
                j = r.json()
                for part in (j.get("candidates", [{}])[0]
                             .get("content", {}).get("parts", [])):
                    inline = part.get("inlineData") or part.get("inline_data")
                    if inline and inline.get("data"):
                        data = base64.b64decode(inline["data"])
                        if _magic_ok(data) and len(data) <= MAX_IMAGE_BYTES:
                            return data, f"Gemini ({model})"
                err = str(j.get("error", {}).get("message", r.status_code))
                errors.append(f"{model}: HTTP {r.status_code} {err[:120]}")
            except Exception as e:
                errors.append(f"{model}: {type(e).__name__} {str(e)[:100]}")
    raise RuntimeError("Gemini image unavailable: " + " | ".join(errors))


async def _pollinations_image(prompt, aspect, seed=None, timeout=75):
    w, h = ASPECTS.get(aspect, ASPECTS["1:1"])
    seed = seed if seed is not None else random.randint(1, 999999)
    url = (f"https://image.pollinations.ai/prompt/{urllib.parse.quote(prompt)}"
           f"?width={w}&height={h}&seed={seed}&nologo=true")
    async with httpx.AsyncClient(follow_redirects=True, trust_env=False) as client:
        r = await client.get(url, timeout=timeout)
        if r.status_code == 402:  # free limit: 1 image / 45s per network
            m = re.search(r"Retry after (\d+)s", r.text or "")
            await asyncio.sleep(min(50, int(m.group(1)) + 2) if m else 47)
            r = await client.get(url, timeout=timeout)
    data = r.content or b""
    if r.status_code != 200 or not _magic_ok(data):
        raise RuntimeError(f"Pollinations HTTP {r.status_code}, {len(data)} bytes, not an image")
    if len(data) > MAX_IMAGE_BYTES:
        raise RuntimeError("Pollinations image too large")
    return data, "Pollinations (free)"


async def generate_image(api_key, prompt, aspect="1:1", edit_images=None):
    """Returns {dataUrl, prompt, aspect, provider}. Raises on total failure.
    Edit requests only work via Gemini; fallback cannot edit, said honestly."""
    aspect = aspect if aspect in ASPECTS else "1:1"
    try:
        data, provider = await _gemini_image(api_key, prompt, aspect, edit_images)
    except Exception as gem_err:
        if edit_images:
            raise RuntimeError(
                "Image edit abhi nahi ho saka — edit ke liye Gemini image "
                f"model chahiye jo is key par available nahi ({str(gem_err)[:160]}). "
                "Nayi image banana phir bhi chalega, bas 'image banao: ...' likho.")
        data, provider = await _pollinations_image(prompt, aspect)
    return {"dataUrl": _downscale_data_url(data), "prompt": prompt,
            "aspect": aspect, "provider": provider}
