"""Image generation (v0.7.14): optional OpenAI GPT Image first when OPENAI_API_KEY set (later), prompt enrichment via Gemini text, then Gemini image models first (existing server
key), then free Pollinations (retries on its shared-IP rate limit), then
anonymous AI Horde. Honest failure - never a fake image. Free-tier Gemini
image quota may be 0 / billing-gated and Pollinations rate-limits shared
hosting IPs; that is exactly why the chain exists. Which provider served
is reported to the UI."""
import base64
import io
import os
import asyncio
import random
import re
import time
import urllib.parse
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone

import httpx

GEMINI_IMAGE_MODELS = ["gemini-nano-banana-3", "gemini-3.1-flash-lite-image"]  # paid-tier only; free quota is 0, chain falls through
ASPECTS = {"1:1": (1024, 1024), "16:9": (1344, 768), "9:16": (768, 1344)}
NEGATIVE_PROMPT = "blurry, low quality, distorted, deformed hands, extra fingers, watermark, text, logo, random person, unrelated subject"
# AI Horde anonymous workers are happier at <=768px on the long side.
HORDE_ASPECTS = {"1:1": (768, 768), "16:9": (768, 432), "9:16": (432, 768)}
MAX_IMAGE_BYTES = 8 * 1024 * 1024
POLLINATIONS_RETRIES = 3          # retries after the first attempt
POLLINATIONS_MAX_WAIT_S = 90      # total Retry-after waiting budget
HORDE_MAX_WAIT_S = 150
HORDE_POLL_INTERVAL_S = 5
_sleep = asyncio.sleep            # seam for tests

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
        im.thumbnail((1280, 1280))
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




_PRIVATE_RE = [
    (re.compile(r"https?://\S+|www\.\S+", re.I), "a website"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "a person"),
    (re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ai|online|pk|co|dev|app|site|xyz|info|me|tv|gg|cloud)\b", re.I), "a website"),
    (re.compile(r"@[A-Za-z0-9_]{2,}"), "a person"),
]

def _strip_private(prompt):
    """Remove URLs/domains/emails/usernames so private details never leak
    into the generated image as readable text."""
    out = str(prompt or "")
    for rx, repl in _PRIVATE_RE:
        out = rx.sub(repl, out)
    return " ".join(out.split())

async def _enrich_prompt(api_key, prompt, aspect):
    """Expand vague prompts into a detailed visual brief via Gemini text.
    Falls back to a heuristic brief. Never invents a person/subject the
    user did not ask for (the 'image of pakistan' -> random girl bug)."""
    prompt = _strip_private(prompt)
    wants_text = bool(re.search(r"\b(text|words?|likha|likho|title|poster text|sign ?board|banner text)\b", prompt, re.I))
    brief = (
        "Rewrite this image request as ONE detailed image-generation prompt "
        "(60-110 words, English, output only the prompt). Keep the user's exact "
        "subject and intent; add composition, setting, lighting, colours, style "
        "and quality details. If the subject is a country/place, show its iconic "
        "landmarks, landscape and flag colours, NOT a random person. Do not add "
        "people, logos or watermarks unless the user asked for them. " + ("Only the exact text the user asked for may appear; no other readable text, no URLs, domains, emails or usernames. " if wants_text else "Absolutely NO readable text, letters, numbers, URLs, domains, emails, usernames or signage anywhere in the image. ") + "Never include private or personal details. "
        f"Aspect ratio {aspect}. Request: {prompt}")
    if api_key:
        try:
            from .providers.gemini import GeminiProvider
            text, _ = await GeminiProvider(api_key).generate(
                brief, timeout=15, max_output_tokens=300)
            text = " ".join(str(text).strip().strip('"').split())
            text = _strip_private(text)
            if 40 <= len(text) <= 1200:
                return text, True
        except Exception:
            pass
    return (f"{prompt}, highly detailed, sharp focus, rich colours, "
            "professional composition, cinematic lighting, ultra detailed, "
            "no random people, no readable text, no letters, no numbers, no URLs, no domains, no watermark"), False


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


def _validate_image(data, provider):
    if not data or not _magic_ok(data):
        raise RuntimeError(f"{provider} did not return an image")
    if len(data) > MAX_IMAGE_BYTES:
        raise RuntimeError(f"{provider} image too large")
    return data


def _env_key(name):
    return (os.environ.get(name) or "").strip()


OPENAI_SIZES = {"1:1": "1024x1024", "16:9": "1536x1024", "9:16": "1024x1536"}


async def _openai_image(prompt, aspect, timeout=120):
    """GPT Image provider, ready for later: only runs when OPENAI_API_KEY
    is set in the server env; without it the chain skips silently."""
    key = _env_key("OPENAI_API_KEY")
    if not key:
        raise RuntimeError("no OpenAI key (skipped)")
    async with httpx.AsyncClient(trust_env=False) as client:
        r = await client.post(
            "https://api.openai.com/v1/images/generations",
            headers={"Authorization": f"Bearer {key}",
                     "Content-Type": "application/json"},
            json={"model": "gpt-image-2", "prompt": prompt,
                  "size": OPENAI_SIZES.get(aspect, "1024x1024"),
                  "quality": "medium", "n": 1},
            timeout=timeout)
    if r.status_code != 200:
        raise RuntimeError(f"OpenAI image HTTP {r.status_code}")
    items = (r.json() or {}).get("data") or []
    b64 = items[0].get("b64_json") if items else None
    if not b64:
        raise RuntimeError("OpenAI returned no image")
    return _validate_image(base64.b64decode(b64), "OpenAI"), "OpenAI GPT Image"

CLOUDFLARE_MODEL = "@cf/black-forest-labs/flux-1-schnell"


async def _cloudflare_image(prompt, aspect, timeout=90):
    """Cloudflare Workers AI FLUX.1 schnell (free tier). Only runs when
    CLOUDFLARE_ACCOUNT_ID + CLOUDFLARE_API_TOKEN are set; else skipped."""
    account = _env_key("CLOUDFLARE_ACCOUNT_ID")
    token = _env_key("CLOUDFLARE_API_TOKEN")
    if not account or not token:
        raise RuntimeError("no Cloudflare credentials (skipped)")
    url = (f"https://api.cloudflare.com/client/v4/accounts/{account}"
           f"/ai/run/{CLOUDFLARE_MODEL}")
    async with httpx.AsyncClient(trust_env=False) as client:
        r = await client.post(
            url,
            headers={"Authorization": f"Bearer {token}",
                     "Content-Type": "application/json"},
            json={"prompt": prompt, "steps": 8},
            timeout=timeout)
    if r.status_code != 200:
        raise RuntimeError(f"Cloudflare image HTTP {r.status_code}")
    data = r.content or b""
    if _magic_ok(data):
        return _validate_image(data, "Cloudflare"), "Cloudflare FLUX (free)"
    # JSON envelope: {"result": {"image": "<base64>"}, "success": true}
    try:
        j = r.json() or {}
    except Exception:
        raise RuntimeError("Cloudflare returned unreadable data")
    result = j.get("result") or {}
    b64 = result.get("image") if isinstance(result, dict) else None
    if not b64:
        raise RuntimeError("Cloudflare returned no image")
    raw = str(b64).split(",", 1)[-1] if str(b64).startswith("data:") else str(b64)
    return _validate_image(base64.b64decode(raw), "Cloudflare"), "Cloudflare FLUX (free)"


def _retry_after_seconds(resp, default=47):
    """Retry-After header (seconds or HTTP-date), else body text."""
    raw = ""
    try:
        raw = resp.headers.get("retry-after") or resp.headers.get("Retry-After") or ""
    except Exception:
        pass
    raw = str(raw).strip()
    if raw.isdigit():
        return max(0, int(raw))
    if raw:
        try:
            when = parsedate_to_datetime(raw)
            if when is not None:
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                return max(0, int((when - datetime.now(timezone.utc)).total_seconds()))
        except Exception:
            pass
    m = re.search(r"retry(?:\s|_|-)*after\D{0,12}(\d+)\s*s?", resp.text or "", re.I)
    return int(m.group(1)) if m else default


async def _pollinations_image(prompt, aspect, seed=None, timeout=75, enhance=False):
    w, h = ASPECTS.get(aspect, ASPECTS["1:1"])
    base_seed = seed if seed is not None else random.randint(1, 999999)
    waited = 0.0
    last_status = None
    poll_key = _env_key("POLLINATIONS_API_KEY")
    use_key = bool(poll_key)
    async with httpx.AsyncClient(follow_redirects=True, trust_env=False) as client:
        attempt = 0
        while attempt <= POLLINATIONS_RETRIES:
            # Vary the seed per attempt: a fresh seed can dodge a cached
            # rate-limit response for the exact same URL.
            q = {
                "model": "flux", "width": w, "height": h,
                "seed": base_seed + attempt, "nologo": "true",
                "private": "true", "safe": "true",
                "enhance": "true" if enhance else "false",
                "negative_prompt": NEGATIVE_PROMPT}
            if use_key:
                q["token"] = poll_key
            params = urllib.parse.urlencode(q)
            url = (f"https://image.pollinations.ai/prompt/"
                   f"{urllib.parse.quote(prompt)}?{params}")
            try:
                headers = {"Authorization": f"Bearer {poll_key}"} if use_key else {}
                r = await client.get(url, headers=headers, timeout=timeout)
            except Exception:
                if attempt >= POLLINATIONS_RETRIES or waited >= POLLINATIONS_MAX_WAIT_S:
                    raise
                wait = min(5 * (attempt + 1), POLLINATIONS_MAX_WAIT_S - waited)
                await _sleep(wait); waited += wait
                attempt += 1
                continue
            last_status = r.status_code
            data = r.content or b""
            if r.status_code == 200:
                return _validate_image(data, "Pollinations"), "Pollinations FLUX (free)"
            # Installed free key may have $0 balance: 401/402/403 with key
            # -> retry same prompt anonymously (no token/header) at once,
            # without consuming a retry attempt, before giving up.
            if use_key and r.status_code in (401, 402, 403):
                use_key = False
                continue
            # 402/429 = shared-IP free limit; 5xx = transient. Retry those.
            if r.status_code not in (402, 429, 500, 502, 503, 504):
                break
            if attempt >= POLLINATIONS_RETRIES or waited >= POLLINATIONS_MAX_WAIT_S:
                break
            wait = _retry_after_seconds(r) + 1
            if wait > POLLINATIONS_MAX_WAIT_S - waited:
                break  # retrying before the limit resets only wastes a try
            await _sleep(wait); waited += wait
            attempt += 1
    raise RuntimeError(f"Pollinations unavailable (HTTP {last_status})")


async def _horde_image(prompt, aspect, timeout=30,
                       max_wait=HORDE_MAX_WAIT_S,
                       poll_interval=HORDE_POLL_INTERVAL_S):
    """AI Horde anonymous generation. Slow but genuinely free; last resort."""
    w, h = HORDE_ASPECTS.get(aspect, HORDE_ASPECTS["1:1"])
    headers = {"apikey": "0000000000",
               "Client-Agent": "Avin:0.7.13:avin",
               "Content-Type": "application/json"}
    payload = {"prompt": prompt + " ### " + NEGATIVE_PROMPT,
               "params": {"width": w, "height": h, "steps": 25, "n": 1, "cfg_scale": 7},
               "nsfw": False, "censor_nsfw": True,
               "trusted_workers": False, "slow_workers": True}
    deadline = time.monotonic() + max_wait
    async with httpx.AsyncClient(follow_redirects=True, trust_env=False) as client:
        r = await client.post("https://aihorde.net/api/v2/generate/async",
                              headers=headers, json=payload, timeout=timeout)
        if r.status_code not in (200, 202):
            raise RuntimeError(f"AI Horde submit failed (HTTP {r.status_code})")
        job_id = (r.json() or {}).get("id")
        if not job_id:
            raise RuntimeError("AI Horde returned no job id")
        while True:
            chk = await client.get(
                f"https://aihorde.net/api/v2/generate/check/{job_id}",
                headers=headers, timeout=timeout)
            info = chk.json() if chk.status_code == 200 else {}
            if info.get("faulted"):
                raise RuntimeError("AI Horde job faulted")
            if info.get("done"):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("AI Horde timed out in queue")
            await _sleep(min(poll_interval, remaining))
        st = await client.get(
            f"https://aihorde.net/api/v2/generate/status/{job_id}",
            headers=headers, timeout=timeout)
        if st.status_code != 200:
            raise RuntimeError(f"AI Horde status failed (HTTP {st.status_code})")
        gens = (st.json() or {}).get("generations") or []
        if not gens or not gens[0].get("img"):
            raise RuntimeError("AI Horde returned no image")
        img = gens[0]["img"]
        if isinstance(img, str) and img.startswith(("http://", "https://")):
            got = await client.get(img, timeout=60)
            if got.status_code != 200:
                raise RuntimeError(f"AI Horde image fetch failed (HTTP {got.status_code})")
            data = got.content or b""
        else:
            raw = str(img).split(",", 1)[-1] if str(img).startswith("data:") else str(img)
            try:
                data = base64.b64decode(raw, validate=False)
            except Exception:
                raise RuntimeError("AI Horde returned unreadable image data")
    return _validate_image(data, "AI Horde"), "AI Horde (free)"


async def generate_image(api_key, prompt, aspect="1:1", edit_images=None):
    """Returns {dataUrl, prompt, aspect, provider}. Raises on total failure.
    Chain: OpenAI (if key) -> Gemini -> Cloudflare -> Pollinations -> AI Horde. Edit requests only work via
    Gemini; fallbacks cannot edit, said honestly. User-facing errors stay
    friendly Roman Urdu - raw provider/HTTP detail stays in server logs."""
    aspect = aspect if aspect in ASPECTS else "1:1"
    rich, enriched = (prompt, True) if edit_images else await _enrich_prompt(api_key, prompt, aspect)
    data = provider = None
    if not edit_images and _env_key("OPENAI_API_KEY"):
        try:
            data, provider = await _openai_image(rich, aspect)
        except Exception:
            data = provider = None
    if data is not None:
        return {"dataUrl": _downscale_data_url(data), "prompt": prompt,
                "aspect": aspect, "provider": provider}
    try:
        data, provider = await _gemini_image(api_key, rich, aspect, edit_images)
    except Exception:
        if edit_images:
            raise RuntimeError(
                "image edit abhi nahi ho saka — edit ke liye jo model chahiye "
                "wo is waqt available nahi. Nayi image banana phir bhi chalega, "
                "bas 'image banao: ...' likh do.")
        try:
            data, provider = await _cloudflare_image(rich, aspect)
        except Exception:
            data = provider = None
        if data is None:
            try:
                data, provider = await _pollinations_image(rich, aspect, enhance=not enriched)
            except Exception:
                try:
                    data, provider = await _horde_image(rich, aspect)
                except Exception:
                    raise RuntimeError(
                        "free image services is waqt busy hain, is liye image "
                        "nahi ban saki. Thodi dair baad phir try karo — wahi prompt "
                        "dobara bhej dena, ban jayegi.")
    return {"dataUrl": _downscale_data_url(data), "prompt": prompt,
            "aspect": aspect, "provider": provider}
