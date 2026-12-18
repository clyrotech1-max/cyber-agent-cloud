"""v0.7.8 tests: imagegen fallback chain Gemini -> Pollinations (402
retries, Retry-after parsing, wait cap, seed vary) -> AI Horde anonymous
(URL + base64), friendly all-fail error, health version. All providers
mocked. Run: .venv/bin/python test_v078.py"""
import asyncio
import base64
import io
import os
import shutil
import sys

DATA_DIR = "/tmp/cybnet-v078-test-data"
shutil.rmtree(DATA_DIR, ignore_errors=True)
os.environ["DATA_DIR"] = DATA_DIR
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PASS, FAIL = [], []
def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {extra}"))

from PIL import Image  # noqa: E402
buf = io.BytesIO(); Image.new("RGB", (64, 64), (10, 120, 80)).save(buf, "JPEG")
JPEG = buf.getvalue()

from app import imagegen  # noqa: E402

SLEEPS = []
async def fake_sleep(s):
    SLEEPS.append(s)
imagegen._sleep = fake_sleep


class Resp:
    def __init__(self, status=200, content=b"", text="", headers=None, js=None):
        self.status_code = status
        self.content = content
        self.text = text or (content.decode("utf-8", "ignore") if content else "")
        self.headers = headers or {}
        self._js = js
    def json(self):
        return self._js


class FakeClient:
    """Routes by URL substring to queued responses; records calls."""
    routes = {}
    calls = []
    def __init__(self, *a, **k):
        pass
    async def __aenter__(self):
        return self
    async def __aexit__(self, *a):
        return False
    async def get(self, url, **k):
        FakeClient.calls.append(("GET", url, k))
        for key, queue in FakeClient.routes.items():
            if key in url and queue:
                return queue.pop(0)
        return Resp(404, text="no route")
    async def post(self, url, **k):
        FakeClient.calls.append(("POST", url, k))
        for key, queue in FakeClient.routes.items():
            if key in url and queue:
                return queue.pop(0)
        return Resp(404, text="no route")

imagegen.httpx.AsyncClient = FakeClient


def reset(routes):
    FakeClient.routes = {k: list(v) for k, v in routes.items()}
    FakeClient.calls = []
    SLEEPS.clear()


# --- Pollinations: 402 (header) -> 402 (body) -> success, seeds vary ---
reset({"pollinations": [
    Resp(402, text="limit", headers={"retry-after": "2"}),
    Resp(402, text="Retry after 3s please"),
    Resp(200, content=JPEG),
]})
data, provider = asyncio.run(imagegen._pollinations_image("a cat", "1:1", seed=100))
urls = [c[1] for c in FakeClient.calls]
check("pollinations 402 retries then serves", data == JPEG
      and provider == "Pollinations (free)" and len(urls) == 3, str(urls))
check("pollinations retry-after parsed", SLEEPS == [3, 4], str(SLEEPS))
check("pollinations seed varies", "seed=100" in urls[0]
      and "seed=101" in urls[1] and "seed=102" in urls[2], str(urls))

# --- Pollinations: wait budget capped at ~90s, gives up after retries ---
reset({"pollinations": [Resp(402, headers={"retry-after": "80"})] * 6})
try:
    asyncio.run(imagegen._pollinations_image("a cat", "1:1", seed=1))
    check("pollinations cap raises", False, "no raise")
except RuntimeError:
    check("pollinations cap raises", True)
check("pollinations total wait <= 90", sum(SLEEPS) <= 90, str(SLEEPS))
check("pollinations stops when retry-after exceeds budget",
      len(FakeClient.calls) == 2, str(len(FakeClient.calls)))

# --- Pollinations: short limits use all 3 retries ---
reset({"pollinations": [Resp(402, headers={"retry-after": "1"})] * 6})
try:
    asyncio.run(imagegen._pollinations_image("a cat", "1:1", seed=1))
except RuntimeError:
    pass
check("pollinations attempts = 1 + 3 retries",
      len(FakeClient.calls) == 4, str(len(FakeClient.calls)))

# --- Pollinations: non-retryable status fails fast ---
reset({"pollinations": [Resp(400, text="bad")]})
try:
    asyncio.run(imagegen._pollinations_image("a cat", "1:1", seed=1))
    check("pollinations 400 fails fast", False, "no raise")
except RuntimeError:
    check("pollinations 400 fails fast", len(FakeClient.calls) == 1)

# --- AI Horde: URL image ---
reset({
    "generate/async": [Resp(202, js={"id": "job1"})],
    "generate/check/job1": [Resp(200, js={"done": False}),
                            Resp(200, js={"done": True})],
    "generate/status/job1": [Resp(200, js={"generations": [
        {"img": "https://cdn.example/img.jpg"}]})],
    "cdn.example": [Resp(200, content=JPEG)],
})
data, provider = asyncio.run(imagegen._horde_image("a robot", "16:9"))
post = [c for c in FakeClient.calls if c[0] == "POST"][0]
payload, hdrs = post[2]["json"], post[2]["headers"]
check("horde url image serves", data == JPEG and provider == "AI Horde (free)")
check("horde anon payload", hdrs.get("apikey") == "0000000000"
      and "Client-Agent" in hdrs and payload["nsfw"] is False
      and payload["censor_nsfw"] is True
      and payload["params"]["width"] == 768
      and payload["params"]["height"] == 432
      and payload["params"]["steps"] == 20, f"{payload} {hdrs}")

# --- AI Horde: base64 image ---
reset({
    "generate/async": [Resp(202, js={"id": "job2"})],
    "generate/check/job2": [Resp(200, js={"done": True})],
    "generate/status/job2": [Resp(200, js={"generations": [
        {"img": base64.b64encode(JPEG).decode()}]})],
})
data, provider = asyncio.run(imagegen._horde_image("a robot", "9:16"))
check("horde base64 image serves", data == JPEG)

# --- AI Horde: garbage image rejected ---
reset({
    "generate/async": [Resp(202, js={"id": "job3"})],
    "generate/check/job3": [Resp(200, js={"done": True})],
    "generate/status/job3": [Resp(200, js={"generations": [
        {"img": base64.b64encode(b"not an image").decode()}]})],
})
try:
    asyncio.run(imagegen._horde_image("a robot", "1:1"))
    check("horde garbage rejected", False, "no raise")
except RuntimeError:
    check("horde garbage rejected", True)

# --- Full chain: gemini + pollinations fail -> horde serves ---
async def fail(*a, **k):
    raise RuntimeError("down")
imagegen._gemini_image = fail
imagegen._pollinations_image = fail
async def horde_ok(prompt, aspect):
    return JPEG, "AI Horde (free)"
imagegen._horde_image = horde_ok
img = asyncio.run(imagegen.generate_image("key", "a cat", "1:1"))
check("chain falls through to horde", img["provider"] == "AI Horde (free)"
      and img["dataUrl"].startswith("data:image/jpeg;base64,"))

# --- Full chain: all fail -> friendly Roman Urdu, no raw HTTP codes ---
imagegen._horde_image = fail
try:
    asyncio.run(imagegen.generate_image("key", "a cat", "1:1"))
    check("all fail friendly", False, "no raise")
except RuntimeError as e:
    msg = str(e)
    check("all fail friendly", "busy" in msg and "try karo" in msg
          and "402" not in msg and "HTTP" not in msg, msg)

# --- Edit failure stays honest, no raw codes ---
try:
    asyncio.run(imagegen.generate_image("key", "make it blue", "1:1",
                                       edit_images=[("image/png", "AAAA")]))
    check("edit honest failure", False, "no raise")
except RuntimeError as e:
    check("edit honest failure", "edit" in str(e).lower()
          and "HTTP" not in str(e), str(e))

from fastapi.testclient import TestClient  # noqa: E402
import app.main as mainmod  # noqa: E402
c = TestClient(mainmod.app)
h = c.get("/health").json()
check("health 0.7.8", h.get("version") == "0.7.8", str(h))

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
