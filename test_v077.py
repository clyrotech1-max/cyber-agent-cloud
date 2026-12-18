"""v0.7.7 tests: image generation routing/providers (mocked), guest gate,
health version. Run: .venv/bin/python test_v077.py"""
import asyncio
import io
import os
import shutil
import sys

DATA_DIR = "/tmp/cybnet-v077-test-data"
shutil.rmtree(DATA_DIR, ignore_errors=True)
os.environ["DATA_DIR"] = DATA_DIR
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PASS, FAIL = [], []
def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {extra}"))

from app import imagegen  # noqa: E402
from app.imagegen import detect_image_prompt as d, generate_image  # noqa: E402
from app.fastchat import needs_tools  # noqa: E402

for prompt, aspect in [("image banao ek billi ki", "1:1"),
                       ("generate an image of a hacker cat 16:9", "16:9"),
                       ("tasveer banao paharon ki", "1:1"),
                       ("ek poster banao sale ka", "1:1"),
                       ("create a picture of a robot, portrait", "9:16"),
                       ("Generate an image (9:16): sunset", "9:16")]:
    ok, clean, asp = d(prompt)
    check(f"route image: {prompt[:34]}", ok and asp == aspect and len(clean) > 2, f"{ok} {clean} {asp}")
for prompt in ["image kya hoti hai", "what is an image", "hello how are you",
               "scan example.com", "image ka size kaise kam karun"]:
    check(f"stays chat/tool: {prompt[:30]}", not d(prompt)[0])
check("needs_tools image intent", needs_tools("image banao billi ki"))
check("needs_tools question not image", not needs_tools("image kya hoti hai"))

# tiny real JPEG via PIL
from PIL import Image  # noqa: E402
buf = io.BytesIO(); Image.new("RGB", (64, 64), (10, 120, 80)).save(buf, "JPEG")
JPEG = buf.getvalue()

async def fake_gemini_fail(*a, **k):
    raise RuntimeError("Gemini image unavailable: quota 0")
async def fake_poll(prompt, aspect, seed=None, timeout=75):
    return JPEG, "Pollinations (free)"
imagegen._gemini_image = fake_gemini_fail
imagegen._pollinations_image = fake_poll
img = asyncio.run(generate_image("key", "a cat", "16:9"))
check("fallback pollinations serves", img["provider"].startswith("Pollinations")
      and img["dataUrl"].startswith("data:image/jpeg;base64,")
      and img["aspect"] == "16:9", str(img)[:120])

async def fake_gemini_ok(*a, **k):
    return JPEG, "Gemini (gemini-3.1-flash-lite-image)"
imagegen._gemini_image = fake_gemini_ok
img = asyncio.run(generate_image("key", "a cat", "1:1"))
check("gemini first when available", img["provider"].startswith("Gemini"))

imagegen._gemini_image = fake_gemini_fail
try:
    asyncio.run(generate_image("key", "make it blue", "1:1",
                               edit_images=[("image/png", "AAAA")]))
    check("edit fallback honest failure", False, "no raise")
except RuntimeError as e:
    check("edit fallback honest failure", "edit" in str(e).lower(), str(e)[:120])

from fastapi.testclient import TestClient  # noqa: E402
import app.main as mainmod  # noqa: E402
c = TestClient(mainmod.app)
h = c.get("/health").json()
check("health 0.7.7", h.get("version") == "0.7.7", str(h))
r = c.post("/tasks", json={"prompt": "image banao ek billi ki"},
           headers={"X-Forwarded-For": "203.0.113.77"})
check("guest image -> login gate", r.status_code == 200
      and r.json().get("result", {}).get("login_required") is True,
      f"{r.status_code} {r.text[:160]}")

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
