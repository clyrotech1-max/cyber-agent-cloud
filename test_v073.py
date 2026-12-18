"""v0.7.3 tests: hedged fast-chat streaming + model-order fix.

Run: .venv/bin/python test_v073.py
Mock _stream_one with delays (no real Gemini key): hedge starts only
after the threshold, first text wins, loser cancelled, on_text never
mixes models, fast primary never hedges, both fail -> caller fallback.
"""
import asyncio
import json
import os
import shutil
import sys
import time

DATA_DIR = "/tmp/cybnet-v073-test-data"
shutil.rmtree(DATA_DIR, ignore_errors=True)
os.environ["DATA_DIR"] = DATA_DIR
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import httpx  # noqa: E402
from app import auth as authmod  # noqa: E402
from app.config import settings  # noqa: E402
from app.agent.runtime import AgentRuntime  # noqa: E402
from app.providers import gemini as gemmod  # noqa: E402
import app.main as mainmod  # noqa: E402

PASS, FAIL = [], []
LITE = "gemini-3.5-flash-lite"
FLASH = "gemini-3.8-flash"


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def mock_provider(script):
    """script: {model: (first_text_delay_s, [chunks] or Exception)}.
    Records starts (model, t) and cancellations."""
    prov = gemmod.GeminiProvider("test-key")
    rec = {"starts": [], "cancelled": []}
    t0 = time.monotonic()

    async def fake_stream_one(model, prompt, timeout=15, images=None,
                              max_output_tokens=None, json_mode=False,
                              on_text=None):
        rec["starts"].append((model, time.monotonic() - t0))
        delay, outcome = script[model]
        try:
            await asyncio.sleep(delay)
            if isinstance(outcome, Exception):
                raise outcome
            acc = ""
            for piece in outcome:
                acc += piece
                if on_text:
                    on_text(acc)
                await asyncio.sleep(0.01)
            return acc
        except asyncio.CancelledError:
            rec["cancelled"].append(model)
            raise

    prov._stream_one = fake_stream_one
    return prov, rec


async def test_hedge_wins():
    # Primary slow (2s to first text), hedge fast once started.
    prov, rec = mock_provider({
        LITE: (2.0, ['{"reply": "slow"}']),
        FLASH: (0.05, ['{"reply": "fast ', 'winner"}']),
    })
    seen = []
    t0 = time.monotonic()
    text, model = await prov.generate_stream(
        "p", on_text=seen.append, hedge=True, hedge_after_s=0.15)
    elapsed = time.monotonic() - t0
    starts = dict(rec["starts"])
    check("hedge: starts after threshold, not before",
          FLASH in starts and 0.13 <= starts[FLASH] <= 0.6, str(rec["starts"]))
    check("hedge: first text wins (hedge model)",
          model == FLASH and text == '{"reply": "fast winner"}', model)
    check("hedge: total time << primary delay", elapsed < 1.0, f"{elapsed:.2f}s")
    check("hedge: loser cancelled", rec["cancelled"] == [LITE],
          str(rec["cancelled"]))
    check("hedge: on_text only winner text, no mixing",
          seen and all(s.startswith('{"reply": "fast') for s in seen)
          and seen[-1] == text, str(seen))


async def test_fast_primary_no_hedge():
    prov, rec = mock_provider({
        LITE: (0.02, ['{"reply": "quick"}']),
        FLASH: (0.01, ['{"reply": "hedge"}']),
    })
    text, model = await prov.generate_stream(
        "p", hedge=True, hedge_after_s=0.3)
    check("fast primary: no hedge started",
          [m for m, _ in rec["starts"]] == [LITE], str(rec["starts"]))
    check("fast primary: primary reply returned",
          model == LITE and "quick" in text, model)


async def test_primary_text_before_threshold_no_hedge():
    # First text before threshold, but stream keeps going past it:
    # winner already locked, hedge must never start.
    prov = gemmod.GeminiProvider("test-key")
    starts = []

    async def fake(model, prompt, timeout=15, images=None,
                   max_output_tokens=None, json_mode=False, on_text=None):
        starts.append(model)
        on_text('{"reply": "sta')
        await asyncio.sleep(0.4)
        on_text('{"reply": "started early"}')
        return '{"reply": "started early"}'

    prov._stream_one = fake
    text, model = await prov.generate_stream(
        "p", hedge=True, hedge_after_s=0.15)
    check("early first text: hedge never starts",
          starts == [LITE] and model == LITE, str(starts))


async def test_primary_error_starts_hedge_immediately():
    prov, rec = mock_provider({
        LITE: (0.02, gemmod._StreamError("HTTP 429: quota")),
        FLASH: (0.02, ['{"reply": "rescued"}']),
    })
    t0 = time.monotonic()
    text, model = await prov.generate_stream(
        "p", hedge=True, hedge_after_s=5.0)
    check("primary error: hedge starts immediately, wins",
          model == FLASH and "rescued" in text
          and time.monotonic() - t0 < 1.0, model)


async def test_both_fail_raises():
    prov, rec = mock_provider({
        LITE: (0.05, gemmod._StreamError("HTTP 429: quota")),
        FLASH: (0.05, gemmod._StreamError("HTTP 503: down")),
    })
    try:
        await prov.generate_stream("p", hedge=True, hedge_after_s=0.1)
        check("both fail: raises", False, "no exception")
    except RuntimeError as e:
        check("both fail: raises with both errors",
              "429" in str(e) and "503" in str(e), str(e)[:120])


async def test_winner_dies_after_partial():
    prov = gemmod.GeminiProvider("test-key")

    async def fake(model, prompt, timeout=15, images=None,
                   max_output_tokens=None, json_mode=False, on_text=None):
        if model == LITE:
            await asyncio.sleep(2)
            return "slow"
        on_text('{"reply": "part')
        raise gemmod._StreamError("interrupted after 13 chars", partial=True)

    prov._stream_one = fake
    try:
        await prov.generate_stream("p", hedge=True, hedge_after_s=0.1)
        check("winner dies after partial: raises for fallback", False)
    except RuntimeError as e:
        check("winner dies after partial: raises for fallback",
              "interrupted" in str(e), str(e)[:80])


async def test_cancellation():
    prov, rec = mock_provider({
        LITE: (2.0, ["slow"]),
        FLASH: (2.0, ["slow2"]),
    })
    task = asyncio.ensure_future(
        prov.generate_stream("p", hedge=True, hedge_after_s=0.1))
    await asyncio.sleep(0.3)
    task.cancel()
    try:
        await task
        check("cancellation: propagates", False)
    except asyncio.CancelledError:
        check("cancellation: propagates, both racers cancelled",
              sorted(rec["cancelled"]) == sorted([LITE, FLASH]),
              str(rec["cancelled"]))


async def test_model_order():
    check("order: default lite first",
          gemmod.GeminiProvider("k")._model_order()[0] == LITE)
    check("order: configured model first",
          gemmod.GeminiProvider("k", FLASH)._model_order()
          == [FLASH, LITE, "gemini-3.8-flash-lite", "gemini-3-flash-preview"])
    # generate() actually calls the configured model first.
    urls = []

    def handler(request):
        urls.append(str(request.url))
        return httpx.Response(200, json={"candidates": [{"content": {
            "parts": [{"text": "ok"}]}}]})

    old = gemmod._client
    gemmod._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        text, model = await gemmod.GeminiProvider("k", FLASH).generate("p")
        check("order: generate hits configured model first",
              model == FLASH and FLASH in urls[0], urls[0])
    finally:
        gemmod._client = old


async def test_runtime_both_fail_fallback():
    # Hedged stream fails on both models -> runtime plain generate().
    user, _ = authmod.register("v073@example.com", "testpass123")
    uid = user["id"]
    rt = AgentRuntime(settings, "h1", "hey how are you",
                      authed=True, user_id=uid)
    rt.provider.key = "test-key"
    seen_kwargs = {}

    async def dying_hedged(prompt, timeout=15, **kw):
        seen_kwargs.update(kw)
        raise RuntimeError("Gemini hedged stream failed on both models")

    async def fake_generate(prompt, timeout=20, **kw):
        return json.dumps({"reply": "Fallback reply.",
                           "memory_ops": []}), "stub"

    rt.provider.generate_stream = dying_hedged
    rt.provider.generate = fake_generate
    out = await rt.run()
    check("runtime: hedge=True passed to stream",
          seen_kwargs.get("hedge") is True, str(seen_kwargs))
    check("runtime: both-fail falls back to generate",
          out["status"] == "completed" and out["result"] == "Fallback reply.",
          str(out.get("result")))
    authmod.delete_account(uid)


def test_health():
    from fastapi.testclient import TestClient
    r = TestClient(mainmod.app).get("/health")
    check("health 0.7.3", r.json().get("version") == "0.7.3", r.text[:80])


async def main():
    await test_hedge_wins()
    await test_fast_primary_no_hedge()
    await test_primary_text_before_threshold_no_hedge()
    await test_primary_error_starts_hedge_immediately()
    await test_both_fail_raises()
    await test_winner_dies_after_partial()
    await test_cancellation()
    await test_model_order()
    await test_runtime_both_fail_fallback()
    test_health()
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILURES:", FAIL)
        sys.exit(1)


asyncio.run(main())
