"""v0.7.4 tests: instant deterministic replies + raw-JSON leak guard.

Run: .venv/bin/python test_v074.py
Throwaway DATA_DIR, no LLM: instant path must never call the provider.
"""
import asyncio
import os
import shutil
import sys
import time

DATA_DIR = "/tmp/cybnet-v074-test-data"
shutil.rmtree(DATA_DIR, ignore_errors=True)
os.environ["DATA_DIR"] = DATA_DIR
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import auth as authmod  # noqa: E402
from app.config import settings  # noqa: E402
from app.agent.runtime import AgentRuntime  # noqa: E402
from app.fastchat import instant_reply, parse_fast_reply, detect_language  # noqa: E402
import app.main as mainmod  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


MEM = [{"fact": "The user's name is Hammad.", "category": "profile"}]


def test_instant_positives():
    cases = [
        ("hello", "en"), ("hi", "en"), ("hey avin", "en"),
        ("hello how are you", "en"), ("how are you?", "en"),
        ("salam", "roman"), ("assalam o alaikum", "roman"),
        ("kese ho", "roman"), ("kya haal hai", "roman"),
        ("السلام علیکم", "ur-script"), ("آپ کیسے ہیں", "ur-script"),
        ("who are you", "en"), ("tum kon ho", "roman"),
        ("who am i", "en"), ("main kon hun", "roman"),
        ("thanks", "en"), ("shukriya", "roman"), ("شکریہ", "ur-script"),
        ("bye", "en"), ("allah hafiz", "roman"),
        ("ok", "en"), ("acha", "roman"), ("theek hai", "roman"),
        ("what can you do", "en"), ("tum kya kar sakte ho", "roman"),
    ]
    for msg, lang in cases:
        r = instant_reply(msg, memories=MEM, seed="t")
        check(f"instant: {msg!r}", bool(r), repr(r))
        check(f"lang: {msg!r} -> {lang}", detect_language(msg) == lang,
              detect_language(msg))
    check("who am i uses known name, no memory mention",
          "Hammad" in instant_reply("who am i", memories=MEM, seed="t")
          and "memory" not in instant_reply("who am i", memories=MEM, seed="t").lower())
    check("who am i profile_name wins",
          "Ali" in instant_reply("who am i", memories=MEM,
                                 profile_name="Ali", seed="t"))
    check("who am i unknown asks name",
          "name" in instant_reply("who am i", memories=[], seed="t").lower())
    check("roman who-am-i answers roman",
          "Hammad" in instant_reply("main kon hun", memories=MEM, seed="t")
          and any(w in instant_reply("main kon hun", memories=MEM, seed="t") for w in ("ho", "hain")))
    check("prefix context ignored",
          bool(instant_reply("About the user: x\n\nUser message:\nhello", seed="t")))


def test_instant_negatives():
    cases = [
        "hello, scan example.com",
        "hello how are you, mujhe kahani sunao",
        "salam, aaj ki news batao",
        "thanks, ab ek poem likho",
        "ok scan kar do example.com",
        "who are you and what is the capital of France",
        "acha ye batao kal mausam kesa hoga",
        "mera favourite colour blue hai",
        "yad rkh isko",
        "explain recursion",
        "",
    ]
    for msg in cases:
        check(f"not instant: {msg!r}",
              instant_reply(msg, memories=MEM, seed="t") is None,
              repr(instant_reply(msg, memories=MEM, seed="t")))


def test_parse_leak_guard():
    # Live bug: truncated JSON shown raw to the user.
    r, ops = parse_fast_reply('{"reply": "Ek dafa ka zikr hai, ek badshah tha')
    check("truncated reply extracted", r == "Ek dafa ka zikr hai, ek badshah tha", repr(r))
    check("truncated ops empty", ops == [])
    r, _ = parse_fast_reply('{"reply": "Theek hai", "memory_ops": [{"action": "save"')
    check("complete reply, truncated ops stripped", r == "Theek hai", repr(r))
    r, _ = parse_fast_reply('```json\n{"reply": "Salam dost')
    check("fenced truncated extracted", r == "Salam dost", repr(r))
    r, _ = parse_fast_reply('{"reply": "line1\\nline2 \\"quoted\\"')
    check("escapes in truncated reply", r == 'line1\nline2 "quoted"', repr(r))
    r, _ = parse_fast_reply('{"memory_ops": []}')
    check("json without reply -> empty, never raw", r == "", repr(r))
    r, ops = parse_fast_reply('{"reply":"ok","memory_ops":[{"action":"save","fact":"x"}]}')
    check("valid json still parses with ops", r == "ok" and len(ops) == 1)
    r, _ = parse_fast_reply("plain answer")
    check("plain text unchanged", r == "plain answer")


async def test_runtime_instant_no_llm():
    user, _ = authmod.register("v074@example.com", "testpass123")
    uid = user["id"]
    authmod.add_memory(uid, "The user's name is Hammad.", "profile")
    calls = {"n": 0}

    async def boom(prompt, timeout=15, **kw):
        calls["n"] += 1
        raise AssertionError("LLM must not be called for instant reply")

    for msg in ("hello how are you", "main kon hun", "shukriya"):
        rt = AgentRuntime(settings, f"inst-{msg}", msg, authed=True, user_id=uid)
        rt.provider.generate = boom
        if hasattr(rt.provider, "generate_stream"):
            rt.provider.generate_stream = boom
        t0 = time.monotonic()
        out = await rt.run()
        elapsed = time.monotonic() - t0
        check(f"runtime instant: {msg!r}",
              out["status"] == "completed" and bool(out["result"])
              and out["memory_updates"] == [], str(out.get("result")))
        check(f"runtime instant fast: {msg!r}", elapsed < 0.1, f"{elapsed:.3f}s")
    check("provider never called", calls["n"] == 0)
    authmod.delete_account(uid)


def test_health():
    from fastapi.testclient import TestClient
    c = TestClient(mainmod.app)
    r = c.get("/health")
    check("health 0.7.4", r.json().get("version") == "0.7.4", r.text[:80])


async def main():
    test_instant_positives()
    test_instant_negatives()
    test_parse_leak_guard()
    await test_runtime_instant_no_llm()
    test_health()
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILURES:", FAIL)
        sys.exit(1)


asyncio.run(main())
