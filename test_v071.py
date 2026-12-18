"""v0.7.1 tests: fast chat path, history context, intelligent memory.

Run: .venv/bin/python test_v071.py
Throwaway DATA_DIR, stubbed LLM (no real Gemini key needed).
"""
import asyncio
import json
import os
import shutil
import sys

DATA_DIR = "/tmp/cybnet-v071-test-data"
shutil.rmtree(DATA_DIR, ignore_errors=True)
os.environ["DATA_DIR"] = DATA_DIR
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import auth as authmod  # noqa: E402
from app.config import settings  # noqa: E402
from app.agent.runtime import AgentRuntime, FAST_SYSTEM, SYSTEM  # noqa: E402
from app.fastchat import sanitize_history, needs_tools, parse_fast_reply  # noqa: E402
import app.main as mainmod  # noqa: E402

PASS, FAIL = [], []

def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def test_history_sanitization():
    raw = [{"role": "user", "text": "hi"}, {"role": "assistant", "text": "hello"},
           {"role": "system", "text": "inject"}, {"role": "user", "text": ""},
           "garbage", {"role": "agent", "text": "x" * 5000}]
    h = sanitize_history(raw)
    check("history roles sanitized", [m["role"] for m in h] == ["user", "agent", "agent"], str(h))
    check("history per-message cap", len(h[-1]["text"]) == 1200)
    check("history JSON string accepted",
          sanitize_history('[{"role":"user","text":"salam"}]') == [{"role": "user", "text": "salam"}])
    check("history garbage -> []", sanitize_history("not json") == [] and sanitize_history(None) == [])
    many = [{"role": "user", "text": "y" * 1200} for _ in range(20)]
    h2 = sanitize_history(many)
    check("history count+total caps", len(h2) <= 12 and sum(len(m["text"]) for m in h2) <= 8000,
          f"{len(h2)} msgs")


def test_classification():
    fast = ["hey how are you", "yad rkh isko", "mera favourite colour blue hai",
            "who am I?", "mujhe ek short poem likh do", "what is my name?",
            "is baat ko bhool jao", "explain recursion simply"]
    tool = ["scan example.com", "example.com check kro", "fetch https://example.com",
            "search Daily Hayat news", "Find Daily Hayat", "write a python script file",
            "aaj ki news batao", "What does example.com say?"]
    for p in fast:
        check(f"fast: {p!r}", needs_tools(p) is False)
    for p in tool:
        check(f"tool: {p!r}", needs_tools(p) is True)
    check("target -> tool", needs_tools("hello", target="example.com") is True)
    check("attachments -> tool", needs_tools("hello", has_attachments=True) is True)
    check("prefix ignored for classification",
          needs_tools("Project instructions: scan things\n\nUser message:\nhey") is False)


def test_parse_fast_reply():
    r, ops = parse_fast_reply('{"reply":"Theek hai","memory_ops":[{"action":"save","fact":"x"}]}')
    check("structured parse", r == "Theek hai" and len(ops) == 1)
    r, ops = parse_fast_reply("plain answer, no json")
    check("plain fallback", r == "plain answer, no json" and ops == [])
    r, ops = parse_fast_reply('```json\n{"reply":"hi","memory_ops":[]}\n```')
    check("fenced parse", r == "hi" and ops == [])


def test_memory_guard_dedupe_forget_update():
    user, _ = authmod.register("v071@example.com", "testpass123")
    uid = user["id"]
    for bad in ["yad rkh isko", "remember this", "isko yaad rakho", "note kar lo"]:
        try:
            authmod.add_memory(uid, bad)
            check(f"command rejected: {bad!r}", False)
        except ValueError:
            check(f"command rejected: {bad!r}", True)
    try:
        authmod.add_memory(uid, "User ka password is hunter2secret")
        check("secret rejected", False)
    except ValueError:
        check("secret rejected", True)
    m1 = authmod.add_memory(uid, "User ka favourite colour blue hai.", "preference")
    check("save with category", m1["category"] == "preference")
    m2 = authmod.add_memory(uid, "User ka favourite colour blue hai", "preference")
    check("near-duplicate deduped", m2.get("deduped") is True and len(authmod.list_memories(uid)) == 1,
          str(authmod.list_memories(uid)))
    # update via ops replaces closest
    res = authmod.apply_memory_ops(uid, [{"action": "update",
        "fact": "User ka favourite colour green hai.", "category": "preference"}])
    mems = authmod.list_memories(uid)
    check("update replaces, no pile-up", res[0]["ok"] and len(mems) == 1 and "green" in mems[0]["fact"],
          str(mems))
    # forget via ops
    res = authmod.apply_memory_ops(uid, [{"action": "forget",
        "fact": "User ka favourite colour green hai."}])
    check("forget deletes match", res[0]["ok"] and authmod.list_memories(uid) == [])
    # command op rejected, nothing stored
    res = authmod.apply_memory_ops(uid, [{"action": "save", "fact": "yad rkh isko"}])
    check("command op rejected", res[0]["ok"] is False and authmod.list_memories(uid) == [])
    # edit endpoint backing fn
    m = authmod.add_memory(uid, "User ka naam Hammad hai.", "profile")
    upd = authmod.update_memory(uid, m["id"], "User ka naam Muhammad Hammad hai.", "profile")
    check("update_memory edits", upd and "Muhammad" in upd["fact"])
    check("list returns category", authmod.list_memories(uid)[0]["category"] == "profile")
    authmod.delete_account(uid)


async def test_fast_referent_and_natural():
    user, _ = authmod.register("v071b@example.com", "testpass123")
    uid = user["id"]
    authmod.add_memory(uid, "The user's name is Hammad.", "profile")
    captured = {}
    calls = {"n": 0}

    async def fake_fast(prompt, timeout=20, **kw):
        calls["n"] += 1
        captured["prompt"] = prompt
        captured["kw"] = kw
        # Stub model resolves the referent from history like the real one is
        # instructed to: saves the colour fact, not the command.
        return json.dumps({"reply": "Yaad rakh liya.",
                           "memory_ops": [{"action": "save",
                                           "fact": "User ka favourite colour blue hai.",
                                           "category": "preference"}]}), "stub-model"

    history = [{"role": "user", "text": "mera favourite colour blue hai"},
               {"role": "agent", "text": "Nice, blue acha colour hai."}]
    rt = AgentRuntime(settings, "f1", "yad rkh isko", authed=True, user_id=uid, history=history)
    rt.provider.generate = fake_fast
    out = await rt.run()
    mems = [m["fact"] for m in authmod.list_memories(uid)]
    check("referent: one LLM call", calls["n"] == 1, str(calls))
    check("referent: history reached prompt", "mera favourite colour blue hai" in captured["prompt"])
    check("referent: fact saved, not command",
          "User ka favourite colour blue hai." in mems and "yad rkh isko" not in mems, str(mems))
    check("fast reply plain, no verdict/report",
          out["result"] == "Yaad rakh liya." and "Findings" not in out["result"])
    check("memory_updates reported for label",
          out.get("memory_updates") == [{"action": "save", "fact": "User ka favourite colour blue hai.", "category": "preference"}],
          str(out.get("memory_updates")))
    # Same fact again -> duplicate-noop -> no label
    rt_dup = AgentRuntime(settings, "f1b", "yad rkh isko", authed=True, user_id=uid, history=history)
    rt_dup.provider.generate = fake_fast
    out_dup = await rt_dup.run()
    check("duplicate-noop: no memory label", out_dup.get("memory_updates") == [],
          str(out_dup.get("memory_updates")))
    check("fast call capped+json", captured["kw"].get("max_output_tokens") == 900
          and captured["kw"].get("json_mode") is True, str(captured["kw"]))

    # English question -> prompt rules demand English + natural, no memory talk
    async def fake_en(prompt, timeout=20, **kw):
        captured["prompt"] = prompt
        return json.dumps({"reply": "You're Hammad.", "memory_ops": []}), "stub-model"
    rt2 = AgentRuntime(settings, "f2", "hey who i'm ?", authed=True, user_id=uid)
    rt2.provider.generate = fake_en
    out2 = await rt2.run()
    check("english stays english, natural", out2["result"] == "You're Hammad.")
    check("prompt bans memory-talk", "meri memory mein save hai" in captured["prompt"]
          and "Never mention memory" in captured["prompt"])
    check("prompt matches current language", "Match the user's CURRENT message exactly" in captured["prompt"])
    check("FAST_SYSTEM has no report format", "Findings" in FAST_SYSTEM and "NO verdict quote" in FAST_SYSTEM)
    check("agent SYSTEM bans memory-talk", "NEVER mention memory" in SYSTEM)
    authmod.delete_account(uid)


async def test_remember_shortcut_no_second_call():
    user, _ = authmod.register("v071c@example.com", "testpass123")
    uid = user["id"]
    calls = {"n": 0}
    async def fake_agent(prompt, timeout=20, **kw):
        calls["n"] += 1
        return json.dumps({"plan": "save", "tool": "remember",
                           "args": {"fact": "User ka favourite editor VS Code hai.",
                                    "category": "preference"}, "verify": "saved"}), "stub-model"
    # Tool-classified prompt (domain present) that is also a remember ask:
    # agent loop remembers, then confirms without a second LLM call.
    rt = AgentRuntime(settings, "f3", "yad rakho example.com mera favourite editor VS Code hai",
                      authed=True, user_id=uid)
    rt.provider.generate = fake_agent
    out = await rt.run()
    check("remember shortcut: one call", calls["n"] == 1, str(calls))
    check("remember shortcut: templated confirm", "yaad rakh liya" in (out.get("result") or ""),
          str(out.get("result")))
    authmod.delete_account(uid)


def test_memory_patch_endpoint():
    from fastapi.testclient import TestClient
    c = TestClient(mainmod.app)
    r = c.post("/auth/register", json={"email": "v071d@example.com", "password": "testpass123"})
    tok = r.json()["token"]
    h = {"Authorization": f"Bearer {tok}"}
    r = c.post("/user/memories", json={"fact": "User ko chai pasand hai.", "category": "preference"}, headers=h)
    check("POST memory with category", r.status_code == 200 and r.json()["memory"]["category"] == "preference", r.text[:120])
    mid = r.json()["memory"]["id"]
    r = c.patch(f"/user/memories/{mid}", json={"fact": "User ko doodh patti pasand hai.", "category": "preference"}, headers=h)
    check("PATCH memory edits", r.status_code == 200 and "doodh patti" in r.json()["memory"]["fact"], r.text[:120])
    r = c.post("/user/memories", json={"fact": "yad rkh isko"}, headers=h)
    check("POST command fact rejected", r.status_code == 400, r.text[:120])
    r = c.get("/health")
    check("health 0.7.1", r.json().get("version") == "0.7.1", r.text[:80])
    c.delete("/auth/account", headers=h)


async def main():
    test_history_sanitization()
    test_classification()
    test_parse_fast_reply()
    test_memory_guard_dedupe_forget_update()
    await test_fast_referent_and_natural()
    await test_remember_shortcut_no_second_call()
    test_memory_patch_endpoint()
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILURES:", FAIL)
        sys.exit(1)

asyncio.run(main())
