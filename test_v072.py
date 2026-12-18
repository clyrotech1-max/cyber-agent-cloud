"""v0.7.2 tests: streaming partial replies + already-known memory polish.

Run: .venv/bin/python test_v072.py
Throwaway DATA_DIR, stubbed LLM / mock transport (no real Gemini key).
"""
import asyncio
import json
import os
import shutil
import sys

DATA_DIR = "/tmp/cybnet-v072-test-data"
shutil.rmtree(DATA_DIR, ignore_errors=True)
os.environ["DATA_DIR"] = DATA_DIR
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import httpx  # noqa: E402
from app import auth as authmod  # noqa: E402
from app.config import settings  # noqa: E402
from app.agent.runtime import AgentRuntime, FAST_SYSTEM  # noqa: E402
from app.fastchat import (extract_partial_reply, already_known_referent,  # noqa: E402
                          is_clarification_reply)
from app.providers import gemini as gemmod  # noqa: E402
import app.main as mainmod  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def test_extractor_chunked():
    reply = 'Salam "Hammad"!\nBlue \\ path — السلام 😀 end'
    full = json.dumps({"reply": reply, "memory_ops": []}, ensure_ascii=True)
    # Every possible chunk boundary: never raises, always a prefix of the
    # final reply, and monotonically grows.
    prev = ""
    ok = True
    for i in range(len(full) + 1):
        got = extract_partial_reply(full[:i])
        if not reply.startswith(got) or not got.startswith(prev):
            ok = False
            print("  boundary", i, repr(got), "prev", repr(prev))
            break
        prev = got
    check("extractor: all chunk boundaries prefix+monotonic", ok)
    check("extractor: complete JSON -> full reply",
          extract_partial_reply(full) == reply)
    check("extractor: before reply key -> ''",
          extract_partial_reply('{"mem') == "" and extract_partial_reply("") == "")
    check("extractor: partial escape held back",
          extract_partial_reply('{"reply": "abc\\') == "abc")
    check("extractor: partial \\u held back",
          extract_partial_reply('{"reply": "abc\\u06') == "abc")
    check("extractor: unicode escape decoded",
          extract_partial_reply('{"reply": "\\u0627\\u0644') == "ال")
    check("extractor: surrogate pair decoded",
          extract_partial_reply('{"reply": "\\ud83d\\ude00x') == "😀x")
    check("extractor: lone high surrogate held back",
          extract_partial_reply('{"reply": "a\\ud83d') == "a")
    check("extractor: memory_ops never leaks into partial",
          extract_partial_reply(
              '{"reply": "hi", "memory_ops": [{"fact": "secret"}]}') == "hi")


async def test_provider_sse():
    chunks = ['{"reply": "Salam ', 'Hammad! ', 'Kese ho?", "memory_ops": []}']
    body = "".join(
        "data: " + json.dumps({"candidates": [{"content": {"parts": [
            {"text": c}]}}]}) + "\r\n\r\n" for c in chunks)
    body += "data: [DONE]\n\n"
    seen_urls = []

    def handler(request):
        seen_urls.append(str(request.url))
        payload = json.loads(request.content)
        assert payload["generationConfig"]["maxOutputTokens"] == 700
        assert payload["generationConfig"]["thinkingConfig"] == {
            "thinkingLevel": "minimal"}
        assert payload["generationConfig"]["responseMimeType"] == "application/json"
        return httpx.Response(200, text=body,
                              headers={"Content-Type": "text/event-stream"})

    old = gemmod._client
    gemmod._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        partials = []
        prov = gemmod.GeminiProvider("test-key")
        text, model = await prov.generate_stream(
            "prompt", timeout=15, max_output_tokens=700, json_mode=True,
            on_text=partials.append)
        check("sse: streamGenerateContent?alt=sse hit",
              "streamGenerateContent?alt=sse" in seen_urls[0], seen_urls[0])
        check("sse: accumulated text", text == "".join(chunks), repr(text))
        check("sse: on_text grew per chunk",
              len(partials) == 3 and partials[-1] == text
              and partials[0] == chunks[0])
        check("sse: model reported", model == "gemini-3.5-flash-lite")
        # HTTP error on first model -> falls through to next model.
        calls = {"n": 0}

        def flaky(request):
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, json={"error": {"message": "quota"}})
            return httpx.Response(200, text=body)

        gemmod._client = httpx.AsyncClient(transport=httpx.MockTransport(flaky))
        text2, model2 = await prov.generate_stream("prompt", on_text=None)
        check("sse: 429 falls through to next model",
              text2 == text and model2 == "gemini-3.8-flash", model2)
    finally:
        gemmod._client = old


async def test_runtime_partial_and_fallback():
    user, _ = authmod.register("v072@example.com", "testpass123")
    uid = user["id"]
    full = json.dumps({"reply": "Salam Hammad, kese ho?",
                       "memory_ops": []})

    async def fake_stream(prompt, timeout=15, **kw):
        assert kw.get("max_output_tokens") == 700 and kw.get("json_mode")
        acc = ""
        for piece in [full[:15], full[15:35], full[35:]]:
            acc += piece
            kw["on_text"](acc)
        return full, "stub-stream"

    rt = AgentRuntime(settings, "s1", "hey how are you", authed=True, user_id=uid)
    rt.provider.key = "test-key"
    rt.provider.generate_stream = fake_stream
    partials = []
    out = await rt.run(on_partial=partials.append)
    check("runtime: partials emitted growing",
          len(partials) >= 2 and partials[-1] == "Salam Hammad, kese ho?",
          str(partials))
    check("runtime: partial_text final", rt.partial_text == "Salam Hammad, kese ho?")
    check("runtime: final result intact", out["result"] == "Salam Hammad, kese ho?")

    # Stream dies mid-way -> plain generate fallback, reply never lost.
    async def dying_stream(prompt, timeout=15, **kw):
        kw["on_text"]('{"reply": "partial gar')
        raise RuntimeError("stream interrupted")

    async def fake_generate(prompt, timeout=20, **kw):
        return json.dumps({"reply": "Full reply here.", "memory_ops": []}), "stub"

    rt2 = AgentRuntime(settings, "s2", "hey", authed=True, user_id=uid)
    rt2.provider.key = "test-key"
    rt2.provider.generate_stream = dying_stream
    rt2.provider.generate = fake_generate
    out2 = await rt2.run()
    check("runtime: stream failure falls back to generate",
          out2["status"] == "completed" and out2["result"] == "Full reply here.",
          str(out2.get("result")))
    authmod.delete_account(uid)


async def test_already_known_polish():
    user, _ = authmod.register("v072b@example.com", "testpass123")
    uid = user["id"]
    authmod.add_memory(uid, "User ka favourite colour blue hai.", "preference")
    history = [{"role": "user", "text": "mera favourite colour blue hai"},
               {"role": "agent", "text": "Nice!"}]
    check("already_known_referent true",
          already_known_referent(history, authmod.list_memories(uid)) is True)
    check("already_known_referent false without match",
          already_known_referent(
              [{"role": "user", "text": "kal meeting hai"}],
              authmod.list_memories(uid)) is False)
    check("clarification detector",
          is_clarification_reply("Kya yaad rakhna hai?") is True
          and is_clarification_reply("Yaad rakh liya.") is False)
    check("prompt: already-known confirm rule",
          "ALREADY in" in FAST_SYSTEM and "Yaad hai, fikar na karo." in FAST_SYSTEM)

    # Even if the model still asks, runtime replaces with natural confirm:
    # no duplicate save, no memory_updates label.
    async def fake_clarify(prompt, timeout=20, **kw):
        return json.dumps({"reply": "Kya yaad rakhna hai?",
                           "memory_ops": []}), "stub"

    rt = AgentRuntime(settings, "s3", "yad rkh isko", authed=True,
                      user_id=uid, history=history)
    rt.provider.generate = fake_clarify
    out = await rt.run()
    check("already-known: natural confirm, no question",
          out["result"] == "Yaad hai, fikar na karo.", str(out.get("result")))
    check("already-known: no duplicate, no label",
          len(authmod.list_memories(uid)) == 1
          and out.get("memory_updates") == [])
    authmod.delete_account(uid)


def test_get_task_partial():
    from fastapi.testclient import TestClient
    c = TestClient(mainmod.app)
    r = c.get("/health")
    check("health 0.7.3", r.json().get("version") == "0.7.3", r.text[:80])
    # Simulate a running task with streaming partial.
    conn = mainmod.db()
    conn.execute("INSERT OR REPLACE INTO tasks VALUES (?,?,?,?,datetime('now'))",
                 ("partialtest1", "hey", "running", ""))
    conn.commit(); conn.close()

    class FakeRT:
        partial_text = "Salam Ham"
    mainmod.runtimes["partialtest1"] = FakeRT()
    r = c.get("/tasks/partialtest1")
    check("GET running task returns partial",
          r.json().get("partial") == "Salam Ham", r.text[:120])
    conn = mainmod.db()
    conn.execute("UPDATE tasks SET status='completed', result=? WHERE id=?",
                 (json.dumps({"status": "completed", "result": "done"}),
                  "partialtest1"))
    conn.commit(); conn.close()
    r = c.get("/tasks/partialtest1")
    check("GET completed task partial empty",
          r.json().get("partial") == "", r.text[:120])
    del mainmod.runtimes["partialtest1"]


async def main():
    test_extractor_chunked()
    await test_provider_sse()
    await test_runtime_partial_and_fallback()
    await test_already_known_polish()
    test_get_task_partial()
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILURES:", FAIL)
        sys.exit(1)


asyncio.run(main())
