"""v0.7.5 tests: stale-session 401, guest login-gate (instant,
language-matched), deterministic bypass of queue/rate-limit, Postgres
storage layer (fake psycopg - no live DB on this VM).

Run: .venv/bin/python test_v075.py
Throwaway DATA_DIR, no LLM.
"""
import asyncio
import os
import shutil
import sys
import time
import types

DATA_DIR = "/tmp/cybnet-v075-test-data"
shutil.rmtree(DATA_DIR, ignore_errors=True)
os.environ["DATA_DIR"] = DATA_DIR
os.environ.pop("DATABASE_URL", None)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402
import app.main as mainmod  # noqa: E402
from app import db as dbmod  # noqa: E402
from app.fastchat import login_gate_reply, needs_tools  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def test_stale_session():
    c = TestClient(mainmod.app)
    # Token present but unknown -> immediate 401 session_expired (JSON).
    r = c.post("/tasks", json={"prompt": "hello"},
               headers={"Authorization": "Bearer stale-token-xyz"})
    check("stale token JSON -> 401 session_expired",
          r.status_code == 401 and r.json().get("code") == "session_expired",
          r.text[:120])
    # Same for multipart.
    r = c.post("/tasks", data={"prompt": "hello"},
               files={"files": ("a.txt", b"hi", "text/plain")},
               headers={"Authorization": "Bearer stale-token-xyz"})
    check("stale token multipart -> 401 session_expired",
          r.status_code == 401 and r.json().get("code") == "session_expired",
          r.text[:120])
    # x-auth-token variant too.
    r = c.post("/tasks", json={"prompt": "hello"},
               headers={"x-auth-token": "stale"})
    check("stale x-auth-token -> 401", r.status_code == 401, r.text[:80])
    # No header = guest, allowed.
    r = c.post("/tasks", json={"prompt": "hello"})
    check("guest no-header ok", r.status_code == 200, r.text[:120])
    # Valid token ok.
    r = c.post("/auth/register",
               json={"email": "v075@example.com", "password": "testpass123"})
    tok = r.json()["token"]
    r = c.post("/tasks", json={"prompt": "hello"},
               headers={"Authorization": f"Bearer {tok}"})
    check("valid token ok", r.status_code == 200, r.text[:120])
    c.delete("/auth/account", headers={"Authorization": f"Bearer {tok}"})


def test_guest_login_gate():
    c = TestClient(mainmod.app)
    cases = [
        ("i want to analyse a website security", "Sure — log in first",
         "share the website URL"),
        ("meri website ki security check karo", "Zaroor — pehle login",
         "URL bhej do"),
        ("میری ویب سائٹ کی سیکیورٹی چیک کرو", "ضرور", "URL"),
        ("scan example.com", "example.com", "allowed domains"),
        ("aaj ki news batao", "login kar lo", None),
    ]
    for prompt, frag1, frag2 in cases:
        t0 = time.time()
        r = c.post("/tasks", json={"prompt": prompt})
        dt = time.time() - t0
        j = r.json()
        res = (j.get("result") or {}).get("result", "")
        check(f"gate instant+completed: {prompt[:34]!r}",
              r.status_code == 200 and j.get("status") == "completed"
              and j["result"].get("login_required") is True
              and j["result"].get("instant") is True and dt < 2,
              f"{dt:.2f}s {res[:70]}")
        check(f"gate language/content: {prompt[:34]!r}",
              frag1 in res and (frag2 is None or frag2 in res), res[:110])
        # First poll also returns completed (task row already completed).
        g = c.get(f"/tasks/{j['task_id']}").json()
        check(f"gate first poll completed: {prompt[:24]!r}",
              g["status"] == "completed" and g["result"]["result"] == res)
    # General question about security is NOT gated.
    check("what is website security -> not tool",
          needs_tools("what is website security") is False
          and login_gate_reply("what is website security") is None)
    # Guest attachment -> gate reply, file not stored.
    r = c.post("/tasks", data={"prompt": "is file ko parho"},
               files={"files": ("a.txt", b"secret", "text/plain")})
    j = r.json()
    check("guest attachment gate",
          j.get("status") == "completed"
          and j["result"].get("login_required") is True
          and "login" in j["result"]["result"].lower().replace("log in", "login"), r.text[:140])


def test_instant_bypass():
    c = TestClient(mainmod.app)
    # 6 instant replies back-to-back: rate limit is 3/min for real tasks,
    # deterministic replies must not be throttled or queued.
    ok = 0
    t0 = time.time()
    for _ in range(6):
        r = c.post("/tasks", json={"prompt": "hello how are you"})
        j = r.json()
        if (r.status_code == 200 and j.get("status") == "completed"
                and j["result"].get("instant") is True):
            ok += 1
    check("instant bypass rate limit x6", ok == 6, f"{ok}/6")
    check("instant bypass fast", time.time() - t0 < 3,
          f"{time.time() - t0:.2f}s for 6")
    # Semaphore full of (simulated) running tasks must not delay instant.
    async def fill():
        for _ in range(3):
            await mainmod._TASK_SEM.acquire()
    asyncio.run(fill())
    try:
        t0 = time.time()
        r = c.post("/tasks", json={"prompt": "salam"})
        check("instant bypass semaphore queue",
              r.json().get("status") == "completed" and time.time() - t0 < 2,
              f"{time.time() - t0:.2f}s")
    finally:
        for _ in range(3):
            mainmod._TASK_SEM.release()


def test_health_and_auth_pages():
    c = TestClient(mainmod.app)
    h = c.get("/health").json()
    check("health 0.7.5 + db sqlite",
          h.get("version") == "0.7.5" and h.get("db") == "sqlite", str(h))
    for path in ("/login", "/signup"):
        r = c.get(path)
        check(f"{path} serves shell", r.status_code in (200, 404),
              str(r.status_code))  # 404 only if static not built locally


class _FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rowcount = 1

    def execute(self, sql, params=()):
        self.conn.executed.append((sql, params))
        return self

    def fetchone(self):
        return self.conn.next_row

    def fetchall(self):
        return self.conn.next_rows


class _FakePgConn:
    closed = False

    def __init__(self):
        self.executed = []
        self.next_row = None
        self.next_rows = []
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        return _FakeCursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


def test_postgres_layer_fake():
    fake = _FakePgConn()
    fake.next_row = ("uid1", "a@b.com", "2026-01-01")
    connect_calls = []

    def fake_connect(conninfo, connect_timeout=None):
        connect_calls.append(conninfo)
        return fake

    fake_psycopg = types.SimpleNamespace(connect=fake_connect)
    real = sys.modules.get("psycopg")
    sys.modules["psycopg"] = fake_psycopg
    os.environ["DATABASE_URL"] = "postgresql://u:p@ep-example.neon.tech/db"
    dbmod._schema_ready_for = None
    dbmod._pg_pool.clear()
    try:
        check("backend postgres when DATABASE_URL set",
              dbmod.backend_name() == "postgres")
        conn = dbmod.connect()
        schema_sql = " ".join(s for s, _ in fake.executed)
        check("pg schema auto-create all tables",
              all(t in schema_sql for t in
                  ("users", "sessions", "user_data", "memories",
                   "allowed_extra", "tasks")) and "BIGSERIAL" in schema_sql,
              schema_sql[:120])
        check("neon sslmode=require appended",
              "sslmode=require" in connect_calls[0])
        fake.executed.clear()
        conn.execute("INSERT INTO users VALUES (?,?,?,datetime('now'))",
                     ("u1", "a@b.com", "hash"))
        sql, params = fake.executed[-1]
        check("pg placeholder + datetime translation",
              "%s" in sql and "?" not in sql and "to_char(now()" in sql
              and params == ("u1", "a@b.com", "hash"), sql)
        conn.execute("INSERT OR IGNORE INTO allowed_extra VALUES (?)",
                     ("example.com",))
        sql, _ = fake.executed[-1]
        check("pg insert-or-ignore translation",
              "ON CONFLICT (domain) DO NOTHING" in sql, sql)
        conn.execute("SELECT id FROM memories WHERE user_id=? "
                     "ORDER BY created_at DESC, rowid DESC LIMIT ?", ("u1", 20))
        sql, _ = fake.executed[-1]
        check("pg rowid->seq translation", "seq DESC" in sql, sql)
        conn.commit()
        conn.close()
        check("pg close returns conn to pool",
              len(dbmod._pg_pool) == 1 and not fake.closed)
        # Auth path runs over the fake PG connection end to end.
        from app import auth as authmod
        fake.next_row = None  # no existing user
        # register: SELECT (None) -> INSERT user -> INSERT session ->
        # SELECT created (None ok)
        user, token = authmod.register("pg@example.com", "testpass123")
        check("register over postgres layer", bool(token)
              and user["email"] == "pg@example.com")
        sqls = " ".join(s for s, _ in fake.executed)
        check("register wrote users+sessions via pg",
              "INSERT INTO users" in sqls and "INSERT INTO sessions" in sqls)
    finally:
        os.environ.pop("DATABASE_URL", None)
        dbmod._schema_ready_for = None
        dbmod._pg_pool.clear()
        if real is not None:
            sys.modules["psycopg"] = real
        else:
            sys.modules.pop("psycopg", None)
    check("backend sqlite when DATABASE_URL unset",
          dbmod.backend_name() == "sqlite")


def test_library_settings_blob():
    c = TestClient(mainmod.app)
    r = c.post("/auth/register",
               json={"email": "v075lib@example.com", "password": "testpass123"})
    tok = r.json()["token"]
    h = {"Authorization": f"Bearer {tok}"}
    lib = [{"id": "i1", "name": "a.png", "kind": "image", "size": 10,
            "ts": 123, "chatId": None, "favorite": True, "folder": "",
            "thumb": "data:image/png;base64,AAAA",
            "dataUrl": "data:image/png;base64,BBBB"},
           {"id": "i2", "name": "evil", "thumb": "https://x/y.png"}]
    r = c.post("/user/settings", json={"settings": {"library": lib}}, headers=h)
    saved = r.json()["settings"].get("library", [])
    check("library saved in settings blob", len(saved) == 2
          and saved[0]["thumb"].startswith("data:"), str(saved)[:120])
    check("library non-data thumb dropped", "thumb" not in saved[1])
    r = c.get("/user/settings", headers=h)
    check("library round-trips from server",
          r.json()["settings"]["library"][0]["name"] == "a.png")
    c.delete("/auth/account", headers=h)


def main():
    test_stale_session()
    test_guest_login_gate()
    test_instant_bypass()
    test_health_and_auth_pages()
    test_postgres_layer_fake()
    test_library_settings_blob()
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILURES:", FAIL)
        sys.exit(1)


main()
