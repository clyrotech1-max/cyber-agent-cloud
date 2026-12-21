"""Unified storage layer (v0.7.5): Postgres when DATABASE_URL is set,
SQLite file otherwise.

Why: Render Free disk is ephemeral - every redeploy wiped users,
sessions, chats, settings, memories and added domains (the stale-session
bug). With DATABASE_URL pointing at a persistent Postgres (Neon free
tier), ALL account data survives redeploys and the user can log in from
anywhere and find their chats. Without it (local dev, tests) the app
keeps using the SQLite file exactly as before.

The connection string is read ONLY from the DATABASE_URL environment
variable (Render env) - never hardcode it, never log it.

Callers keep writing SQLite-flavoured SQL with ? placeholders; this
layer translates for Postgres (placeholders, datetime('now'),
INSERT OR IGNORE, rowid ordering). Schema is auto-created idempotently
on first use.
"""
import os
import sqlite3
import threading

_lock = threading.Lock()
_schema_ready_for = None  # backend key the schema was created on
_pg_pool = []             # idle psycopg connections (small, Render Free)
_PG_POOL_MAX = 4


def database_url():
    return (os.environ.get("DATABASE_URL") or "").strip()


def backend_name():
    return "postgres" if database_url() else "sqlite"


def _data_dir():
    return os.environ.get("DATA_DIR", "data")


def _pg_conninfo(url):
    # Neon URLs usually carry sslmode=require already; add it when the
    # host is not local so a bare URL still connects securely.
    if "sslmode=" not in url and "localhost" not in url and "127.0.0.1" not in url:
        url += ("&" if "?" in url else "?") + "sslmode=require"
    return url


def _translate(sql):
    """SQLite-flavoured SQL -> Postgres."""
    sql = sql.replace("?", "%s")
    sql = sql.replace("datetime('now')",
                      "to_char(now() at time zone 'utc', 'YYYY-MM-DD HH24:MI:SS')")
    sql = sql.replace("INSERT OR IGNORE INTO", "INSERT INTO")
    if "INSERT INTO allowed_extra" in sql and "ON CONFLICT" not in sql:
        sql += " ON CONFLICT (domain) DO NOTHING"
    sql = sql.replace("rowid DESC", "seq DESC")
    return sql


_SCHEMA = [
    "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE, pw_hash TEXT, created TEXT, plan TEXT DEFAULT 'free')",
    "CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id TEXT, created INTEGER, expires INTEGER)",
    "CREATE TABLE IF NOT EXISTS user_data (user_id TEXT, key TEXT, value TEXT, PRIMARY KEY (user_id, key))",
    "CREATE TABLE IF NOT EXISTS memories (id TEXT PRIMARY KEY, user_id TEXT, fact TEXT, created_at TEXT, updated_at TEXT, category TEXT DEFAULT 'fact'{seq})",
    "CREATE TABLE IF NOT EXISTS allowed_extra (domain TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, prompt TEXT, status TEXT, result TEXT, created TEXT)",
    "CREATE TABLE IF NOT EXISTS generated_files (id TEXT PRIMARY KEY, user_id TEXT, task_id TEXT, name TEXT, mime TEXT, size INTEGER, data_b64 TEXT, created TEXT)",
    "CREATE TABLE IF NOT EXISTS scheduled_tasks (id TEXT PRIMARY KEY, user_id TEXT, prompt TEXT, at_ms BIGINT, repeat TEXT DEFAULT 'none', paused INTEGER DEFAULT 0, done INTEGER DEFAULT 0, last_run BIGINT, last_status TEXT DEFAULT '', last_error TEXT DEFAULT '', chat_id TEXT DEFAULT '', running INTEGER DEFAULT 0, created BIGINT, updated BIGINT)",
    "CREATE TABLE IF NOT EXISTS paper_accounts (user_id TEXT PRIMARY KEY, cash DOUBLE PRECISION DEFAULT 10000, created BIGINT, updated BIGINT)",
    "CREATE TABLE IF NOT EXISTS paper_positions (user_id TEXT, symbol TEXT, qty DOUBLE PRECISION, avg_price DOUBLE PRECISION, PRIMARY KEY (user_id, symbol))",
    "CREATE TABLE IF NOT EXISTS paper_trades (id TEXT PRIMARY KEY, user_id TEXT, symbol TEXT, side TEXT, qty DOUBLE PRECISION, price DOUBLE PRECISION, fee DOUBLE PRECISION, pnl DOUBLE PRECISION DEFAULT 0, note TEXT DEFAULT '', created BIGINT)",
    "CREATE TABLE IF NOT EXISTS journal_entries (id TEXT PRIMARY KEY, user_id TEXT, title TEXT, body TEXT, created BIGINT)",
    "CREATE TABLE IF NOT EXISTS cyber_checks (id TEXT PRIMARY KEY, user_id TEXT, host TEXT, score INTEGER, grade TEXT, report TEXT, created BIGINT)",
    "CREATE TABLE IF NOT EXISTS notifications (id TEXT PRIMARY KEY, user_id TEXT, title TEXT, body TEXT, kind TEXT DEFAULT 'info', chat_id TEXT DEFAULT '', is_read INTEGER DEFAULT 0, created BIGINT)",
]


class _Conn:
    """Thin wrapper giving both backends the sqlite3-ish interface the
    codebase already uses: execute().fetchone()/fetchall(), rowcount,
    commit(), close(). For Postgres, close() returns the connection to
    the pool (rolling back any uncommitted read transaction)."""

    def __init__(self, raw, is_pg):
        self._raw = raw
        self._pg = is_pg
        self._closed = False

    def execute(self, sql, params=()):
        if self._pg:
            cur = self._raw.cursor()
            cur.execute(_translate(sql), tuple(params))
            return cur
        return self._raw.execute(sql, tuple(params))

    def commit(self):
        self._raw.commit()

    def close(self):
        if self._closed:
            return
        self._closed = True
        if not self._pg:
            self._raw.close()
            return
        try:
            self._raw.rollback()  # end any open read txn; no-op if committed
        except Exception:
            try:
                self._raw.close()
            except Exception:
                pass
            return
        with _lock:
            if len(_pg_pool) < _PG_POOL_MAX:
                _pg_pool.append(self._raw)
                return
        try:
            self._raw.close()
        except Exception:
            pass


def _connect_raw():
    url = database_url()
    if url:
        import psycopg  # only needed when DATABASE_URL is set
        with _lock:
            while _pg_pool:
                conn = _pg_pool.pop()
                if not conn.closed:
                    return conn, True
        # prepare_threshold=None: Neon pooler is PgBouncer in transaction
        # mode - server-side prepared statements break across pooled
        # connections (register 500 on v0.7.8). Disable them.
        return psycopg.connect(_pg_conninfo(url), connect_timeout=10,
                               prepare_threshold=None), True
    os.makedirs(_data_dir(), exist_ok=True)
    conn = sqlite3.connect(os.path.join(_data_dir(), "tasks.db"), timeout=10)
    return conn, False


def connect():
    """Open a connection (schema auto-created once per backend)."""
    global _schema_ready_for
    raw, is_pg = _connect_raw()
    conn = _Conn(raw, is_pg)
    key = "postgres" if is_pg else os.path.join(_data_dir(), "tasks.db")
    if _schema_ready_for != key:
        with _lock:
            if _schema_ready_for != key:
                for stmt in _SCHEMA:
                    conn.execute(stmt.format(
                        seq=", seq BIGSERIAL" if is_pg else ""))
                if is_pg:
                    conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS plan TEXT DEFAULT 'free'")
                if not is_pg:
                    ucols = [r[1] for r in conn.execute(
                        "PRAGMA table_info(users)").fetchall()]
                    if "plan" not in ucols:
                        conn.execute(
                            "ALTER TABLE users ADD COLUMN plan TEXT DEFAULT 'free'")
                    # Additive migration for pre-v0.7.1 SQLite files.
                    cols = [r[1] for r in conn.execute(
                        "PRAGMA table_info(memories)").fetchall()]
                    if "category" not in cols:
                        conn.execute(
                            "ALTER TABLE memories ADD COLUMN category TEXT DEFAULT 'fact'")
                conn.commit()
                _schema_ready_for = key
    return conn
