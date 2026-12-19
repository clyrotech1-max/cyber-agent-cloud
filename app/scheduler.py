"""Server-side scheduled tasks + notification inbox (Phase 2, v0.7.25).

Scheduled prompts live in the DB (Postgres in production), not in the
browser, so they run even when Avin is closed everywhere. A background
loop in the app process polls for due items, claims each one atomically
(running flag) so restarts/double loops never execute it twice, runs it
through the injected executor, saves the result into the user's chats
(executor's job) and drops a notification into the in-app inbox.

Honest limit: on Render Free the instance sleeps when idle, so a task
due while the instance is asleep runs on the next wake (the keepalive
ping usually prevents long sleeps). It never runs in the browser.
"""
import asyncio
import time
import uuid

from .db import connect

REPEATS = ("none", "daily", "weekly")
_INTERVAL_MS = {"daily": 86_400_000, "weekly": 604_800_000}
MAX_PER_USER = 50


def _row_item(r):
    return {
        "id": r[0], "user_id": r[1], "prompt": r[2], "at": int(r[3]),
        "repeat": r[4], "paused": bool(r[5]), "done": bool(r[6]),
        "lastRun": int(r[7]) if r[7] else None,
        "lastStatus": r[8] or "", "lastError": r[9] or "",
        "chatId": r[10] or "", "running": bool(r[11]),
    }


_COLS = ("id,user_id,prompt,at_ms,repeat,paused,done,last_run,"
         "last_status,last_error,chat_id,running")


def list_scheduled(user_id):
    c = connect()
    try:
        rows = c.execute(
            f"SELECT {_COLS} FROM scheduled_tasks WHERE user_id=? "
            "ORDER BY at_ms ASC", (user_id,)).fetchall()
        return [_row_item(r) for r in rows]
    finally:
        c.close()


def create_scheduled(user_id, prompt, at_ms, repeat="none", item_id=None):
    prompt = str(prompt or "").strip()
    if not prompt:
        raise ValueError("Enter a prompt to schedule.")
    if len(prompt) > 4000:
        raise ValueError("Prompt is too long (max 4000 characters).")
    try:
        at_ms = int(at_ms)
    except (TypeError, ValueError):
        raise ValueError("Pick a valid date and time.")
    if repeat not in REPEATS:
        repeat = "none"
    c = connect()
    try:
        n = c.execute("SELECT COUNT(*) FROM scheduled_tasks WHERE user_id=?",
                      (user_id,)).fetchone()[0]
        if n >= MAX_PER_USER:
            raise ValueError(f"At most {MAX_PER_USER} scheduled prompts.")
        sid = str(item_id or uuid.uuid4())[:64]
        now = int(time.time() * 1000)
        c.execute(
            "INSERT INTO scheduled_tasks (id,user_id,prompt,at_ms,repeat,"
            "paused,done,last_run,last_status,last_error,chat_id,running,"
            "created,updated) VALUES (?,?,?,?,?,0,0,NULL,'','','',0,?,?)",
            (sid, user_id, prompt, at_ms, repeat, now, now))
        c.commit()
        row = c.execute(f"SELECT {_COLS} FROM scheduled_tasks WHERE id=?",
                        (sid,)).fetchone()
        return _row_item(row)
    finally:
        c.close()


def update_scheduled(user_id, sid, paused=None):
    c = connect()
    try:
        if paused is not None:
            cur = c.execute(
                "UPDATE scheduled_tasks SET paused=?, updated=? "
                "WHERE id=? AND user_id=?",
                (1 if paused else 0, int(time.time() * 1000), sid, user_id))
            c.commit()
            if not cur.rowcount:
                return None
        row = c.execute(
            f"SELECT {_COLS} FROM scheduled_tasks WHERE id=? AND user_id=?",
            (sid, user_id)).fetchone()
        return _row_item(row) if row else None
    finally:
        c.close()


def delete_scheduled(user_id, sid):
    c = connect()
    try:
        cur = c.execute(
            "DELETE FROM scheduled_tasks WHERE id=? AND user_id=?",
            (sid, user_id))
        c.commit()
        return bool(cur.rowcount)
    finally:
        c.close()


def import_legacy(user_id, items):
    """One-time migration of browser/settings scheduled items. Existing
    ids are kept; duplicates are skipped, never duplicated."""
    existing = {x["id"] for x in list_scheduled(user_id)}
    added = 0
    for x in (items or [])[:MAX_PER_USER]:
        if not isinstance(x, dict):
            continue
        sid = str(x.get("id") or "")[:64]
        if not sid or sid in existing or not x.get("prompt") or not x.get("at"):
            continue
        try:
            item = create_scheduled(user_id, x["prompt"], x["at"],
                                    x.get("repeat") or "none", item_id=sid)
        except ValueError:
            continue
        if x.get("paused") or x.get("done"):
            update_scheduled(user_id, sid, paused=True)
        existing.add(item["id"])
        added += 1
    return added


# --- notification inbox -------------------------------------------------

def add_notification(user_id, title, body, kind="scheduled", chat_id=""):
    nid = str(uuid.uuid4())
    c = connect()
    try:
        c.execute(
            "INSERT INTO notifications (id,user_id,title,body,kind,chat_id,"
            "is_read,created) VALUES (?,?,?,?,?,?,0,?)",
            (nid, user_id, str(title)[:160], str(body)[:600], kind,
             chat_id or "", int(time.time() * 1000)))
        c.commit()
        return nid
    finally:
        c.close()


def list_notifications(user_id, limit=50):
    c = connect()
    try:
        rows = c.execute(
            "SELECT id,title,body,kind,chat_id,is_read,created "
            "FROM notifications WHERE user_id=? ORDER BY created DESC "
            "LIMIT ?", (user_id, int(limit))).fetchall()
        items = [{"id": r[0], "title": r[1], "body": r[2], "kind": r[3],
                  "chatId": r[4] or "", "read": bool(r[5]),
                  "created": int(r[6])} for r in rows]
        unread = sum(1 for x in items if not x["read"])
        return items, unread
    finally:
        c.close()


def mark_notifications_read(user_id, ids=None):
    c = connect()
    try:
        if ids:
            for nid in list(ids)[:100]:
                c.execute("UPDATE notifications SET is_read=1 "
                          "WHERE id=? AND user_id=?", (str(nid), user_id))
        else:
            c.execute("UPDATE notifications SET is_read=1 WHERE user_id=?",
                      (user_id,))
        c.commit()
    finally:
        c.close()


# --- execution ----------------------------------------------------------

def _next_at(item, now_ms):
    step = _INTERVAL_MS.get(item["repeat"])
    if not step:
        return item["at"], True
    nxt = item["at"]
    while nxt <= now_ms:
        nxt += step
    return nxt, False


def claim_due(now_ms=None, limit=3):
    """Atomically claim due items (running=1). A second loop/process
    claiming the same row gets rowcount 0 and skips it."""
    now_ms = int(now_ms or time.time() * 1000)
    c = connect()
    claimed = []
    try:
        rows = c.execute(
            f"SELECT {_COLS} FROM scheduled_tasks WHERE paused=0 AND "
            "done=0 AND running=0 AND at_ms<=? ORDER BY at_ms ASC LIMIT ?",
            (now_ms, int(limit))).fetchall()
        for r in rows:
            cur = c.execute(
                "UPDATE scheduled_tasks SET running=1 WHERE id=? AND "
                "running=0 AND paused=0 AND done=0", (r[0],))
            if cur.rowcount:
                claimed.append(_row_item(r))
        c.commit()
        return claimed
    finally:
        c.close()


def _finish(item, now_ms, status, error="", chat_id=""):
    nxt, done = _next_at(item, now_ms)
    c = connect()
    try:
        c.execute(
            "UPDATE scheduled_tasks SET running=0, at_ms=?, done=?, "
            "last_run=?, last_status=?, last_error=?, chat_id=?, updated=? "
            "WHERE id=?",
            (nxt, 1 if done else 0, now_ms, status, str(error)[:400],
             chat_id or item.get("chatId") or "", now_ms, item["id"]))
        c.commit()
    finally:
        c.close()


async def run_due_once(executor, now_ms=None):
    """Execute every currently-due item once. executor(item) is async
    and returns {"chat_id":..., "summary":...}. Returns run count."""
    now_ms = int(now_ms or time.time() * 1000)
    ran = 0
    for item in claim_due(now_ms):
        ran += 1
        try:
            out = await executor(item) or {}
            _finish(item, int(time.time() * 1000), "completed",
                    chat_id=out.get("chat_id") or "")
            add_notification(
                item["user_id"], "Scheduled task complete",
                (out.get("summary") or item["prompt"])[:300],
                kind="scheduled", chat_id=out.get("chat_id") or "")
        except Exception as e:  # never let one bad task kill the loop
            _finish(item, int(time.time() * 1000), "failed", error=str(e))
            add_notification(
                item["user_id"], "Scheduled task failed",
                f"{item['prompt'][:160]} — {str(e)[:160]}",
                kind="scheduled_error")
    return ran


async def scheduler_loop(executor, interval_s=20):
    # A crashed/restarted instance may leave running=1 rows behind;
    # release them so their (past-due) run still happens once.
    try:
        c = connect()
        c.execute("UPDATE scheduled_tasks SET running=0 WHERE running=1")
        c.commit(); c.close()
    except Exception:
        pass
    while True:
        try:
            await run_due_once(executor)
        except Exception:
            pass
        await asyncio.sleep(interval_s)
