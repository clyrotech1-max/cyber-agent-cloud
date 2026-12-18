"""Pricing / subscription model (v0.7.16).

Plans are defined here once; the frontend renders /billing/plans.
Checkout is NOT connected yet - upgrade is a waitlist, never a fake
payment. User plan lives on users.plan (default 'free'); daily usage
counters live in user_data under 'usage:YYYY-MM-DD' (UTC).
"""
import datetime
import json

PLANS = [
    {"id": "free", "name": "Free", "monthly": 0, "yearly_monthly": 0,
     "tagline": "For trying Avin out",
     "limits": {"tasks_per_day": 30, "images_per_day": 10},
     "features": ["30 tasks per day", "10 images per day",
                  "Chat in your language", "Projects, memory and library",
                  "Authorized security scans"]},
    {"id": "pro", "name": "Pro", "monthly": 9, "yearly_monthly": 7.2,
     "tagline": "For everyday power use", "popular": True,
     "limits": {"tasks_per_day": 300, "images_per_day": 100},
     "features": ["300 tasks per day", "100 images per day",
                  "Everything in Free", "Priority queue",
                  "Larger file attachments"]},
    {"id": "team", "name": "Team", "monthly": 29, "yearly_monthly": 23.2,
     "tagline": "For teams and heavy workloads",
     "limits": {"tasks_per_day": 1500, "images_per_day": 500},
     "features": ["1,500 tasks per day", "500 images per day",
                  "Everything in Pro", "Team workspace (coming soon)",
                  "Priority support"]},
]
PLAN_BY_ID = {p["id"]: p for p in PLANS}
YEARLY_DISCOUNT = 0.20


def plan_of(user):
    pid = (user or {}).get("plan") or "free"
    return PLAN_BY_ID.get(pid, PLAN_BY_ID["free"])


def _today():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def get_usage(user_id):
    from .db import connect
    c = connect()
    try:
        row = c.execute(
            "SELECT value FROM user_data WHERE user_id=? AND key=?",
            (user_id, "usage:" + _today())).fetchone()
        if row and row[0]:
            try:
                v = json.loads(row[0])
                return {"tasks": int(v.get("tasks", 0)),
                        "images": int(v.get("images", 0))}
            except Exception:
                pass
        return {"tasks": 0, "images": 0}
    finally:
        c.close()


def bump_usage(user_id, tasks=0, images=0):
    from .db import connect
    cur = get_usage(user_id)
    cur["tasks"] += tasks
    cur["images"] += images
    c = connect()
    try:
        # portable upsert: delete + insert inside one commit
        c.execute("DELETE FROM user_data WHERE user_id=? AND key=?",
                  (user_id, "usage:" + _today()))
        c.execute("INSERT INTO user_data VALUES (?,?,?)",
                  (user_id, "usage:" + _today(), json.dumps(cur)))
        c.commit()
    finally:
        c.close()
    return cur


def check_limits(user, is_image):
    """Returns (ok, friendly_message). Guests: no plan limits here
    (the per-IP rate limiter still applies)."""
    if not user:
        return True, None
    plan = plan_of(user)
    usage = get_usage(user["id"])
    if is_image and usage["images"] >= plan["limits"]["images_per_day"]:
        return False, (
            f"You have reached the {plan['name']} plan limit of "
            f"{plan['limits']['images_per_day']} images per day. "
            "It resets tomorrow (UTC). Upgrade to Pro for 100 images "
            "per day — see Pricing in the sidebar.")
    if usage["tasks"] >= plan["limits"]["tasks_per_day"]:
        return False, (
            f"You have reached the {plan['name']} plan limit of "
            f"{plan['limits']['tasks_per_day']} tasks per day. "
            "It resets tomorrow (UTC). Upgrade to Pro for 300 tasks "
            "per day — see Pricing in the sidebar.")
    return True, None


def join_waitlist(user_id, plan_id):
    from .db import connect
    if plan_id not in PLAN_BY_ID or plan_id == "free":
        raise ValueError("Choose the Pro or Team plan.")
    c = connect()
    try:
        c.execute("DELETE FROM user_data WHERE user_id=? AND key='billing_waitlist'",
                  (user_id,))
        c.execute("INSERT INTO user_data VALUES (?,?,?)",
                  (user_id, "billing_waitlist",
                   json.dumps({"plan": plan_id, "at": _today()})))
        c.commit()
    finally:
        c.close()
    return plan_id


def waitlist_plan(user_id):
    from .db import connect
    c = connect()
    try:
        row = c.execute(
            "SELECT value FROM user_data WHERE user_id=? AND key='billing_waitlist'",
            (user_id,)).fetchone()
        if row and row[0]:
            try:
                return json.loads(row[0]).get("plan")
            except Exception:
                return None
        return None
    finally:
        c.close()
