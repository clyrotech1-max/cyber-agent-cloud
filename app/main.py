import os, json, re, sqlite3, uuid, asyncio, time
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from .config import settings, get_extra_domains, add_extra_domain, remove_extra_domain, all_allowed_domains
from .agent.runtime import AgentRuntime
from .scan import run_full_scan, build_report
from . import auth as authmod
from .fastchat import needs_tools, instant_reply, login_gate_reply
app = FastAPI(title="Avin Cloud", version="0.8.0")
# --- security headers (P0): added to EVERY response by middleware below.
# HSTS has no preload (Render is the only ingress; preloading a free-tier
# custom domain is out of scope). CSP is Report-Only first: Next.js static
# export needs 'unsafe-inline', so enforce mode would break the UI. ---
SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(self), geolocation=(), payment=(), usb=(), interest-cohort=()",
    "Content-Security-Policy-Report-Only": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; media-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests",
}
# API paths get Cache-Control: no-store (never cache auth/task/scan data).
# Static frontend files are served from "/" and are NOT in this list.
_API_PREFIXES = ("/tasks", "/auth", "/user", "/scan", "/allowed-domains", "/health", "/billing", "/files", "/scheduled", "/notifications", "/browser", "/tts", "/trading", "/cyber")
@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers[k] = v
    if any(request.url.path.startswith(p) for p in _API_PREFIXES):
        response.headers["Cache-Control"] = "no-store"
    if request.url.path == "/sw.js":
        # Service worker must never be stale-cached; JS mime comes from
        # StaticFiles, scope header lets it control the whole origin.
        response.headers["Cache-Control"] = "no-cache"
        response.headers["Service-Worker-Allowed"] = "/"
    return response
def db():
    # v0.7.5: tasks share the unified storage layer (Postgres when
    # DATABASE_URL is set, SQLite otherwise); schema auto-created there.
    from .db import connect
    return connect()
# --- chat history is NOT stored on the server (privacy): chats live only in
# each user's own browser (localStorage), so no user's chats can ever leak to
# another user. There is intentionally no /chats endpoint. ---
# --- auth (email + password, optional: the web works without login, but
# agent work needs a login) ---
def _bearer_token(request: Request):
    h = request.headers.get("authorization") or ""
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return request.headers.get("x-auth-token") or ""

def _current_user(request: Request):
    return authmod.get_user_by_token(_bearer_token(request))

def _require_user(request: Request):
    u = _current_user(request)
    if not u:
        return None
    return u

class AuthIn(BaseModel):
    email: str = ""
    password: str = ""
class ChangePwIn(BaseModel):
    old_password: str = ""
    new_password: str = ""
class UserChatsIn(BaseModel):
    chats: list = []
class UserSettingsIn(BaseModel):
    settings: dict = {}
@app.post("/auth/register")
def auth_register(body: AuthIn):
    try:
        user, token = authmod.register(body.email, body.password)
        return {"ok": True, "user": user, "token": token}
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
@app.post("/auth/login")
def auth_login(body: AuthIn):
    try:
        user, token = authmod.login(body.email, body.password)
        return {"ok": True, "user": user, "token": token}
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=401)
@app.post("/auth/logout")
def auth_logout(request: Request):
    authmod.logout(_bearer_token(request))
    return {"ok": True}
@app.get("/auth/me")
def auth_me(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"ok": True, "user": u}
@app.post("/auth/change-password")
def auth_change_password(body: ChangePwIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        token = authmod.change_password(u["id"], body.old_password, body.new_password)
        return {"ok": True, "token": token}
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
@app.delete("/auth/account")
def auth_delete_account(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    authmod.delete_account(u["id"])
    return {"ok": True}
@app.get("/user/chats")
def user_get_chats(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"ok": True, "chats": authmod.get_user_chats(u["id"])}
@app.post("/user/chats")
def user_save_chats(body: UserChatsIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    authmod.save_user_chats(u["id"], body.chats)
    return {"ok": True, "count": len(body.chats)}
@app.get("/user/settings")
def user_get_settings(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"ok": True, "settings": authmod.get_user_settings(u["id"])}
@app.post("/user/settings")
def user_save_settings(body: UserSettingsIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        return {"ok": True, "settings": authmod.save_user_settings(u["id"], body.settings)}
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
# --- per-user memories (v0.4): durable facts the agent learns. All
# Bearer-authed; every fact is scoped to the logged-in user's id. ---
class MemoryIn(BaseModel):
    fact: str = ""
    category: str = "fact"
@app.get("/user/memories")
def user_list_memories(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"ok": True, "memories": authmod.list_memories(u["id"])}
@app.post("/user/memories")
def user_add_memory(body: MemoryIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        m = authmod.add_memory(u["id"], body.fact, body.category)
        return {"ok": True, "memory": m}
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
@app.patch("/user/memories/{mid}")
def user_update_memory(mid: str, body: MemoryIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        m = authmod.update_memory(u["id"], mid, body.fact, body.category)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    if not m:
        return JSONResponse({"error": "Memory not found."}, status_code=404)
    return {"ok": True, "memory": m}
@app.delete("/user/memories/{mid}")
def user_delete_memory(mid: str, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    if not authmod.delete_memory(u["id"], mid):
        return JSONResponse({"error": "Memory not found."}, status_code=404)
    return {"ok": True}
# --- defensive scan (same guardrail + checks as the web scanner) ---
class ScanIn(BaseModel):
    target: str | None = None
    allowedDomains: list = []
def _clean_domain(d):
    return str(d or "").strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
def _valid_domain(d):
    return bool(re.match(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$", d, re.I))
def _allowed(host, extra):
    allowed = set(settings.allowed_domains) | set(get_extra_domains()) | {d for d in (extra or []) if _valid_domain(d)}
    if host in allowed or any(host.endswith("." + d) for d in allowed):
        return True
    return any(host.startswith(p) for p in ["127.", "10.", "192.168."])
# --- allowlist management (dashboard sidebar <-> backend) ---
# Login-gated (v0.5, P0): the allowlist decides what the agent may scan,
# so only a logged-in user may read or change it. Server defaults are
# seeded in settings.allowed_domains and are NOT affected by this gate.
class DomainIn(BaseModel):
    domain: str = ""
@app.get("/allowed-domains")
def list_allowed_domains(request: Request):
    if not _current_user(request):
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"allowed_domains": all_allowed_domains(), "server_defaults": settings.allowed_domains, "added": get_extra_domains()}
@app.post("/allowed-domains")
def add_allowed_domain(body: DomainIn, request: Request):
    if not _current_user(request):
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    d = add_extra_domain(body.domain)
    if not d:
        return JSONResponse({"error": "Enter a valid domain, e.g. example.com."}, status_code=400)
    return {"ok": True, "domain": d, "allowed_domains": all_allowed_domains()}
@app.delete("/allowed-domains/{domain}")
def delete_allowed_domain(domain: str, request: Request):
    if not _current_user(request):
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    remove_extra_domain(domain)
    return {"ok": True, "allowed_domains": all_allowed_domains()}
_scan_hits = {}
@app.post("/scan")
async def scan_endpoint(body: ScanIn, request: Request):
    # Work needs a login (the agent says so in chat when logged out).
    if not _current_user(request):
        return JSONResponse({"login_required": True, "error": "Log in first, then I can scan."}, status_code=401)
    ip = (request.headers.get("x-forwarded-for") or "unknown").split(",")[0].strip()
    now = time.time()
    arr = [t for t in _scan_hits.get(ip, []) if now - t < 60]
    arr.append(now); _scan_hits[ip] = arr
    if len(arr) > 10:
        return JSONResponse({"error": "Rate limit: 10 scans per minute. Wait 1 minute and try again."}, status_code=429)
    host = _clean_domain(body.target or "")
    if not host or not _valid_domain(host):
        return JSONResponse({"blocked": True, "reason": f"Enter a valid domain, e.g. example.com. Got: {host or '(empty)'}"}, status_code=400)
    if not _allowed(host, body.allowedDomains):
        return JSONResponse({"blocked": True, "reason": f"Target is not in the allowlist: {host}. Add your domain in the sidebar under 'Allowed Domains', or use example.com for the demo."}, status_code=403)
    started = time.time()
    try:
        scan = await run_full_scan(host)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)
    scan["report"] = build_report(scan, host)
    scan["tookMs"] = int((time.time() - started) * 1000)
    return scan
class TaskIn(BaseModel):
    prompt: str
    target: str | None = None
    language: str | None = None
runtimes = {}
# --- rate limiting for POST /tasks (v0.5, P0): per-IP windows + a global
# concurrency cap. In-memory only (resets on restart, like the /scan
# limiter above it); Render Free restarts are frequent, so this is a
# tripwire against runaway use, not a billing control. ---
# (window_seconds, max_requests, human label)
_TASK_RATE_WINDOWS = (
    (60, 3, "3 tasks per minute"),
    (3600, 20, "20 tasks per hour"),
    (86400, 30, "30 tasks per day"),
)
_task_hits = {}  # client ip -> [unix timestamps of accepted creates]
_TASK_SEM = asyncio.Semaphore(3)  # at most 3 tasks actually running
def _client_ip(request: Request):
    # Render is the sole ingress and appends the connecting IP to
    # X-Forwarded-For; the RIGHTMOST value is the IP that actually
    # connected to Render and cannot be forged by the client, so it is
    # the rate-limit key. Falls back to the direct peer address.
    xff = request.headers.get("x-forwarded-for") or ""
    if xff:
        return xff.split(",")[-1].strip() or "unknown"
    return (request.client.host if request.client else "unknown") or "unknown"
def _task_rate_check(ip, daily_limit=None):
    """Returns (allowed, error_message, retry_after_s). Records the hit
    when allowed. Windows are checked smallest-first. daily_limit (plan)
    replaces the default 30/day window for logged-in users."""
    now = time.time()
    arr = [t for t in _task_hits.get(ip, []) if now - t < 86400]
    windows = [(w, (daily_limit if (daily_limit and w == 86400) else lim),
                (f"{daily_limit} tasks per day" if (daily_limit and w == 86400) else label))
               for w, lim, label in _TASK_RATE_WINDOWS]
    for window, limit, label in windows:
        in_window = [t for t in arr if now - t < window]
        if len(in_window) >= limit:
            retry_after = int(window - (now - min(in_window))) + 1
            return False, f"Rate limit: {label}. Please wait {retry_after}s and try again.", retry_after
    arr.append(now)
    _task_hits[ip] = arr
    return True, None, None
@app.get("/health")
def health():
    from .db import backend_name
    from .browser import browser_engine
    from .local_browser import chromium_binary
    return {"ok": True, "service": "cybnet-ai-cloud", "version": "0.8.0", "gemini_configured": bool(settings.gemini_api_key), "allowed_domains": settings.allowed_domains, "db": backend_name(), "browser_engine": browser_engine(), "local_chromium": bool(chromium_binary())}

# --- natural read-aloud (v0.7.28): Gemini TTS on the existing key,
# login-gated + rate-limited; frontend falls back to browser voice on
# any 502, so the speaker button always works. ---
class TtsIn(BaseModel):
    text: str = ""
    lang: str = "auto"
@app.post("/tts")
async def tts_read(body: TtsIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in.", "code": "login_required"}, status_code=401)
    from .tts import synthesize, TTSError
    from fastapi.responses import Response
    try:
        wav = await synthesize(body.text, body.lang, user_id=str(u["id"]))
    except TTSError as e:
        return JSONResponse({"error": str(e), "code": "tts_unavailable"}, status_code=502)
    return Response(content=wav, media_type="audio/wav")
# --- billing / pricing (v0.7.18): plans + limits; checkout not connected
# yet, upgrade = honest waitlist, never a fake payment success. ---
from . import billing as billingmod
@app.get("/billing/plans")
def billing_plans():
    return {"plans": billingmod.PLANS, "yearly_discount": billingmod.YEARLY_DISCOUNT,
            "checkout": "coming_soon"}
@app.get("/billing/me")
def billing_me(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    plan = billingmod.plan_of(u)
    return {"plan": plan, "usage": billingmod.get_usage(u["id"]),
            "periods": billingmod.usage_periods(u["id"], plan),
            "waitlist_plan": billingmod.waitlist_plan(u["id"]),
            "checkout": "coming_soon"}
class WaitlistIn(BaseModel):
    plan: str = ""
@app.post("/billing/waitlist")
def billing_waitlist(body: WaitlistIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        pid = billingmod.join_waitlist(u["id"], body.plan)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    return {"ok": True, "waitlist_plan": pid,
            "message": "You are on the waitlist. Checkout is coming soon — no payment was taken."}
# --- file attachments (v0.6): POST /tasks accepts EITHER a JSON body
# (as before) OR multipart/form-data with a `prompt` field plus one or
# more `files` fields. Guests may chat but may NOT upload files.
# Uploads live only in the task's isolated workspace (uploads/) and are
# never served back publicly and never executed. ---
from .attachments import validate_upload, MAX_FILES
@app.post("/tasks")
async def create_task(request: Request):
    # v0.7.5 stale-session guard: a token was sent but the server no
    # longer knows it (Render redeploy wiped the ephemeral DB). The UI
    # still shows "logged in", so silently treating this as guest made
    # Avin say "pehle login karo" to a logged-in-looking user. Fail fast
    # with a code the frontend turns into a re-login prompt. No token at
    # all = real guest, allowed as before. Checked before rate limiting
    # and body parsing, for JSON and multipart alike.
    token = _bearer_token(request)
    u = authmod.get_user_by_token(token) if token else None
    if token and not u:
        return JSONResponse(
            {"code": "session_expired",
             "error": "Session expired — please log in again."},
            status_code=401)
    ip = _client_ip(request)
    prompt, target, language, history = "", None, None, None
    uploads = []  # list of (filename, bytes)
    ct = request.headers.get("content-type", "")
    if ct.startswith("multipart/form-data") or ct.startswith("application/x-www-form-urlencoded"):
        # Form posts (multipart with files, or plain urlencoded with no
        # files) share the same parsing path.
        try:
            form = await request.form()
        except Exception as e:
            return JSONResponse({"error": f"Could not read the uploaded form: {e}"}, status_code=400)
        prompt = (form.get("prompt") or "").strip()
        target = form.get("target") or None
        language = form.get("language") or None
        history = form.get("history")  # JSON string; sanitized in runtime
        for f in form.getlist("files"):
            uploads.append((getattr(f, "filename", "") or "file", await f.read()))
    else:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Send a JSON body {\"prompt\": \"...\"} or a multipart form with a prompt field."}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "Send a JSON body {\"prompt\": \"...\"}."}, status_code=400)
        prompt = (body.get("prompt") or "").strip()
        target = body.get("target")
        language = body.get("language")
        history = body.get("history")
    if not prompt and not uploads:
        return JSONResponse({"error": "A prompt is required."}, status_code=400)
    if not prompt:
        prompt = "Read the attached file and tell me about it."
    # Validate ALL uploads before creating the task (a rejected file must
    # not leave an orphan task behind).
    if len(uploads) > MAX_FILES:
        return JSONResponse({"error": f"At most {MAX_FILES} files per task (got {len(uploads)})."}, status_code=400)
    metas = []
    for filename, data in uploads:
        meta, err = validate_upload(filename, data)
        if err:
            return JSONResponse({"error": err}, status_code=400)
        metas.append((meta, data))
    # v0.7.5 deterministic bypass: instant replies (greetings etc.) and
    # the guest login-gate need no LLM, so they must not wait behind the
    # rate limiter or the 3-task semaphore queue (live: instant replies
    # took ~5s end-to-end queued behind LLM tasks). The task is created
    # already completed and the result rides in the POST response, so
    # the frontend renders it with zero polling. Guest uploads are NOT
    # stored - the login-gate reply asks them to re-attach after login.
    det_reply, det_login = None, False
    if needs_tools(prompt, target, bool(uploads), history=history):
        if not u:
            det_reply = login_gate_reply(prompt, target, bool(uploads))
            det_login = det_reply is not None
    else:
        memories, profile_name = [], None
        if u:
            try:
                memories = authmod.list_memories(u["id"], limit=20)
                profile_name = (authmod.get_user_settings(u["id"])
                                .get("displayName") or None)
            except Exception:
                pass
        det_reply = instant_reply(prompt, memories=memories,
                                  profile_name=profile_name)
    if det_reply is not None:
        tid = uuid.uuid4().hex[:12]
        out = {"status": "completed", "result": det_reply,
               "steps": [{"step": 1,
                          "plan": "login gate" if det_login else "instant reply",
                          "tool": "instant", "args": {},
                          "observation": ("login required (no LLM call)"
                                          if det_login else
                                          "instant reply (no LLM call)"),
                          "model": "instant"}],
               "memory_updates": [], "instant": True,
               "login_required": det_login, "files": [], "attachments": []}
        c = db()
        c.execute("INSERT INTO tasks VALUES (?,?,?,?,datetime('now'))",
                  (tid, prompt, "completed", json.dumps(out)[:2500000]))
        c.commit(); c.close()
        return {"task_id": tid, "status": "completed", "result": out,
                "files": []}
    # Plan limits (v0.7.18): logged-in users get their plan's daily
    # task/image allowance; friendly upgrade message when hit.
    is_image = False
    try:
        from .imagegen import detect_image_prompt
        from .fastchat import user_message_part as _ump2
        is_image = bool(detect_image_prompt(_ump2(prompt))[0])
    except Exception:
        is_image = False
    if u:
        ok_lim, lim_msg = billingmod.check_limits(u, is_image)
        if not ok_lim:
            return JSONResponse({"error": lim_msg, "code": "plan_limit",
                                 "upgrade": "pricing"}, status_code=429)
    daily = billingmod.plan_of(u)["limits"]["tasks_per_day"] if u else None
    allowed, msg, retry_after = _task_rate_check(ip, daily_limit=daily)
    if not allowed:
        return JSONResponse({"error": msg}, status_code=429, headers={"Retry-After": str(retry_after)})
    if u:
        try:
            billingmod.bump_usage(u["id"], tasks=1, images=1 if is_image else 0)
        except Exception:
            pass
    tid = uuid.uuid4().hex[:12]
    c = db(); c.execute("INSERT INTO tasks VALUES (?,?,?,?,datetime('now'))", (tid, prompt, "running", "")); c.commit(); c.close()
    # Login is optional to open/use the web, but agent WORK needs a login:
    # the runtime answers greetings + general questions when logged out, and
    # asks the user to log in first for any work needing tools.
    rt = AgentRuntime(settings, tid, prompt, target, authed=bool(u), user_id=u["id"] if u else None, language=language, history=history)
    runtimes[tid] = rt
    saved = []
    used_names = set()
    for meta, data in metas:
        name = meta["name"]
        # De-duplicate sanitized names so two "a.txt" uploads don't collide.
        stem, dot, ext = name.rpartition(".")
        base, n = (stem if dot else name), 2
        while name in used_names:
            name = f"{base}-{n}.{ext}" if dot else f"{base}-{n}"
            n += 1
        used_names.add(name)
        meta = dict(meta, name=name, rel=f"uploads/{name}")
        rt.ws.write_bytes(meta["rel"], data)
        saved.append(meta)
    if saved:
        rt.attach_files(saved)
    async def _run():
        # At most 3 tasks run at once; extra creates wait here (their DB
        # status stays "running" while queued).
        async with _TASK_SEM:
            try:
                out = await rt.run()
                c = db()
                # A task the user cancelled stays cancelled: a late "completed"
                # from an in-flight step must not overwrite the cancelled status.
                cur = c.execute("SELECT status FROM tasks WHERE id=?", (tid,)).fetchone()
                if cur and cur[0] == "cancelled":
                    c.execute("UPDATE tasks SET result=? WHERE id=?", (json.dumps(out)[:2500000], tid))
                else:
                    c.execute("UPDATE tasks SET status=?, result=? WHERE id=?", (out.get("status"), json.dumps(out)[:2500000], tid))
                c.commit(); c.close()
            except Exception as e:
                c = db(); c.execute("UPDATE tasks SET status=?, result=? WHERE id=?", ("failed", str(e), tid)); c.commit(); c.close()
    asyncio.create_task(_run())
    return {"task_id": tid, "status": "running",
            "files": [{"name": m["name"], "size": m["size"], "kind": m["kind"]} for m in saved]}
@app.get("/tasks/{tid}")
def get_task(tid: str):
    c = db(); row = c.execute("SELECT id,prompt,status,result FROM tasks WHERE id=?", (tid,)).fetchone(); c.close()
    if not row: return JSONResponse({"error": "not found"}, status_code=404)
    # v0.7.2: while a fast-chat task runs, expose the streaming partial
    # reply (in-memory on the runtime) so polling can render it live.
    partial = ""
    phase = ""
    activity = None
    live_steps = []
    browser_state = None
    if row[2] == "running":
        rt = runtimes.get(tid)
        if rt is not None:
            partial = getattr(rt, "partial_text", "") or ""
            phase = getattr(rt, "phase", "") or ""
            activity = getattr(rt, "activity", None)
            browser_state = getattr(rt, "browser_state", None)
            live_steps = [{"step": x.get("step"), "plan": x.get("plan"),
                           "tool": x.get("tool"),
                           "observation": str(x.get("observation") or "")[:300]}
                          for x in getattr(rt, "steps", [])]
    return {"task_id": row[0], "prompt": row[1], "status": row[2],
            "partial": partial, "phase": phase, "activity": activity,
            "browser": browser_state,
            "steps": live_steps,
            "result": json.loads(row[3]) if row[3] else None}
@app.post("/tasks/{tid}/cancel")
def cancel_task(tid: str):
    rt = runtimes.get(tid)
    if rt: rt.cancel()
    c = db(); c.execute("UPDATE tasks SET status='cancelled' WHERE id=?", (tid,)); c.commit(); c.close()
    return {"task_id": tid, "status": "cancelled"}
@app.websocket("/ws/tasks/{tid}")
async def ws_task(ws: WebSocket, tid: str):
    await ws.accept()
    try:
        while True:
            rt = runtimes.get(tid)
            if rt:
                await ws.send_json({"task_id": tid, "steps": rt.steps})
            await asyncio.sleep(1)
    except WebSocketDisconnect: pass


# --- server-side scheduled tasks + notification inbox (Phase 2) ---
from . import scheduler as schedmod
async def _execute_scheduled(item):
    """Run one due scheduled prompt on the server (browser may be
    closed), save the result as a chat in the user's account."""
    tid = uuid.uuid4().hex[:12]
    c = db(); c.execute("INSERT INTO tasks VALUES (?,?,?,?,datetime('now'))",
                        (tid, item["prompt"], "running", "")); c.commit(); c.close()
    rt = AgentRuntime(settings, tid, item["prompt"], None, authed=True,
                      user_id=item["user_id"])
    runtimes[tid] = rt
    async with _TASK_SEM:
        out = await rt.run()
    c = db(); c.execute("UPDATE tasks SET status=?, result=? WHERE id=?",
                        (out.get("status"), json.dumps(out)[:2500000], tid))
    c.commit(); c.close()
    if out.get("status") not in ("completed", "max_steps"):
        raise RuntimeError(str(out.get("result") or out.get("status") or "failed")[:300])
    text = str(out.get("result") or "Done.")
    chat_id = str(uuid.uuid4())
    now = int(time.time() * 1000)
    chat = {"id": chat_id, "title": "Scheduled: " + item["prompt"][:40],
            "titleManual": True,
            "messages": [
                {"role": "user", "text": item["prompt"]},
                {"role": "assistant", "text": text,
                 "generatedFiles": rt.public_generated(), "browser": rt.browser_state,
                 "memoryUpdates": out.get("memory_updates") or []}],
            "createdAt": now, "updatedAt": now, "pinned": False,
            "archived": False, "projectId": None}
    chats = authmod.get_user_chats(item["user_id"])
    chats = [chat] + [x for x in chats if isinstance(x, dict) and x.get("id") != chat_id]
    authmod.save_user_chats(item["user_id"], chats[:200])
    return {"chat_id": chat_id, "summary": text[:300]}

@app.on_event("startup")
async def _start_scheduler():
    asyncio.create_task(schedmod.scheduler_loop(_execute_scheduled))

class ScheduledIn(BaseModel):
    prompt: str = ""
    at: float = 0
    repeat: str = "none"
class ScheduledPatchIn(BaseModel):
    paused: bool | None = None
class ScheduledImportIn(BaseModel):
    items: list = []
@app.get("/scheduled")
def scheduled_list(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"ok": True, "scheduled": schedmod.list_scheduled(u["id"]),
            "server_side": True}
@app.post("/scheduled")
def scheduled_create(body: ScheduledIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        item = schedmod.create_scheduled(u["id"], body.prompt, body.at, body.repeat)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    return {"ok": True, "item": item}
@app.post("/scheduled/import")
def scheduled_import(body: ScheduledImportIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"ok": True, "added": schedmod.import_legacy(u["id"], body.items),
            "scheduled": schedmod.list_scheduled(u["id"])}
@app.patch("/scheduled/{sid}")
def scheduled_patch(sid: str, body: ScheduledPatchIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    item = schedmod.update_scheduled(u["id"], sid, paused=body.paused)
    if not item:
        return JSONResponse({"error": "Scheduled prompt not found."}, status_code=404)
    return {"ok": True, "item": item}
@app.delete("/scheduled/{sid}")
def scheduled_delete(sid: str, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    if not schedmod.delete_scheduled(u["id"], sid):
        return JSONResponse({"error": "Scheduled prompt not found."}, status_code=404)
    return {"ok": True}
@app.post("/scheduled/{sid}/run")
async def scheduled_run_now(sid: str, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    item = next((x for x in schedmod.list_scheduled(u["id"]) if x["id"] == sid), None)
    if not item:
        return JSONResponse({"error": "Scheduled prompt not found."}, status_code=404)
    async def _bg():
        try:
            out = await _execute_scheduled(item)
            schedmod.add_notification(u["id"], "Scheduled task complete",
                (out.get("summary") or item["prompt"])[:300],
                kind="scheduled", chat_id=out.get("chat_id") or "")
        except Exception as e:
            schedmod.add_notification(u["id"], "Scheduled task failed",
                f"{item['prompt'][:160]} — {str(e)[:160]}", kind="scheduled_error")
    asyncio.create_task(_bg())
    return {"ok": True, "status": "running"}
@app.get("/notifications")
def notifications_list(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    items, unread = schedmod.list_notifications(u["id"])
    return {"ok": True, "notifications": items, "unread": unread}
class NotifReadIn(BaseModel):
    ids: list = []
@app.post("/notifications/read")
def notifications_read(body: NotifReadIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    schedmod.mark_notifications_read(u["id"], body.ids or None)
    items, unread = schedmod.list_notifications(u["id"])
    return {"ok": True, "notifications": items, "unread": unread}


# --- Avin browser takeover (v0.7.26): authenticated, SSRF-safe ---
class BrowserIn(BaseModel):
    url: str = ""
    action: str = ""
    method: str = "get"
    fields: dict = {}
@app.post("/browser/open")
async def browser_open_ep(body: BrowserIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    from .browser import browser_open_real
    snap = await browser_open_real(body.url)
    if snap.get("error"):
        return JSONResponse({"ok": False, "error": snap["error"], "url": snap.get("url", body.url)}, status_code=400)
    return {"ok": True, "browser": snap}
@app.post("/browser/submit")
async def browser_submit_ep(body: BrowserIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    from .browser import browser_submit
    snap = await browser_submit(body.action or body.url, body.method, body.fields)
    if snap.get("error"):
        return JSONResponse({"ok": False, "error": snap["error"], "url": snap.get("url", body.action)}, status_code=400)
    return {"ok": True, "browser": snap}

# --- generated file downloads (v0.7.24 file factory): owner-only ---
from fastapi.responses import Response as _Response
@app.get("/files/{fid}/download")
def download_generated(fid: str, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    from .filefactory import get_file
    f = get_file(u["id"], fid)
    if not f:
        return JSONResponse({"error": "File not found."}, status_code=404)
    return _Response(content=f["data"], media_type=f["mime"], headers={
        "Content-Disposition": f'attachment; filename="{f["name"].rsplit("/",1)[-1]}"',
        "Cache-Control": "no-store"})


# --- Trading Terminal (paper) + Cyber Dashboard (v0.8.0) ---
from . import trading as trademod
from . import cyber as cybermod
class TradeIn(BaseModel):
    symbol: str = ""; side: str = ""; usd: float = 0; qty: float = 0; note: str = ""
class JournalIn(BaseModel):
    title: str = ""; body: str = ""
class StrategyIn(BaseModel):
    symbol: str = "BTCUSDT"; text: str = ""
class CyberIn(BaseModel):
    host: str = ""; url: str = ""; deep: bool = False
class BrowserActionIn(BaseModel):
    url: str = ""; action: str = ""; target: str = ""; text: str = ""

@app.get("/trading/market")
async def trading_market(request: Request):
    if not _current_user(request):
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"ok": True, "market": await trademod.market_overview(), "paper": True,
            "note": "Live public prices. Paper trading only - no real money, no profit guarantee."}
@app.get("/trading/candles/{symbol}")
async def trading_candles(symbol: str, request: Request, interval: str = "1h"):
    if not _current_user(request):
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        d = await trademod.fetch_candles(symbol, interval, 200)
    except Exception as e:
        return JSONResponse({"error": str(e)[:200]}, status_code=502)
    return {"ok": True, **d, "analysis": trademod.analyze(d["candles"], d["symbol"])}
@app.get("/trading/account")
async def trading_account(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    prices = {}
    st = trademod.account_state(u["id"])
    for p in st["positions"]:
        try:
            d = await trademod.fetch_candles(p["symbol"], "1h", 5)
            prices[p["symbol"]] = d["candles"][-1]["c"]
        except Exception:
            pass
    return {"ok": True, "account": trademod.account_state(u["id"], prices)}
@app.post("/trading/trade")
async def trading_trade(body: TradeIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        d = await trademod.fetch_candles(body.symbol, "1h", 5)
        price = d["candles"][-1]["c"]
        trade = trademod.place_trade(u["id"], body.symbol, body.side,
                                     usd=body.usd or None, qty=body.qty or None,
                                     price=price, note=body.note)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({"error": str(e)[:200]}, status_code=502)
    return {"ok": True, "trade": trade,
            "account": trademod.account_state(u["id"], {body.symbol.upper(): price})}
@app.post("/trading/reset")
def trading_reset(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    trademod.reset_account(u["id"])
    return {"ok": True, "account": trademod.account_state(u["id"])}
@app.post("/trading/journal")
def trading_journal_add(body: JournalIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        item = trademod.add_journal(u["id"], body.title, body.body)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    return {"ok": True, "item": item, "insights": trademod.journal_insights(u["id"])}
@app.get("/trading/journal/insights")
def trading_journal_insights(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    return {"ok": True, **trademod.journal_insights(u["id"])}
@app.post("/trading/strategy/backtest")
async def trading_backtest(body: StrategyIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    rules = trademod.parse_strategy(body.text)
    try:
        d = await trademod.fetch_candles(body.symbol, "1d", 500)
    except Exception as e:
        return JSONResponse({"error": str(e)[:200]}, status_code=502)
    return {"ok": True, "symbol": d["symbol"], "source": d["source"],
            "rules": rules, "result": trademod.backtest(d["candles"], rules)}

@app.post("/cyber/health")
async def cyber_health(body: CyberIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    try:
        health = await cybermod.public_health(body.host or body.url)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({"error": f"Check failed: {str(e)[:160]}"}, status_code=502)
    deep = None
    allowed = _allowed(health["host"], all_allowed_domains())
    if body.deep:
        if allowed:
            try:
                deep = await run_full_scan(health["host"])
            except Exception as e:
                deep = {"error": str(e)[:160], "findings": []}
        else:
            deep = {"blocked": True, "findings": [],
                    "error": "Deep scan only runs on your allowlisted domains. Add it in Settings > Allowed Domains if it is yours."}
    report = cybermod.report_text(health, deep)
    c = db()
    try:
        c.execute("INSERT INTO cyber_checks (id,user_id,host,score,grade,report,created) VALUES (?,?,?,?,?,?,?)",
                  (uuid.uuid4().hex[:16], u["id"], health["host"], health["score"],
                   health["grade"], report, int(time.time())))
        c.commit()
    finally:
        c.close()
    if health["score"] < 60 or (health["ssl"].get("daysLeft", 99) < 21):
        schedmod.add_notification(u["id"], f"Cyber alert: {health['host']}",
            f"Security score {health['score']}/100 (Grade {health['grade']}). Open Cyber Dashboard for fixes.",
            kind="cyber")
    return {"ok": True, "health": health, "deep": deep, "report": report,
            "deepAllowed": allowed}
@app.get("/cyber/history")
def cyber_history(request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    c = db()
    try:
        rows = c.execute("SELECT id,host,score,grade,created FROM cyber_checks WHERE user_id=? ORDER BY created DESC LIMIT 30",
                         (u["id"],)).fetchall()
    finally:
        c.close()
    return {"ok": True, "checks": [{"id": r[0], "host": r[1], "score": r[2],
                                    "grade": r[3], "created": r[4]} for r in rows]}
@app.post("/cyber/phishing")
def cyber_phishing(body: CyberIn, request: Request):
    if not _current_user(request):
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    if not (body.url or body.host):
        return JSONResponse({"error": "Paste a link to check."}, status_code=400)
    return {"ok": True, "result": cybermod.phishing_check(body.url or body.host)}
@app.post("/browser/action")
async def browser_action_ep(body: BrowserActionIn, request: Request):
    u = _current_user(request)
    if not u:
        return JSONResponse({"error": "Not logged in."}, status_code=401)
    if body.action not in ("click", "type", "scroll", ""):
        return JSONResponse({"error": "Unknown browser action."}, status_code=400)
    from .browser import browser_open_real
    snap = await browser_open_real(body.url, body.action, body.target, body.text)
    if snap.get("error"):
        return JSONResponse({"ok": False, "error": snap["error"], "url": snap.get("url", body.url)}, status_code=400)
    return {"ok": True, "browser": snap}

# --- full-page auth routes (v0.7.5): /login and /signup serve the app
# shell; the frontend renders the branded auth page for those paths, so
# direct links and the back button work. ---
from fastapi.responses import FileResponse
@app.get("/login")
@app.get("/signup")
@app.get("/chat/{chat_id}")
def auth_pages(chat_id: str = ""):
    index = os.path.join(os.path.dirname(__file__), "..", "static", "index.html")
    if os.path.isfile(index):
        return FileResponse(index)
    return JSONResponse({"error": "frontend not built"}, status_code=404)

# --- serve the frontend (static export built from cyber-agent-web) on this same service ---
STATIC_DIR = os.path.join(os.path.dirname(__file__), "..", "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
