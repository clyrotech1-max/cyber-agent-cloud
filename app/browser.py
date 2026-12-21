"""Avin's own browser (v0.7.26): server-side browsing session.

Render free has no Chromium, so this is an honest server-side browser:
SSRF-safe httpx fetch (reusing app.fetch protections) + HTML parsing
into a page snapshot {url, title, status, text blocks, links, forms}.
The chat shows a browser card with that rendered content preview -
NOT a screenshot and never claimed as one. JS-heavy / blocked sites
are reported honestly in the snapshot note.

Agent tools: browser_open, browser_click, browser_search,
browser_submit. Takeover: the same snapshot endpoints are exposed
authenticated in main.py so the user can drive the card themselves
(enter URL, click links, fill + submit forms, back/reload).
No cookies are stored or sent; form submits are plain GET/POST with
the fields given. Password fields are never filled by the agent.
"""
import re, ssl
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urlencode

import httpx

from .fetch import (_fetch_raw, _validate_host, FetchBlocked, _PROXY,
                    SEARCH_UA, web_search, MAX_BODY_BYTES, REQUEST_TIMEOUT)

MAX_LINKS = 60
MAX_FORMS = 8
MAX_FIELDS = 20
MAX_TEXT = 6000

_SKIP = {"script", "style", "noscript", "svg", "iframe", "object"}
_BLOCK = {"h1", "h2", "h3", "h4", "p", "li", "div", "section", "article",
          "blockquote", "pre", "td", "th", "figcaption", "summary"}
_BLOCK_MARKERS = ("captcha", "verify you are human", "are you a robot",
                  "access denied", "unusual traffic", "enable javascript")


class _PageParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base = base_url
        self.title = ""
        self._in_title = False
        self._skip = 0
        self.blocks = []
        self._buf = []
        self.links = []
        self._link = None
        self.forms = []
        self._form = None
        self._label_for = {}
        self._label_id = None
        self._label_buf = []
        self._select = None
        self._option = None
        self._textarea = None

    def _flush(self):
        t = re.sub(r"\s+", " ", "".join(self._buf)).strip()
        self._buf = []
        if len(t) >= 2:
            self.blocks.append(t)

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag in _SKIP:
            self._skip += 1
            return
        if self._skip:
            return
        if tag == "title":
            self._in_title = True
        elif tag in _BLOCK:
            self._flush()
        elif tag == "br":
            self._flush()
        elif tag == "a":
            href = (d.get("href") or "").strip()
            self._link = {"href": href, "text": []} if href else None
        elif tag == "form":
            self._form = {"action": urljoin(self.base, d.get("action") or self.base),
                          "method": (d.get("method") or "get").lower(),
                          "fields": []}
        elif tag == "label":
            self._label_id = d.get("for")
            self._label_buf = []
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = d.get("name") or d.get("id") or ""
            ftype = (d.get("type") or ("select" if tag == "select" else
                                       "textarea" if tag == "textarea" else "text")).lower()
            field = {"name": name, "type": ftype,
                     "label": d.get("placeholder") or d.get("aria-label") or name,
                     "placeholder": d.get("placeholder") or "",
                     "value": d.get("value") or "", "id": d.get("id") or ""}
            if tag == "select":
                field["options"] = []
                self._select = field
            if tag == "textarea":
                self._textarea = field
            if name and len(self._form["fields"]) < MAX_FIELDS:
                self._form["fields"].append(field)
        elif tag == "option" and self._select is not None:
            self._option = {"value": d.get("value") or "", "text": []}

    def handle_endtag(self, tag):
        if tag in _SKIP:
            self._skip = max(0, self._skip - 1)
            return
        if self._skip:
            return
        if tag == "title":
            self._in_title = False
        elif tag in _BLOCK:
            self._flush()
        elif tag == "a" and self._link is not None:
            text = re.sub(r"\s+", " ", "".join(self._link["text"])).strip()
            href = self._link["href"]
            self._link = None
            if href.startswith(("#", "javascript:", "mailto:", "tel:")):
                return
            url = urljoin(self.base, href)
            if urlparse(url).scheme not in ("http", "https"):
                return
            if text and len(self.links) < MAX_LINKS and \
                    not any(l["url"] == url and l["text"] == text for l in self.links):
                self.links.append({"text": text[:120], "url": url})
            if text:
                self._buf.append(text + " ")
        elif tag == "form" and self._form is not None:
            if self._form["fields"] and len(self.forms) < MAX_FORMS:
                for f in self._form["fields"]:
                    if f.get("id") and self._label_for.get(f["id"]):
                        f["label"] = self._label_for[f["id"]]
                    f.pop("id", None)
                self.forms.append(self._form)
            self._form = None
        elif tag == "label":
            if self._label_id:
                self._label_for[self._label_id] = re.sub(
                    r"\s+", " ", "".join(self._label_buf)).strip()
            self._label_id = None
        elif tag == "option" and self._option is not None and self._select is not None:
            text = re.sub(r"\s+", " ", "".join(self._option["text"])).strip()
            self._select["options"].append(
                {"value": self._option["value"] or text, "label": text})
            self._option = None
        elif tag == "select":
            self._select = None
        elif tag == "textarea":
            self._textarea = None

    def handle_data(self, data):
        if self._skip:
            return
        if self._in_title:
            self.title += data
            return
        if self._option is not None:
            self._option["text"].append(data)
            return
        if self._label_id:
            self._label_buf.append(data)
        if self._link is not None:
            self._link["text"].append(data)
            return
        if self._textarea is not None:
            self._textarea["value"] += data
            return
        self._buf.append(data)


def parse_page(url, status, content_type, body: bytes):
    try:
        decoded = body.decode("utf-8")
    except UnicodeDecodeError:
        decoded = body.decode("utf-8", "replace")
    p = _PageParser(url)
    try:
        p.feed(decoded)
        p._flush()
    except Exception:
        pass
    text = "\n".join(p.blocks)
    note = ""
    low = (text + " " + p.title).lower()
    if status in (401, 403, 429) or any(m in low for m in _BLOCK_MARKERS):
        note = ("This site may be blocking automated access or asking for "
                "verification - showing what it returned, honestly.")
    elif len(text.strip()) < 120 and "<script" in decoded.lower():
        note = ("This page needs JavaScript to show its content; Avin's "
                "browser reads the server HTML, so little text was visible.")
    return {"url": url, "title": p.title.strip()[:200] or urlparse(url).netloc,
            "status": status, "text": text[:MAX_TEXT],
            "links": p.links, "forms": p.forms, "note": note,
            "truncated": len(text) > MAX_TEXT}


def normalize_url(url):
    u = (url or "").strip()
    if not u:
        return ""
    host = re.sub(r"^https?://", "", u, flags=re.I).split("/")[0]
    if " " in u or "." not in host:
        return "https://www.bing.com/search?q=" + urlencode({"q": u})[2:]
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u
    return u


async def browser_open(url, _resolver=None):
    """Open a URL, return snapshot dict or {error}."""
    u = normalize_url(url)
    if not u:
        return {"error": "No URL given."}
    raw = await _fetch_raw(u, _resolver=_resolver, headers=SEARCH_UA)
    if not raw["ok"]:
        return {"error": raw["message"], "url": u}
    snap = parse_page(raw["url"], raw["status"], raw["content_type"], raw["body"])
    if raw.get("truncated"):
        snap["note"] = (snap["note"] + " Page truncated at size cap.").strip()
    return snap


async def browser_submit(action, method, fields, _resolver=None):
    """Submit a form (GET query or POST form-encoded), SSRF-safe."""
    u = normalize_url(action)
    fields = {str(k): str(v) for k, v in (fields or {}).items()
              if str(k).strip()}
    if (method or "get").lower() != "post":
        sep = "&" if "?" in u else "?"
        return await browser_open(u + (sep + urlencode(fields) if fields else ""),
                                  _resolver=_resolver)
    parsed = urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"error": "FETCH BLOCKED: only http/https form actions.", "url": u}
    if parsed.username or parsed.password:
        return {"error": "FETCH BLOCKED: credentials in URL not allowed.", "url": u}
    try:
        await _validate_host(parsed.hostname, resolver=_resolver)
    except FetchBlocked as e:
        return {"error": f"FETCH BLOCKED: {e}", "url": u}
    ctx = ssl.create_default_context()
    try:
        async with httpx.AsyncClient(trust_env=False, proxy=_PROXY, verify=ctx,
                                     follow_redirects=False,
                                     timeout=REQUEST_TIMEOUT) as client:
            async with client.stream("POST", u, data=fields,
                                     headers=SEARCH_UA) as r:
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("location")
                    if loc:
                        return await browser_open(urljoin(u, loc), _resolver=_resolver)
                body = bytearray()
                async for chunk in r.aiter_bytes(65536):
                    body += chunk
                    if len(body) > MAX_BODY_BYTES:
                        break
                return parse_page(u, r.status_code,
                                  r.headers.get("content-type", ""), bytes(body))
    except Exception as e:
        return {"error": f"FETCH FAILED: {type(e).__name__}: {str(e)[:200]}", "url": u}


class BrowserSession:
    """Per-task browsing state: current snapshot + history stack."""
    def __init__(self):
        self.current = None
        self.history = []

    def _set(self, snap):
        if snap and not snap.get("error"):
            if self.current:
                self.history.append(self.current["url"])
            self.current = snap
        return snap

    async def open(self, url):
        return self._set(await browser_open_real(url))

    async def click(self, target):
        """Click by link text, index (1-based), or URL."""
        t = str(target or "").strip()
        if self.current:
            links = self.current.get("links") or []
            if t.isdigit() and 1 <= int(t) <= len(links):
                return await self.open(links[int(t) - 1]["url"])
            low = t.lower()
            for l in links:
                if low and low in l["text"].lower():
                    return await self.open(l["url"])
        if re.match(r"^(https?://|[\w-]+(\.[\w-]+)+)", t):
            return await self.open(t)
        if self.current and real_browser_available():
            return self._set(await browser_open_real(self.current["url"], "click", t))
        return {"error": f"No link matching '{t}' on the current page. "
                         "Use browser_open with a URL or browser_search."}

    async def search(self, query):
        text = await web_search(query)
        links = []
        for m in re.finditer(r"^\d+\.\s+(.+)\n\s+URL:\s+(\S+)", text, re.M):
            links.append({"text": m.group(1).strip()[:120], "url": m.group(2)})
        snap = {"url": "https://www.bing.com/search?q=" + urlencode({"q": query})[2:],
                "title": f"Search: {query}", "status": 200,
                "text": text[:MAX_TEXT], "links": links[:MAX_LINKS],
                "forms": [], "note": "", "truncated": False}
        return self._set(snap)

    async def action(self, action, target="", text=""):
        if not self.current:
            return {"error": "No page open. Use browser_open first."}
        return self._set(await browser_open_real(
            self.current["url"], action, target, text))

    async def submit(self, fields, form_index=0):
        if not self.current or not self.current.get("forms"):
            return {"error": "No form on the current page."}
        forms = self.current["forms"]
        form = forms[min(max(int(form_index or 0), 0), len(forms) - 1)]
        merged = {}
        for f in form["fields"]:
            if f["type"] in ("password",):
                continue  # agent never fills/submits passwords
            if f["type"] in ("submit", "button", "image", "reset"):
                continue
            merged[f["name"]] = f.get("value") or ""
        merged.update({str(k): str(v) for k, v in (fields or {}).items()})
        return self._set(await browser_submit(form["action"], form["method"], merged))


def snapshot_for_agent(snap):
    if not snap:
        return "BROWSER: no page open."
    if snap.get("error"):
        return f"BROWSER ERROR: {snap['error']}"
    lines = [f"BROWSER PAGE: {snap['title']}", f"URL: {snap['url']}",
             f"Status: {snap['status']}"]
    if snap.get("note"):
        lines.append("NOTE: " + snap["note"])
    if snap.get("engine"):
        lines.append("Engine: " + snap["engine"] + (" (real screenshot in card)" if snap.get("screenshot") else ""))
    lines.append("Content:\n" + (snap["text"][:4000] or "(no readable text)"))
    if snap.get("links"):
        lines.append("Links (browser_click by number or text):")
        for i, l in enumerate(snap["links"][:25], 1):
            lines.append(f"{i}. {l['text']} -> {l['url']}")
    if snap.get("forms"):
        lines.append("Forms (browser_submit with fields):")
        for i, f in enumerate(snap["forms"]):
            names = ", ".join(x["name"] + f"({x['type']})" for x in f["fields"]
                              if x["type"] not in ("submit", "button", "hidden"))
            lines.append(f"form {i}: {f['method'].upper()} {f['action']} fields: {names}")
    return "\n".join(lines)

# --- Real Chromium via Cloudflare Browser Run Quick Actions (v0.8.0) ---
# POST /accounts/<id>/browser-run/snapshot {url, formats:[content,screenshot]}
# returns rendered HTML + base64 screenshot from a real headless Chrome.
# Needs token permission "Browser Run - Edit". Existing Workers AI token
# may NOT have it: then CF returns 403 and we report code
# CF_BROWSER_PERMISSION so the token can be updated. Fallback is the
# server-side snapshot above. Free tier ~10 min browser/day, so results
# are cached per URL for 5 minutes.
import os, json, time as _time
_cf_cache = {}
CF_ERROR_CODES = {401: "CF_BROWSER_AUTH", 403: "CF_BROWSER_PERMISSION",
                  429: "CF_BROWSER_QUOTA"}

def _cf_creds():
    return (os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip(),
            os.environ.get("CLOUDFLARE_API_TOKEN", "").strip())

def cf_browser_configured():
    a, t = _cf_creds()
    return bool(a and t)

def _action_script(action, target="", text=""):
    """JS injected via addScriptTag to click/type/scroll in real Chrome
    before the screenshot is captured. Values are JSON-escaped."""
    tgt, txt = json.dumps(str(target or "")), json.dumps(str(text or ""))
    if action == "scroll":
        return f"window.scrollTo(0, {int(text) if str(text).isdigit() else 800});"
    if action == "click":
        return (f"(()=>{{const t={tgt}.toLowerCase();"
                "const els=[...document.querySelectorAll('a,button,[role=button],input[type=submit]')];"
                "const el=els.find(e=>(e.innerText||e.value||'').trim().toLowerCase().includes(t))"
                "||document.querySelector(t); if(el){el.scrollIntoView(); el.click();}else{document.title+=' [avin-click-miss]';}})();")
    if action == "type":
        return (f"(()=>{{const el=document.querySelector({tgt})||"
                "document.querySelector('input[type=search],input[type=text],input:not([type]),textarea');"
                f"if(el){{el.focus(); el.value={txt};"
                "el.dispatchEvent(new Event('input',{bubbles:true}));"
                "el.dispatchEvent(new Event('change',{bubbles:true}));}else{document.title+=' [avin-type-miss]';}})();")
    return ""

async def cf_browser_snapshot(url, action="", target="", text="", _transport=None):
    """Real Chromium snapshot or {error, code}. Never raises."""
    account, token = _cf_creds()
    if not account or not token:
        return {"error": "Cloudflare Browser Run not configured (env missing).",
                "code": "CF_BROWSER_NOT_CONFIGURED"}
    u = normalize_url(url)
    # SSRF guard: same host validation as fetch before handing URL to CF
    host = urlparse(u).hostname or ""
    try:
        await _validate_host(host)
    except Exception as e:
        return {"error": f"FETCH BLOCKED: {e}", "code": "SSRF_BLOCKED", "url": u}
    cache_key = (u, action, target, text)
    hit = _cf_cache.get(cache_key)
    if hit and _time.time() - hit[0] < 300:
        return dict(hit[1])
    body = {"url": u, "formats": ["content", "screenshot"],
            "viewport": {"width": 1280, "height": 800},
            "gotoOptions": {"waitUntil": "networkidle2", "timeout": 30000},
            "screenshotOptions": {"type": "jpeg", "quality": 72}}
    script = _action_script(action, target, text)
    if script:
        body["addScriptTag"] = [{"content": script}]
    api = (f"https://api.cloudflare.com/client/v4/accounts/{account}"
           "/browser-run/snapshot")
    try:
        async with httpx.AsyncClient(trust_env=False, proxy=_PROXY,
                                     timeout=60.0, transport=_transport) as c:
            r = await c.post(api, json=body, headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json"})
    except Exception as e:
        return {"error": f"Cloudflare Browser Run unreachable: {type(e).__name__}",
                "code": "CF_BROWSER_NETWORK", "url": u}
    if r.status_code != 200:
        code = CF_ERROR_CODES.get(r.status_code, f"CF_BROWSER_HTTP_{r.status_code}")
        detail = ""
        try:
            errs = (r.json() or {}).get("errors") or []
            detail = "; ".join(str(e.get("message", "")) for e in errs)[:200]
        except Exception:
            pass
        hint = (" Token needs 'Browser Run - Edit' permission - update "
                "CLOUDFLARE_API_TOKEN." if code == "CF_BROWSER_PERMISSION" else
                " Free browser minutes may be exhausted for today."
                if code == "CF_BROWSER_QUOTA" else "")
        return {"error": f"Cloudflare Browser Run HTTP {r.status_code}. {detail}{hint}".strip(),
                "code": code, "url": u}
    try:
        result = (r.json() or {}).get("result") or {}
    except Exception:
        return {"error": "Cloudflare returned unreadable data.",
                "code": "CF_BROWSER_BAD_RESPONSE", "url": u}
    html = result.get("content") or ""
    shot = result.get("screenshot") or ""
    snap = parse_page(u, 200, "text/html", html.encode("utf-8", "replace"))
    if "[avin-click-miss]" in snap["title"] or "[avin-type-miss]" in snap["title"]:
        return {"error": f"No element matching '{target}' on the page.",
                "code": "ELEMENT_NOT_FOUND", "url": u}
    snap["engine"] = "chromium"
    snap["note"] = ""
    if shot:
        raw = shot.split(",", 1)[-1] if shot.startswith("data:") else shot
        if len(raw) <= 2_200_000:
            snap["screenshot"] = "data:image/jpeg;base64," + raw
    ms = r.headers.get("x-browser-ms-used")
    if ms:
        snap["browserMs"] = ms
    _cf_cache[cache_key] = (_time.time(), dict(snap))
    return snap

# --- Local Chromium engine (Railway/VPS, no daily limit) ---
# BROWSER_ENGINE=local      -> local Chromium, Cloudflare fallback
# BROWSER_ENGINE=cloudflare -> Cloudflare only (Render behaviour)
# BROWSER_ENGINE=auto/unset -> local if a Chromium binary exists,
#                              else Cloudflare, else server snapshot
from .local_browser import chromium_binary, local_snapshot

def browser_engine():
    eng = os.environ.get("BROWSER_ENGINE", "auto").strip().lower()
    return eng if eng in ("local", "cloudflare", "auto") else "auto"

def real_browser_available():
    eng = browser_engine()
    if eng == "cloudflare":
        return cf_browser_configured()
    return bool(chromium_binary()) or cf_browser_configured()

async def local_browser_snapshot(url, action="", target="", text=""):
    """Real local Chromium snapshot or {error, code}. Never raises."""
    u = normalize_url(url)
    host = urlparse(u).hostname or ""
    try:
        await _validate_host(host)
    except Exception as e:
        return {"error": f"FETCH BLOCKED: {e}", "code": "SSRF_BLOCKED", "url": u}
    result = await local_snapshot(u, _action_script(action, target, text))
    if result.get("error"):
        result.setdefault("url", u)
        return result
    snap = parse_page(result["url"], 200, "text/html",
                      result["html"].encode("utf-8", "replace"))
    if "[avin-click-miss]" in snap["title"] or "[avin-type-miss]" in snap["title"]:
        return {"error": f"No element matching '{target}' on the page.",
                "code": "ELEMENT_NOT_FOUND", "url": u}
    snap["engine"] = "chromium-local"
    snap["note"] = ""
    shot = result.get("screenshot_b64") or ""
    if shot and len(shot) <= 2_200_000:
        snap["screenshot"] = "data:image/jpeg;base64," + shot
    return snap

async def browser_open_real(url, action="", target="", text=""):
    """Real Chromium first (local and/or Cloudflare per BROWSER_ENGINE),
    honest fallback to server snapshot."""
    eng = browser_engine()
    errors = []
    if eng in ("local", "auto") and (eng == "local" or chromium_binary()):
        snap = await local_browser_snapshot(url, action, target, text)
        if not snap.get("error"):
            return snap
        if snap.get("code") in ("ELEMENT_NOT_FOUND", "SSRF_BLOCKED"):
            return snap
        errors.append(snap)  # local failed -> Cloudflare fallback
    if eng in ("cloudflare", "auto", "local"):
        snap = await cf_browser_snapshot(url, action, target, text)
        if not snap.get("error"):
            return snap
        if snap.get("code") in ("ELEMENT_NOT_FOUND", "SSRF_BLOCKED"):
            return snap
        errors.append(snap)
    fallback = await browser_open(url)
    if fallback.get("error"):
        return fallback
    fallback["engine"] = "snapshot-fallback"
    if errors:
        last = errors[-1]
        fallback["browserError"] = {"code": last.get("code", ""),
                                    "message": last["error"]}
    fallback["note"] = ((fallback.get("note") or "") +
                        " Real Chromium unavailable right now - showing rendered-content fallback.").strip()
    return fallback
