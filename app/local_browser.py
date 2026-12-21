"""Local Chromium engine (Railway/VPS): real headless Chrome via CDP.

Lightweight on purpose - no Playwright/Puppeteer dependency. One lazy
Chromium process is kept alive and reused; each snapshot opens a tab,
navigates, optionally runs an action script (click/type/scroll),
captures a JPEG screenshot + rendered HTML, then closes the tab.
CDP is spoken over a websocket (websockets lib, already pulled in by
uvicorn[standard] and pinned in requirements.txt).

Env:
  BROWSER_ENGINE=local|cloudflare|auto   (handled in app/browser.py)
  CHROMIUM_BIN=/usr/bin/chromium         (optional override)
  CHROMIUM_PORT=9222                     (optional, localhost only)

On hosts without Chromium (Render free) chromium_binary() returns ""
and the caller falls back to Cloudflare Browser Run. Never raises:
failures come back as {error, code}.
"""
import asyncio
import json
import os
import shutil
import subprocess
import time

import httpx

_CANDIDATES = ("chromium", "chromium-browser", "google-chrome",
               "google-chrome-stable", "chrome", "headless_shell")
_lock = asyncio.Lock()
_proc = None


def chromium_binary():
    override = os.environ.get("CHROMIUM_BIN", "").strip()
    if override:
        return override if os.path.exists(override) else ""
    for name in _CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return ""


def _port():
    try:
        return int(os.environ.get("CHROMIUM_PORT", "9222"))
    except ValueError:
        return 9222


def _flags(binary):
    return [binary,
            "--headless=new", "--no-sandbox", "--disable-gpu",
            "--disable-dev-shm-usage", "--disable-extensions",
            "--disable-background-networking", "--disable-sync",
            "--disable-default-apps", "--no-first-run",
            "--mute-audio", "--hide-scrollbars",
            "--window-size=1280,800",
            f"--remote-debugging-port={_port()}",
            "--remote-debugging-address=127.0.0.1",
            "--user-data-dir=/tmp/avin-chromium-profile",
            "about:blank"]


async def _cdp_ready(timeout=12.0):
    deadline = time.time() + timeout
    async with httpx.AsyncClient(trust_env=False, timeout=2.0) as c:
        while time.time() < deadline:
            try:
                r = await c.get(f"http://127.0.0.1:{_port()}/json/version")
                if r.status_code == 200:
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.25)
    return False


async def _ensure_chromium():
    """Start Chromium if needed. Returns (ok, error_dict)."""
    global _proc
    if _proc is not None and _proc.poll() is None and await _cdp_ready(1.5):
        return True, None
    binary = chromium_binary()
    if not binary:
        return False, {"error": "Local Chromium is not installed on this host.",
                       "code": "LOCAL_BROWSER_NOT_INSTALLED"}
    if _proc is not None and _proc.poll() is None:
        try:
            _proc.terminate()
        except Exception:
            pass
    try:
        _proc = subprocess.Popen(
            _flags(binary), stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True)
    except Exception as e:
        return False, {"error": f"Chromium failed to start: {type(e).__name__}",
                       "code": "LOCAL_BROWSER_FAILED"}
    if not await _cdp_ready():
        return False, {"error": "Chromium started but CDP did not come up.",
                       "code": "LOCAL_BROWSER_FAILED"}
    return True, None


class _CDP:
    """Minimal CDP client: id-matched request/response over websocket."""

    def __init__(self, ws):
        self.ws = ws
        self._id = 0
        self.events = asyncio.Queue()
        self._pending = {}
        self._reader = asyncio.create_task(self._read())

    async def _read(self):
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                mid = msg.get("id")
                if mid is not None and mid in self._pending:
                    self._pending.pop(mid).set_result(msg)
                elif msg.get("method"):
                    self.events.put_nowait(msg)
        except Exception:
            pass
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("CDP socket closed"))
        self._pending.clear()

    async def call(self, method, params=None, timeout=30.0):
        self._id += 1
        mid = self._id
        fut = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        await self.ws.send(json.dumps(
            {"id": mid, "method": method, "params": params or {}}))
        msg = await asyncio.wait_for(fut, timeout)
        if "error" in msg:
            raise RuntimeError(f"{method}: {msg['error'].get('message', msg['error'])}")
        return msg.get("result") or {}

    async def wait_event(self, method, timeout=20.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                msg = await asyncio.wait_for(
                    self.events.get(), max(0.1, deadline - time.time()))
            except asyncio.TimeoutError:
                break
            if msg.get("method") == method:
                return True
        return False

    async def close(self):
        self._reader.cancel()
        try:
            await self.ws.close()
        except Exception:
            pass


async def _snapshot_locked(url, action_script=""):
    ok, err = await _ensure_chromium()
    if not ok:
        return err
    import websockets  # local import: only needed when engine runs

    base = f"http://127.0.0.1:{_port()}"
    async with httpx.AsyncClient(trust_env=False, timeout=10.0) as c:
        # Newer Chrome requires PUT for /json/new
        r = await c.put(f"{base}/json/new?about:blank")
        if r.status_code != 200:
            r = await c.get(f"{base}/json/new?about:blank")
        if r.status_code != 200:
            return {"error": f"Chromium tab create failed HTTP {r.status_code}.",
                    "code": "LOCAL_BROWSER_FAILED"}
        tab = r.json()
    ws_url = tab.get("webSocketDebuggerUrl", "")
    tab_id = tab.get("id", "")
    cdp = None
    try:
        ws = await websockets.connect(ws_url, max_size=16 * 1024 * 1024)
        cdp = _CDP(ws)
        await cdp.call("Page.enable")
        await cdp.call("Runtime.enable")
        await cdp.call("Emulation.setDeviceMetricsOverride",
                       {"width": 1280, "height": 800,
                        "deviceScaleFactor": 1, "mobile": False})
        await cdp.call("Page.navigate", {"url": url})
        # Load event, but don't hang forever on slow pages
        await cdp.wait_event("Page.loadEventFired", timeout=20.0)
        await asyncio.sleep(0.6)  # let JS settle a beat
        if action_script:
            await cdp.call("Runtime.evaluate",
                           {"expression": action_script, "awaitPromise": True},
                           timeout=15.0)
            await asyncio.sleep(0.9)  # navigation/render after action
        final = await cdp.call("Runtime.evaluate", {
            "expression": "JSON.stringify({url:location.href,"
                          "title:document.title,"
                          "html:document.documentElement.outerHTML})",
            "returnByValue": True}, timeout=20.0)
        data = json.loads(
            final.get("result", {}).get("value") or "{}")
        shot = await cdp.call("Page.captureScreenshot",
                              {"format": "jpeg", "quality": 72,
                               "captureBeyondViewport": False}, timeout=20.0)
        return {"url": data.get("url") or url,
                "title": data.get("title") or "",
                "html": data.get("html") or "",
                "screenshot_b64": shot.get("data") or ""}
    except Exception as e:
        return {"error": f"Local Chromium failed: {type(e).__name__}: {str(e)[:160]}",
                "code": "LOCAL_BROWSER_FAILED"}
    finally:
        if cdp is not None:
            await cdp.close()
        if tab_id:
            try:
                async with httpx.AsyncClient(trust_env=False, timeout=5.0) as c:
                    await c.get(f"{base}/json/close/{tab_id}")
            except Exception:
                pass


async def local_snapshot(url, action_script=""):
    """Serialized (one tab at a time = low RAM). {url,title,html,
    screenshot_b64} or {error, code}. Never raises."""
    async with _lock:
        try:
            return await asyncio.wait_for(
                _snapshot_locked(url, action_script), timeout=75.0)
        except asyncio.TimeoutError:
            return {"error": "Local Chromium timed out.",
                    "code": "LOCAL_BROWSER_TIMEOUT"}
        except Exception as e:
            return {"error": f"Local Chromium failed: {type(e).__name__}",
                    "code": "LOCAL_BROWSER_FAILED"}
