"""Local Chromium engine (Railway/VPS): real headless Chrome via CDP.

Lightweight, no Playwright. One lazy Chromium process reused; each
snapshot opens a tab, navigates, optionally runs an action script,
captures a small JPEG + capped rendered HTML, closes the tab.

Hang-proofing (21 Dec Railway incident: /browser/open hit the 90s
client timeout while health said local=true). Root causes fixed:
- every CDP/HTTP/WS wait had its own 10-30s timeout and they stacked
  past 90s; now ONE hard deadline (default 28s, max 30s) budgets all
  stages, then the caller falls back to Cloudflare;
- Page.loadEventFired could fire before wait_event() started, so it
  waited the full 20s; now document.readyState is polled and the
  screenshot is taken anyway once the budget for loading is spent;
- the serialization lock queued unboundedly behind a hung snapshot;
  now lock wait is capped and a timeout kills Chromium so the next
  request starts clean instead of queueing behind a corpse;
- full outerHTML + 1280x800 q72 screenshot were heavy on 1GB RAM;
  now HTML is capped in-page and the shot is 1024x640 q55.
Stage timings are logged (logger "avin.local_browser") so Railway
logs show exactly where a slow snapshot spent its time.

Env: CHROMIUM_BIN, CHROMIUM_PORT, LOCAL_BROWSER_TIMEOUT (seconds).
Never raises: failures come back as {error, code}.
"""
import asyncio
import json
import logging
import os
import shutil
import subprocess
import time

import httpx

log = logging.getLogger("avin.local_browser")

_CANDIDATES = ("chromium", "chromium-browser", "google-chrome",
               "google-chrome-stable", "chrome", "headless_shell")
VIEW_W, VIEW_H, SHOT_QUALITY = 1024, 640, 55
HTML_CAP = 300_000
_lock = asyncio.Lock()
_proc = None
_last_ready = 0.0


def _total_timeout():
    try:
        return max(5.0, min(30.0, float(
            os.environ.get("LOCAL_BROWSER_TIMEOUT", "28"))))
    except ValueError:
        return 28.0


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
            # memory: one process, no zygote/renderer sprawl on 1GB RAM
            "--single-process", "--no-zygote",
            "--disable-software-rasterizer",
            "--renderer-process-limit=1",
            "--js-flags=--max-old-space-size=256",
            "--disable-features=Translate,MediaRouter,OptimizationHints",
            f"--window-size={VIEW_W},{VIEW_H}",
            f"--remote-debugging-port={_port()}",
            "--remote-debugging-address=127.0.0.1",
            "--user-data-dir=/tmp/avin-chromium-profile",
            "about:blank"]


def _kill_chromium(reason):
    global _proc, _last_ready
    _last_ready = 0.0
    if _proc is not None and _proc.poll() is None:
        log.warning("killing chromium: %s", reason)
        try:
            _proc.kill()
        except Exception:
            pass
    _proc = None


async def _cdp_ready(timeout):
    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(trust_env=False, timeout=1.0) as c:
        while time.monotonic() < deadline:
            try:
                r = await c.get(f"http://127.0.0.1:{_port()}/json/version")
                if r.status_code == 200:
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.2)
    return False


async def _ensure_chromium(deadline):
    """Start Chromium if needed. Returns (ok, error_dict)."""
    global _proc, _last_ready
    if _proc is not None and _proc.poll() is None:
        # Recently proven ready: skip the probe entirely (it was a
        # per-request stall when CDP was busy rendering).
        if time.monotonic() - _last_ready < 30:
            return True, None
        if await _cdp_ready(1.0):
            _last_ready = time.monotonic()
            return True, None
        _kill_chromium("CDP unresponsive on reuse probe")
    binary = chromium_binary()
    if not binary:
        return False, {"error": "Local Chromium is not installed on this host.",
                       "code": "LOCAL_BROWSER_NOT_INSTALLED"}
    t0 = time.monotonic()
    try:
        _proc = subprocess.Popen(
            _flags(binary), stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True)
    except Exception as e:
        return False, {"error": f"Chromium failed to start: {type(e).__name__}",
                       "code": "LOCAL_BROWSER_FAILED"}
    budget = max(1.0, min(8.0, deadline - time.monotonic() - 8.0))
    if not await _cdp_ready(budget):
        _kill_chromium("CDP did not come up")
        return False, {"error": "Chromium started but CDP did not come up.",
                       "code": "LOCAL_BROWSER_FAILED"}
    _last_ready = time.monotonic()
    log.info("chromium started in %.1fs", time.monotonic() - t0)
    return True, None


class _CDP:
    """Minimal CDP client: id-matched request/response over websocket."""

    def __init__(self, ws):
        self.ws = ws
        self._id = 0
        self._pending = {}
        self._reader = asyncio.create_task(self._read())

    async def _read(self):
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                mid = msg.get("id")
                if mid is not None and mid in self._pending:
                    self._pending.pop(mid).set_result(msg)
        except Exception:
            pass
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("CDP socket closed"))
        self._pending.clear()

    async def call(self, method, params=None, timeout=10.0):
        self._id += 1
        mid = self._id
        fut = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        try:
            await asyncio.wait_for(
                self.ws.send(json.dumps(
                    {"id": mid, "method": method, "params": params or {}})),
                timeout)
            msg = await asyncio.wait_for(fut, timeout)
        finally:
            self._pending.pop(mid, None)
        if "error" in msg:
            raise RuntimeError(f"{method}: {msg['error'].get('message', msg['error'])}")
        return msg.get("result") or {}

    async def close(self):
        self._reader.cancel()
        try:
            await asyncio.wait_for(self.ws.close(), 2.0)
        except Exception:
            pass


def _remaining(deadline, cap):
    return max(0.5, min(cap, deadline - time.monotonic()))


async def _wait_ready(cdp, deadline, budget):
    """Poll readyState; screenshot proceeds even if load never fires."""
    end = min(deadline - 5.0, time.monotonic() + budget)
    while time.monotonic() < end:
        try:
            r = await cdp.call("Runtime.evaluate",
                               {"expression": "document.readyState",
                                "returnByValue": True}, timeout=2.0)
            if (r.get("result") or {}).get("value") == "complete":
                return True
        except Exception:
            return False
        await asyncio.sleep(0.25)
    return False


async def _snapshot_locked(url, action_script, deadline):
    t0 = time.monotonic()
    ok, err = await _ensure_chromium(deadline)
    if not ok:
        return err
    import websockets  # local import: only needed when engine runs

    base = f"http://127.0.0.1:{_port()}"
    async with httpx.AsyncClient(
            trust_env=False, timeout=_remaining(deadline, 5.0)) as c:
        r = await c.put(f"{base}/json/new?about:blank")
        if r.status_code != 200:
            r = await c.get(f"{base}/json/new?about:blank")
        if r.status_code != 200:
            return {"error": f"Chromium tab create failed HTTP {r.status_code}.",
                    "code": "LOCAL_BROWSER_FAILED"}
        tab = r.json()
    ws_url, tab_id = tab.get("webSocketDebuggerUrl", ""), tab.get("id", "")
    cdp = None
    try:
        ws = await websockets.connect(
            ws_url, max_size=8 * 1024 * 1024,
            open_timeout=_remaining(deadline, 5.0), close_timeout=2.0,
            ping_interval=None)
        cdp = _CDP(ws)
        # No Page/Runtime.enable: evaluate + captureScreenshot work
        # without them, and each enable was another possible stall.
        await cdp.call("Emulation.setDeviceMetricsOverride",
                       {"width": VIEW_W, "height": VIEW_H,
                        "deviceScaleFactor": 1, "mobile": False},
                       timeout=_remaining(deadline, 5.0))
        await cdp.call("Page.navigate", {"url": url},
                       timeout=_remaining(deadline, 10.0))
        loaded = await _wait_ready(cdp, deadline, budget=8.0)
        log.info("navigate %s loaded=%s %.1fs", url, loaded,
                 time.monotonic() - t0)
        await asyncio.sleep(0.3)
        if action_script:
            await cdp.call("Runtime.evaluate",
                           {"expression": action_script, "awaitPromise": True},
                           timeout=_remaining(deadline, 5.0))
            await asyncio.sleep(0.5)
            await _wait_ready(cdp, deadline, budget=3.0)
        data = {}
        try:
            final = await cdp.call("Runtime.evaluate", {
                "expression": "JSON.stringify({url:location.href,"
                              "title:document.title,"
                              f"html:document.documentElement.outerHTML.slice(0,{HTML_CAP})}})",
                "returnByValue": True}, timeout=_remaining(deadline, 5.0))
            data = json.loads(final.get("result", {}).get("value") or "{}")
        except Exception as e:
            log.warning("html extract failed %s: %s", url, type(e).__name__)
        shot = await cdp.call("Page.captureScreenshot",
                              {"format": "jpeg", "quality": SHOT_QUALITY,
                               "captureBeyondViewport": False},
                              timeout=_remaining(deadline, 8.0))
        log.info("snapshot %s done %.1fs shot=%dKB", url,
                 time.monotonic() - t0, len(shot.get("data") or "") * 3 // 4096)
        return {"url": data.get("url") or url,
                "title": data.get("title") or "",
                "html": data.get("html") or "",
                "screenshot_b64": shot.get("data") or ""}
    except asyncio.TimeoutError:
        _kill_chromium(f"stage timeout on {url}")
        return {"error": "Local Chromium timed out.",
                "code": "LOCAL_BROWSER_TIMEOUT"}
    except Exception as e:
        log.warning("snapshot %s failed %.1fs: %s: %s", url,
                    time.monotonic() - t0, type(e).__name__, str(e)[:160])
        return {"error": f"Local Chromium failed: {type(e).__name__}: {str(e)[:160]}",
                "code": "LOCAL_BROWSER_FAILED"}
    finally:
        if cdp is not None:
            await cdp.close()
        if tab_id:
            try:
                async with httpx.AsyncClient(trust_env=False, timeout=2.0) as c:
                    await c.get(f"{base}/json/close/{tab_id}")
            except Exception:
                pass


async def local_snapshot(url, action_script=""):
    """Serialized (one tab at a time = low RAM), hard total deadline,
    then caller falls back to Cloudflare. Never raises."""
    total = _total_timeout()
    try:
        await asyncio.wait_for(_lock.acquire(), timeout=3.0)
    except asyncio.TimeoutError:
        log.warning("local browser busy, skipping to fallback: %s", url)
        return {"error": "Local Chromium busy with another page.",
                "code": "LOCAL_BROWSER_BUSY"}
    try:
        deadline = time.monotonic() + total
        return await asyncio.wait_for(
            _snapshot_locked(url, action_script, deadline), timeout=total + 2.0)
    except asyncio.TimeoutError:
        _kill_chromium(f"total {total:.0f}s timeout on {url}")
        return {"error": "Local Chromium timed out.",
                "code": "LOCAL_BROWSER_TIMEOUT"}
    except Exception as e:
        return {"error": f"Local Chromium failed: {type(e).__name__}",
                "code": "LOCAL_BROWSER_FAILED"}
    finally:
        _lock.release()
