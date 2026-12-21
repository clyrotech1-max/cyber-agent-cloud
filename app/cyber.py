"""Avin Cyber Dashboard (v0.8.0): defensive website health.

Public checks (any public site): HTTPS headers, SSL expiry, DNS,
redirect - read-only, like a browser visit. Deep scan (ports, exposed
paths, login defence) stays allowlist-gated via app.scan. Phishing link
checker is heuristic + honest about limits. No exploitation ever.
"""
import asyncio, ipaddress, os, re, socket, ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
import httpx

_PROXY = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or None
UA = {"User-Agent": "Avin-Cyber/0.8 (defensive-health-check)"}
SEC_HEADERS = ["strict-transport-security", "content-security-policy",
               "x-frame-options", "x-content-type-options", "referrer-policy",
               "permissions-policy"]
FIXES = {
    "strict-transport-security": "Add HSTS: max-age=31536000; includeSubDomains",
    "content-security-policy": "Add a Content-Security-Policy to limit XSS impact",
    "x-frame-options": "Add X-Frame-Options: DENY or SAMEORIGIN (clickjacking)",
    "x-content-type-options": "Add X-Content-Type-Options: nosniff",
    "referrer-policy": "Add Referrer-Policy: strict-origin-when-cross-origin",
    "permissions-policy": "Add Permissions-Policy to disable unused browser features",
}

def clean_host(raw):
    h = re.sub(r"^https?://", "", (raw or "").strip(), flags=re.I)
    h = h.split("/")[0].split("@")[-1].split(":")[0].strip().lower()
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", h or ""):
        raise ValueError("Enter a valid domain like example.com")
    return h

def _is_private(host):
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except Exception:
        return None, []
    ips = sorted({i[4][0] for i in infos})
    priv = any(ipaddress.ip_address(ip).is_private or
               ipaddress.ip_address(ip).is_loopback or
               ipaddress.ip_address(ip).is_link_local for ip in ips)
    return priv, ips

def ssl_info(host, timeout=8):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "")
        return {"expires": exp.date().isoformat(), "daysLeft": days, "issuer": issuer}
    except Exception as e:
        return {"error": str(e)[:140]}

async def public_health(host):
    host = clean_host(host)
    priv, ips = await asyncio.to_thread(_is_private, host)
    if priv is None:
        raise ValueError(f"DNS lookup failed for {host}.")
    if priv:
        raise ValueError("That domain resolves to a private/internal address - blocked.")
    findings, headers = [], {}
    status = 0
    async with httpx.AsyncClient(trust_env=False, proxy=_PROXY, headers=UA,
                                 follow_redirects=True, timeout=15.0) as c:
        r = await c.get(f"https://{host}/")
        status = r.status_code
        for h in SEC_HEADERS:
            headers[h] = r.headers.get(h) or "MISSING"
        server = r.headers.get("server", "")
        cookies = r.headers.get_list("set-cookie", [])
    score = 100
    for h in SEC_HEADERS:
        if headers[h] == "MISSING":
            score -= 10
            findings.append({"severity": "medium", "text": f"{h} missing. Fix: {FIXES[h]}"})
        else:
            findings.append({"severity": "ok", "text": f"{h} present"})
    if server and re.search(r"\d", server):
        score -= 5
        findings.append({"severity": "low", "text": f"Server header leaks version: {server}"})
    bad_cookies = [ck.split(";")[0] for ck in cookies
                   if not all(f in ck.lower() for f in ("secure", "httponly", "samesite"))]
    if bad_cookies:
        score -= 8
        findings.append({"severity": "low",
                         "text": "Cookies missing Secure/HttpOnly/SameSite: " + ", ".join(bad_cookies[:5])})
    sslr = await asyncio.to_thread(ssl_info, host)
    if sslr.get("error"):
        score -= 25
        findings.append({"severity": "high", "text": f"SSL check failed: {sslr['error']}"})
    elif sslr["daysLeft"] < 0:
        score -= 40
        findings.append({"severity": "high", "text": "SSL certificate EXPIRED"})
    elif sslr["daysLeft"] < 21:
        score -= 12
        findings.append({"severity": "medium",
                         "text": f"SSL expires in {sslr['daysLeft']} days - renew soon"})
    else:
        findings.append({"severity": "ok",
                         "text": f"SSL valid, {sslr['daysLeft']} days left ({sslr.get('issuer','')})"})
    # DNS records (best-effort, stdlib only gives A/AAAA)
    dns = {"A/AAAA": ips}
    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"host": host, "url": f"https://{host}/", "status": status,
            "score": score, "grade": grade, "headers": headers, "ssl": sslr,
            "dns": dns, "findings": findings,
            "checkedAt": datetime.now(timezone.utc).isoformat(),
            "scope": "Public read-only health check. Deep scan runs only for allowlisted (your) domains."}

_BRANDS = ["paypal", "apple", "microsoft", "google", "amazon", "facebook",
           "instagram", "whatsapp", "netflix", "binance", "bank", "easypaisa", "jazzcash"]
def phishing_check(raw_url):
    u = (raw_url or "").strip()
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u
    p = urlparse(u)
    host = (p.hostname or "").lower()
    flags, score = [], 0
    if p.scheme != "https":
        score += 25; flags.append("Not HTTPS - data can be intercepted")
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        score += 35; flags.append("Raw IP address instead of a domain name")
    if "@" in u.split("/")[2] if len(u.split("/")) > 2 else False:
        score += 30; flags.append("@ in URL hides the real destination")
    if host.count("-") >= 3:
        score += 12; flags.append("Many hyphens in domain (common in fake sites)")
    if host.count(".") >= 4:
        score += 12; flags.append("Unusually many subdomains")
    if re.search(r"(login|verify|secure|account|update|confirm|free|prize|winner)", host):
        score += 15; flags.append("Urgency/login words inside the domain itself")
    for b in _BRANDS:
        if b in host and not re.search(rf"(^|\.){b}\.(com|pk|net|org)$", host):
            score += 30; flags.append(f"Brand name '{b}' inside a non-official domain")
            break
    if re.search(r"xn--", host):
        score += 25; flags.append("Punycode domain - may imitate a real brand visually")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in ("zip", "mov", "top", "xyz", "click", "loan", "work", "gq", "tk", "ml"):
        score += 10; flags.append(f"Suspicious cheap TLD .{tld}")
    if len(u) > 120:
        score += 8; flags.append("Very long URL")
    verdict = ("LIKELY PHISHING" if score >= 50 else
               "SUSPICIOUS - be careful" if score >= 25 else
               "No obvious phishing signs")
    return {"url": u, "host": host, "riskScore": min(100, score),
            "verdict": verdict, "flags": flags,
            "note": "Heuristic check only - it cannot prove a link is safe. Never enter passwords from an unexpected link."}

def report_text(health, deep=None):
    lines = [f"Avin Cyber Health Report - {health['host']}",
             f"Checked: {health['checkedAt']} | Score: {health['score']}/100 (Grade {health['grade']})",
             f"URL: {health['url']} | HTTP {health['status']}", "", "Findings:"]
    lines += [f"- [{f['severity'].upper()}] {f['text']}" for f in health["findings"]]
    if deep:
        lines += ["", "Deep scan (allowlisted domain):"] + [f"- {f}" for f in deep.get("findings", [])]
    lines += ["", health["scope"],
              "No password guessing, exploitation or destructive testing was done."]
    return "\n".join(lines)
