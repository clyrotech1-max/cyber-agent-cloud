"""Fast chat path helpers (v0.7.1): history sanitization, tool-vs-chat
classification, and structured reply parsing.

Why: every message used to run the full agent loop (huge SYSTEM prompt +
JSON tool protocol), so a greeting took ~6s and "yad rkh isko" took two
LLM calls and saved the command itself because no chat history was sent.
Messages that need no tools now take ONE compact Gemini call with the
recent conversation, and memory changes come back as structured ops."""
import json
import re

MAX_HISTORY_MESSAGES = 12
MAX_HISTORY_CHARS_PER_MESSAGE = 1200
MAX_HISTORY_TOTAL_CHARS = 8000


def sanitize_history(raw):
    """Accept client-sent history, return a clean [{role, text}] list.
    Roles user/agent only (assistant -> agent), per-message and total caps,
    newest kept. Anything malformed is dropped, never trusted."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            return []
    if not isinstance(raw, list):
        return []
    out = []
    for item in raw[-MAX_HISTORY_MESSAGES:]:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "").strip().lower()
        if role == "assistant":
            role = "agent"
        if role not in ("user", "agent"):
            continue
        text = str(item.get("text") or "").strip()
        if not text:
            continue
        out.append({"role": role, "text": text[:MAX_HISTORY_CHARS_PER_MESSAGE]})
    # Total cap: drop oldest first.
    while out and sum(len(m["text"]) for m in out) > MAX_HISTORY_TOTAL_CHARS:
        out.pop(0)
    return out


def user_message_part(prompt):
    """Frontend prepends about/custom/project context as
    '<prefix>\\n\\nUser message:\\n<text>'. Classification and intent checks
    must look at the user's own words, not the prefix."""
    p = prompt or ""
    marker = "\n\nUser message:\n"
    if marker in p:
        return p.rsplit(marker, 1)[1].strip()
    return p.strip()


_DOMAIN_RE = re.compile(r"\b(?:https?://)?(?:www\.)?[a-z0-9][a-z0-9-]*\.[a-z]{2,}(?:/\S*)?", re.I)
_TOOL_PATTERNS = [
    # Security / scan work
    r"\b(scan|recon|pentest|vulnerabilit\w*|security\s+(check|audit|test|scan)|headers?\s+check|ssl\s+check|port\s+scan|exposed\s+files?)\b",
    r"\b(scan|check|test|audit)\b.{0,40}\b(site|website|domain|server|headers?|ssl)\b",
    r"\b(site|website|domain)\b.{0,30}\b(scan|check|test|audit|secure|security)\b",
    # Live web: fetch / search / current info
    r"\b(fetch|open|visit|browse|read)\b.{0,30}\b(site|website|page|url|link|web)\b",
    r"\b(web\s*search|search|google|look\s*up|find|dhundo|dhoondo|pata\s*karo)\b",
    r"\b(latest|breaking|live|current)\s+(news|price|rate|score|weather|update)\b",
    r"\b(aaj|aj|today).{0,20}\b(news|khabar|price|rate|weather|mausam)\b",
    r"\b(news|khabar|mausam|weather|price|rate)\b.{0,20}\b(batao|bata|check|kya\s+hai|kitna)\b",
    # Code / files / commands
    r"\b(write|create|build|make|banao|likho|code|script|program|function|debug|fix)\b.{0,40}\b(code|script|program|app|file|function|website|page|bot)\b",
    r"\b(run|execute|chalao)\b.{0,25}\b(command|code|script|program)\b",
    r"\b[\w-]+\.(py|js|ts|jsx|tsx|html|css|json|md|txt|csv|pdf|sh)\b",
    r"\b(list\s+files|read\s+file|workspace|uploads?/)\b",
    # Explicit task verbs with a target-ish object
    r"\b(download|screenshot|analyse|analyze)\b.{0,30}\b(site|website|page|url|link|file|image)\b",
]


def needs_tools(prompt, target=None, has_attachments=False):
    """True -> full agent loop. False -> fast chat (one compact call).
    Attachments or an explicit target always mean tool work."""
    if has_attachments:
        return True
    if target and str(target).strip():
        return True
    text = user_message_part(prompt)
    if not text:
        return False
    low = text.lower()
    if _DOMAIN_RE.search(low):
        return True
    return any(re.search(p, low) for p in _TOOL_PATTERNS)


_REMEMBER_INTENT_RE = re.compile(
    r"\b(ya?ad|yad)\s*(rkh|rakh|rakho|rakhna|kar|kro|karo)\b|"
    r"\bremember\b|\bnote\s*kar\s*lo\b|\bsave\s*kar\b|"
    r"\b(bhool|forget)\b.{0,20}\b(mat|na|not|don'?t)\b|"
    r"\b(mat|na)\b.{0,15}\b(bhool|bhoolna)\b", re.I)


def has_remember_intent(prompt):
    return bool(_REMEMBER_INTENT_RE.search(user_message_part(prompt)))


def parse_fast_reply(raw):
    """Parse the fast-path structured reply {reply, memory_ops}.
    Falls back to treating the whole text as the reply (no ops) so a
    non-JSON model answer still reaches the user."""
    text = (raw or "").strip()
    if not text:
        return "", []
    candidate = text
    if candidate.startswith("```"):
        candidate = re.sub(r"^```(?:json)?\s*|\s*```$", "", candidate, flags=re.S).strip()
    start, end = candidate.find("{"), candidate.rfind("}")
    if start >= 0 and end > start:
        try:
            obj = json.loads(candidate[start:end + 1])
            if isinstance(obj, dict) and isinstance(obj.get("reply"), str):
                ops = obj.get("memory_ops")
                return obj["reply"].strip(), ops if isinstance(ops, list) else []
        except Exception:
            pass
    return text, []
