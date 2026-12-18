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


_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f",
            "n": "\n", "r": "\r", "t": "\t"}


def extract_partial_reply(raw):
    """Progressively extract the "reply" string from a partial JSON reply
    (v0.7.2 streaming). The fast path streams the structured JSON; the UI
    shows only the reply text as it grows. Tolerant of chunk boundaries
    anywhere: inside escapes, \\uXXXX sequences, surrogate pairs, or before
    the reply key has even arrived (returns ""). Never raises."""
    text = raw or ""
    key = text.find('"reply"')
    if key < 0:
        return ""
    colon = text.find(":", key + 7)
    if colon < 0:
        return ""
    start = text.find('"', colon + 1)
    if start < 0:
        return ""
    out = []
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            break  # closing quote: reply complete
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        # Escape sequence; if it is cut off by the chunk boundary, stop
        # before it rather than emitting garbage.
        if i + 1 >= n:
            break
        esc = text[i + 1]
        if esc in _ESCAPES:
            out.append(_ESCAPES[esc])
            i += 2
            continue
        if esc == "u":
            hexpart = text[i + 2:i + 6]
            if len(hexpart) < 4 or any(c not in "0123456789abcdefABCDEF" for c in hexpart):
                break
            code = int(hexpart, 16)
            if 0xD800 <= code <= 0xDBFF:
                # High surrogate: need the low half before emitting.
                nxt = text[i + 6:i + 12]
                if len(nxt) < 6 or not nxt.startswith("\\u"):
                    break
                lo_hex = nxt[2:6]
                if any(c not in "0123456789abcdefABCDEF" for c in lo_hex):
                    break
                lo = int(lo_hex, 16)
                if 0xDC00 <= lo <= 0xDFFF:
                    out.append(chr(0x10000 + ((code - 0xD800) << 10) + (lo - 0xDC00)))
                    i += 12
                    continue
                out.append("\ufffd")
                i += 6
                continue
            out.append(chr(code))
            i += 6
            continue
        # Unknown escape: emit the char itself, keep going.
        out.append(esc)
        i += 2
    return "".join(out)


_CLARIFY_RE = re.compile(
    r"(kya|kia)\s+(ya?ad|yad)\s*(rkh|rakh|rakho|rakhna|kar|kro|karo)|"
    r"what\s+(exactly\s+)?(should|do you want me to)\s+(i\s+)?remember|"
    r"kis\s+baat\s+ko\s+ya?ad", re.I)

_STOPWORDS = {
    "mera", "meri", "mere", "mujhe", "mujhy", "hai", "hain", "tha", "thi",
    "user", "the", "and", "for", "with", "this", "that", "isko", "ye",
    "yad", "yaad", "rkh", "rakh", "rakho", "remember", "save", "kar",
    "kro", "karo", "please", "batao", "bata", "kya", "kia",
}


def _content_words(text):
    return {w for w in re.findall(r"[a-z0-9]+", (text or "").lower())
            if len(w) > 2 and w not in _STOPWORDS}


def already_known_referent(history, memories):
    """True when a recent user message states a fact that is already in
    saved memories (v0.7.2): "mera favourite colour blue hai" (auto-saved)
    then "yad rkh isko" must confirm, not ask "kya yaad rakhna hai?"."""
    if not history or not memories:
        return False
    recent_user = [m["text"] for m in history if m.get("role") == "user"]
    if not recent_user:
        return False
    words = _content_words(" ".join(recent_user[-3:]))
    if not words:
        return False
    for mem in memories:
        if len(words & _content_words(mem.get("fact", ""))) >= 2:
            return True
    return False


def is_clarification_reply(reply):
    return bool(_CLARIFY_RE.search(reply or ""))
