"""Fast chat path helpers (v0.7.1): history sanitization, tool-vs-chat
classification, and structured reply parsing.

Why: every message used to run the full agent loop (huge SYSTEM prompt +
JSON tool protocol), so a greeting took ~6s and "yad rkh isko" took two
LLM calls and saved the command itself because no chat history was sent.
Messages that need no tools now take ONE compact Gemini call with the
recent conversation, and memory changes come back as structured ops."""
import hashlib
import json
import re
import time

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
    r"\b(site|website|domain)\b.{0,30}\b(scan|check|test|audit)\b",
    # Live web: fetch / search / current info
    r"\b(fetch|open|visit|browse|read)\b.{0,30}\b(site|website|page|url|link|web)\b",
    r"\b(web\s*search|search|google|look\s*up|find|dhundo|dhoondo|pata\s*karo)\b",
    r"\b(latest|breaking|live|current)\s+(news|price|rate|score|weather|update)\b",
    r"\b(aaj|aj|today).{0,20}\b(news|khabar|price|rate|weather|mausam)\b",
    r"\b(news|khabar|mausam|weather|price|rate)\b.{0,20}\b(batao|bata|check|kya\s+hai|kitna)\b",
    # Code / files / commands - creation goes to agent loop, never fast chat
    r"\b(write|create|build|make|generate|design|develop|banao|bana|likho|likh|code|script|program|function|debug|fix)\b.{0,50}\b(code|script|program|app|file|function|website|web\s*site|page|bot|document|doc|pdf|zip|excel|spreadsheet|presentation|ppt|resume|cv|letter|report|html|css|javascript)\b",
    r"\b(website|web\s*site|webpage|landing\s*page|login\s*page|portfolio|dashboard)\b.{0,30}\b(banao|bana|create|build|make|likho|chahiye|do|de\s*do)\b",
    r"\b(banao|bana\s*do|likh\s*do|create|make|build|generate|prepare|draft)\b.{0,50}\b(resume|cv|letter|report|document|presentation|slides?|spreadsheet|excel|sheet|table|plan|proposal|essay|article|blog|post|email|invoice|certificate|form|quiz|notes?)\b",
    r"\b(zip|docx|xlsx|pptx|pdf|csv)\b.{0,30}\b(banao|bana|send|bhej|create|make|generate|do|chahiye)\b",
    r"\b(send|bhej|bhejo|de\s*do|download)\b.{0,30}\b(zip|file|code|document|pdf)\b",
    r"\b(resume|cv|letter|report|document|presentation|slides?|spreadsheet|excel|sheet|website|webpage|page|code|file|zip|pdf|docx|xlsx|pptx)\b.{0,30}\b(banao|bana|likho|create|make|build|generate|kro|karo|do|chahiye)\b",
    r"^\s*(html|css|js|javascript|python|react|php)(\s+(html|css|js|javascript|python|react|php|and|aur|\+))*\s*$",
    r"\b(plan\s+everything|khud\s+(plan|decide|soch)|apni\s+marzi|tum\s+decide|you\s+decide)\b",
    r"\b(run|execute|chalao)\b.{0,25}\b(command|code|script|program)\b",
    r"\b[\w-]+\.(py|js|ts|jsx|tsx|html|css|json|md|txt|csv|pdf|sh)\b",
    r"\b(list\s+files|read\s+file|workspace|uploads?/)\b",
    # Explicit task verbs with a target-ish object
    r"\b(download|screenshot|analyse|analyze)\b.{0,30}\b(site|website|page|url|link|file|image|security)\b",
    r"\b(analyse|analyze|analysis|audit)\b.{0,40}\b(security|website|site|domain)\b",
    r"\bsecurity\b.{0,30}\b(analysis|analyse|analyze|audit|check|test|scan)\b",
    r"\b(website|site|domain)\b.{0,30}\b(security|secure)\b.{0,20}\b(check|karo|kro|analyse|analyze|audit|test)\b",
    # Urdu-script tool intent (scan/security/news/weather/code)
    r"(اسکین|سیکیورٹی|ویب\s*سائٹ).{0,30}(چیک|کرو|کریں|بتاؤ|بتائیں)",
    r"(چیک|اسکین).{0,30}(ویب\s*سائٹ|سائٹ|سیکیورٹی)",
    r"(آج|ابھی).{0,20}(خبر|خبریں|موسم|قیمت)",
]


_CREATION_RE = re.compile(r"\b(website|web\s*site|webpage|login\s*page|landing|code|script|app|file|zip|document|pdf|docx|xlsx|pptx|resume|presentation|spreadsheet)\b", re.I)
def is_creation_request(prompt):
    return bool(_CREATION_RE.search(user_message_part(prompt) or ""))

def needs_tools(prompt, target=None, has_attachments=False, history=None):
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
    from .imagegen import detect_image_prompt
    if detect_image_prompt(text)[0]:
        return True
    if _DOMAIN_RE.search(low):
        return True
    if any(re.search(p, low) for p in _TOOL_PATTERNS):
        return True
    # Follow-ups inside a creation conversation ("html css js",
    # "send me if done", "bro plan everything yourself") stay in the
    # agent loop so the work actually gets finished, not chatted about.
    if history and len(text) <= 90:
        recent = " ".join(str(m.get("text") or "") for m in sanitize_history(history)[-6:])
        if _CREATION_RE.search(recent) and re.search(
                r"\b(done|send|bhej|zip|file|code|html|css|js|plan|khud|marzi|banao|bana|likho|complete|finish|ready)\b", low):
            return True
    return False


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
    # v0.7.4 leak guard: truncated/invalid structured JSON must NEVER reach
    # the user raw (live bug: '{"reply": "Ek dafa ka zikr hai...' shown).
    # Extract whatever reply text is present (complete or truncated prefix);
    # any trailing memory_ops fragment is dropped with the JSON shell.
    if candidate.lstrip().startswith("{"):
        extracted = extract_partial_reply(candidate).strip()
        return extracted, []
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


# --- v0.7.4: instant deterministic replies ---------------------------------
# Gemini free-tier TTFT is the bottleneck (live totals 4.5-6.3s even hedged;
# first_text never observed). Trivial intents that need no intelligence are
# answered locally in <100ms with NO LLM call. Strictly full-message matches:
# "hello, scan example.com" or "hello how are you, mujhe kahani sunao" carry
# a real task/question and fall through to the LLM path unchanged.

_ROMAN_MARKERS = {
    "kya", "kia", "hai", "hain", "ho", "hun", "hu", "kon", "kaun", "tum",
    "aap", "ap", "mera", "meri", "mujhe", "mujhy", "kese", "kaise", "kesy",
    "acha", "theek", "shukriya", "salam", "alaikum", "batao", "sakte",
    "sakty", "skty", "kar", "kro", "karo", "kr", "nahi", "bhi", "aur",
    "haal", "naam", "walaikum", "assalam", "khuda", "hafiz", "allah",
    "ko", "parho", "parh", "bata", "karo", "chahiye", "chahta", "meri",
    "kisne", "kisny", "banaya", "bnaya", "tumhe", "tumhari", "kis",
}


def _normalize(text):
    t = (text or "").strip().lower()
    t = re.sub(r"[!?.…,;:]+", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t


def detect_language(text):
    """'ur-script' | 'roman' | 'en' from the user's own message."""
    if any("\u0600" <= ch <= "\u06ff" for ch in (text or "")):
        return "ur-script"
    words = set(re.findall(r"[a-z']+", (text or "").lower()))
    return "roman" if words & _ROMAN_MARKERS else "en"


_GREETING = (r"(hello+|hi+|hey+|hy|salam|assalam o alaikum|assalamualaikum|"
             r"asalam o alaikum|walaikum assalam|aoa|good morning|good evening|"
             r"good afternoon|السلام علیکم|سلام)")
_HOW = (r"(how are you|how r u|how are u|hows it going|how is it going|"
        r"kese ho|kaise ho|kesy ho|kya haal hai|kya hal hai|haal kaisa hai|"
        r"theek ho|آپ کیسے ہیں|کیسے ہو|کیا حال ہے)")
_INSTANT_PATTERNS = [
    ("greeting", re.compile(
        rf"^{_GREETING}( avin)?( {_HOW})?( avin)?$|^{_HOW}( avin)?$")),
    ("who_made_you", re.compile(
        r"^(who (made|created|built|developed|owns) you|who is your "
        r"(founder|ceo|owner|creator|maker)|your founder|founder kon hai|"
        r"ceo kon hai|tumhe kisne banaya|tumhe kis ne banaya|"
        r"tumhe kisny bnaya|tumhe kis ne bnaya|apko kisne banaya|"
        r"aap ko kis ne banaya|avin kisne banaya|avin kis ne banaya|"
        r"avin ko kisne banaya|avin ko kis ne banaya|"
        r"tumhari company (kon si|konsi|kya) hai|kis company ke ho|"
        r"which company (made|owns) you|who owns avin|"
        r"تمہیں کس نے بنایا|آپ کو کس نے بنایا|تمہارا بانی کون ہے)"
        r"( avin)?$")),
    ("who_are_you", re.compile(
        r"^(who are you|what are you|tum kon ho|tum kaun ho|aap kon hain|"
        r"ap kon ho|aap kaun hain|tumhara naam kya hai|apka naam kya hai|"
        r"what is your name|whats your name|تم کون ہو|آپ کون ہیں|"
        r"تمہارا نام کیا ہے)( avin)?$")),
    ("who_am_i", re.compile(
        r"^(who am i|who i am|hey who am i|main kon hun|main kon hu|"
        r"mein kon hun|mera naam kya hai|mujhe jante ho|mujhy janty ho|"
        r"do you know me|do you know my name|what is my name|whats my name|"
        r"میں کون ہوں|میرا نام کیا ہے)$")),
    ("thanks", re.compile(
        r"^(thanks|thank you|thankyou|thx|shukriya|bohat shukriya|"
        r"bahut shukriya|شکریہ|بہت شکریہ)( avin| bhai| yar| yaar)?$")),
    ("bye", re.compile(
        r"^(bye|goodbye|good bye|see you|allah hafiz|khuda hafiz|"
        r"phir milte hain|اللہ حافظ|خدا حافظ)( avin)?$")),
    ("ack", re.compile(
        r"^(ok|okay|acha|achha|theek hai|theek|thik hai|sahi hai|sahi|"
        r"got it|understood|hmm|اچھا|ٹھیک ہے|صحیح ہے)$")),
    ("capabilities", re.compile(
        r"^(what can you do|what do you do|tum kya kar sakte ho|"
        r"tum kya kr skty ho|aap kya kar sakte hain|ap kya kr skty ho|"
        r"tum kya kya kar sakte ho|kya kya kar sakte ho|"
        r"تم کیا کر سکتے ہو|آپ کیا کر سکتے ہیں)( avin)?$")),
]

_INSTANT_REPLIES = {
    "greeting": {
        "en": ["Hey! I'm doing well, thanks. What can I do for you?",
               "Hello! All good here. How can I help?",
               "Hi there! Ready when you are — what's up?"],
        "roman": ["Salam! Main theek hun, shukriya. Batao, kya karna hai?",
                  "Walaikum assalam! Sab theek hai. Aaj kya kaam hai?",
                  "Hello! Main bilkul theek. Tum batao, kya madad karun?"],
        "ur-script": ["وعلیکم السلام! میں ٹھیک ہوں، شکریہ۔ بتائیے، کیا کام ہے؟",
                      "سلام! سب ٹھیک ہے۔ آج کیا مدد کروں؟"],
    },
    "who_made_you": {
        "en": ["I was created by Muhammad Hammad, Founder & CEO of Avin. "
               "Avin is powered by Clyro Tech Solutions — built to make "
               "every task easy for everyone."],
        "roman": ["Mujhe Muhammad Hammad ne banaya hai — wo Avin ke "
                  "Founder & CEO hain, aur Avin Clyro Tech Solutions ki "
                  "powered product hai. Mission simple hai: har bande ka "
                  "har kaam asan."],
        "ur-script": ["مجھے محمد حماد نے بنایا ہے — وہ ایون کے بانی اور سی ای او "
                      "ہیں، اور ایون کلائرو ٹیک سلوشنز کی پروڈکٹ ہے۔"],
    },
    "who_are_you": {
        "en": ["I'm Avin, a top-level AI assistant powered by Clyro Tech "
               "Solutions (Founder & CEO: Muhammad Hammad) — I chat, create "
               "files and websites, browse, and get tasks done for you.",
               "Avin here — your own AI agent by Clyro Tech Solutions, "
               "founded by Muhammad Hammad — here to make every task easy."],
        "roman": ["Main Avin hun — Clyro Tech Solutions ki powered AI "
                  "assistant, Founder & CEO Muhammad Hammad. Baat cheet, "
                  "files, websites, browsing, sab kaam mere zimme.",
                  "Avin hun main, tumhara personal agent — banaya Muhammad "
                  "Hammad ne, powered by Clyro Tech Solutions."],
        "ur-script": ["میں ایون ہوں — کلائرو ٹیک سلوشنز کی اے آئی اسسٹنٹ، "
                      "بانی اور سی ای او محمد حماد۔ بات چیت اور کام، سب میرے ذمے ہے۔"],
    },
    "thanks": {
        "en": ["Anytime!", "You're welcome!", "Happy to help."],
        "roman": ["Koi baat nahi!", "Khushi hui madad karke.",
                  "Hamesha hazir hun."],
        "ur-script": ["کوئی بات نہیں!", "خوشی ہوئی مدد کر کے۔"],
    },
    "bye": {
        "en": ["Bye! I'll be here when you need me.",
               "See you soon. Take care!"],
        "roman": ["Allah hafiz! Jab zaroorat ho, main yahin hun.",
                  "Phir milte hain, apna khayal rakhna."],
        "ur-script": ["اللہ حافظ! جب ضرورت ہو، میں یہیں ہوں۔"],
    },
    "ack": {
        "en": ["Got it.", "Alright.", "Okay."],
        "roman": ["Theek hai.", "Acha, samajh gaya.", "Sahi hai."],
        "ur-script": ["ٹھیک ہے۔", "اچھا، سمجھ گیا۔"],
    },
    "capabilities": {
        "en": ["Quite a bit:\n- Chat and answer questions, in your language\n"
               "- Remember your preferences and instructions\n"
               "- Security-check your own websites (headers, SSL, exposed files)\n"
               "- Read pages, files and images you share\n"
               "- Work on tasks in the cloud while you watch\n\n"
               "Try me — give me a task."],
        "roman": ["Bohat kuch:\n- Tumhari zuban mein baat cheet aur sawalon ke jawab\n"
                  "- Tumhari pasand aur instructions yaad rakhna\n"
                  "- Tumhari apni websites ka security check (headers, SSL, exposed files)\n"
                  "- Pages, files aur images parh kar batana\n"
                  "- Cloud par tasks karna, tum dekhte raho\n\n"
                  "Ek task de kar dekho."],
        "ur-script": ["بہت کچھ:\n- آپ کی زبان میں بات چیت اور سوالوں کے جواب\n"
                      "- آپ کی پسند اور ہدایات یاد رکھنا\n"
                      "- آپ کی اپنی ویب سائٹس کا سیکیورٹی چیک\n"
                      "- صفحات، فائلیں اور تصاویر پڑھ کر بتانا\n\n"
                      "ایک کام دے کر دیکھیے۔"],
    },
}

_NAME_PATTERNS = [
    re.compile(r"(?:user'?s name is|name is)\s+([A-Za-z][A-Za-z .'-]{0,40})", re.I),
    re.compile(r"(?:user ka naam|mera naam|naam)\s+([A-Za-z][A-Za-z .'-]{0,40}?)\s+hai", re.I),
]


def _known_name(memories, profile_name=None):
    if profile_name and str(profile_name).strip():
        return str(profile_name).strip()[:80]
    facts = [m.get("fact", "") for m in (memories or [])
             if isinstance(m, dict)]
    # Profile-category facts first, then the rest.
    ordered = [m.get("fact", "") for m in (memories or [])
               if isinstance(m, dict) and m.get("category") == "profile"] + facts
    for fact in ordered:
        for pat in _NAME_PATTERNS:
            m = pat.search(fact or "")
            if m:
                name = m.group(1).strip(" .")
                # Trim trailing clause words the regex may have swallowed.
                name = re.split(r"\s+(and|aur|who|jo)\s+", name)[0].strip()
                if name and len(name.split()) <= 4:
                    return name
    return None


def instant_reply(prompt, memories=None, profile_name=None, seed=None):
    """Deterministic reply for trivial intents, or None to use the LLM.
    Full-message match only; anything substantive returns None."""
    text = user_message_part(prompt)
    if not text or len(text) > 80:
        return None
    norm = _normalize(text)
    if not norm:
        return None
    intent = None
    for name, pat in _INSTANT_PATTERNS:
        if pat.match(norm):
            intent = name
            break
    if not intent:
        return None
    lang = detect_language(text)
    if intent == "who_am_i":
        known = _known_name(memories, profile_name)
        if known:
            variants = {
                "en": [f"You're {known}.", f"You are {known}, of course."],
                "roman": [f"Tum {known} ho.", f"Aap {known} hain."],
                "ur-script": [f"آپ {known} ہیں۔"],
            }
        else:
            variants = {
                "en": ["I don't think we've been introduced yet — what's your name?",
                       "You haven't told me your name yet. What should I call you?"],
                "roman": ["Abhi tak tum ne apna naam nahi bataya — kya naam hai tumhara?",
                          "Naam to batao pehle, phir sahi pehchan hogi."],
                "ur-script": ["ابھی تک آپ نے اپنا نام نہیں بتایا — آپ کا نام کیا ہے؟"],
            }
        options = variants[lang]
    else:
        options = _INSTANT_REPLIES[intent][lang]
    if len(options) == 1:
        return options[0]
    key = f"{intent}|{norm}|{seed if seed is not None else int(time.time() // 3600)}"
    idx = int(hashlib.md5(key.encode()).hexdigest(), 16) % len(options)
    return options[idx]


# --- v0.7.5: guest login-gate, deterministic + language-matched ------------
# Bug: a guest (or stale-session user the backend saw as guest) asking
# "i want to analyse a website security" ran a slow LLM step first and got
# a Roman Urdu login message for an English prompt. Tool intent from a
# guest is now answered instantly, locally, in the user's own language -
# no LLM call, no queue.
_SECURITY_INTENT_RE = re.compile(
    r"\b(scan|security|pentest|vulnerabilit\w*|recon|headers?|ssl|"
    r"analyse|analyze|analysis|audit)\b|اسکین|سیکیورٹی", re.I)

_LOGIN_GATE = {
    "security": {
        "en": ("Sure — log in first (top-right Log in button), then share "
               "the website URL and I'll analyse its security. I only scan "
               "sites you own or have permission for."),
        "roman": ("Zaroor — pehle login kar lo (upar right side Log in "
                  "button hai), phir website ka URL bhej do, main uski "
                  "security analyse kar dunga. Main sirf unhi sites ko scan "
                  "karta hun jo tumhari apni hon ya jin ki tumhare paas "
                  "permission ho."),
        "ur-script": ("ضرور — پہلے لاگ ان کر لیں (اوپر دائیں طرف Log in بٹن "
                      "ہے)، پھر ویب سائٹ کا URL بھیج دیں، میں اس کی سیکیورٹی "
                      "کا جائزہ لے لوں گا۔ میں صرف انہی سائٹس کو اسکین کرتا "
                      "ہوں جو آپ کی اپنی ہوں یا جن کی آپ کے پاس اجازت ہو۔"),
    },
    "security_target": {
        "en": ("Sure — log in first (top-right Log in button), then send "
               "that again and I'll analyse {target}'s security. I only "
               "scan sites you own or have permission for, so make sure "
               "it's in your allowed domains (Settings → Allowed Domains)."),
        "roman": ("Zaroor — pehle login kar lo (upar right side Log in "
                  "button hai), phir ye dobara bhej do, main {target} ki "
                  "security analyse kar dunga. Main sirf unhi sites ko scan "
                  "karta hun jo tumhari apni hon ya jin ki permission ho — "
                  "domain Settings → Allowed Domains mein add hona chahiye."),
        "ur-script": ("ضرور — پہلے لاگ ان کر لیں (اوپر دائیں طرف Log in بٹن "
                      "ہے)، پھر یہ دوبارہ بھیج دیں، میں {target} کی سیکیورٹی "
                      "کا جائزہ لے لوں گا۔ میں صرف انہی سائٹس کو اسکین کرتا "
                      "ہوں جو آپ کی اپنی ہوں یا جن کی اجازت ہو۔"),
    },
    "generic": {
        "en": ("I can do that — log in first (top-right Log in button), "
               "then send it again and I'll get on it. Chatting with me "
               "works without login; tasks, files and scans need an account."),
        "roman": ("Kar dunga — pehle login kar lo (upar right side Log in "
                  "button hai), phir ye dobara bhej do. Baat cheet baghair "
                  "login bhi ho sakti hai; tasks, files aur scans ke liye "
                  "account chahiye."),
        "ur-script": ("کر دوں گا — پہلے لاگ ان کر لیں (اوپر دائیں طرف Log in "
                      "بٹن ہے)، پھر یہ دوبارہ بھیج دیں۔ بات چیت بغیر لاگ ان "
                      "بھی ہو سکتی ہے؛ کاموں، فائلوں اور اسکین کے لیے اکاؤنٹ "
                      "چاہیے۔"),
    },
    "attachments": {
        "en": ("Files need an account — log in first (top-right Log in "
               "button), then attach the file again and I'll read it."),
        "roman": ("Files ke liye account chahiye — pehle login kar lo "
                  "(upar right side Log in button hai), phir file dobara "
                  "attach kar do, main parh lunga."),
        "ur-script": ("فائلوں کے لیے اکاؤنٹ چاہیے — پہلے لاگ ان کر لیں "
                      "(اوپر دائیں طرف Log in بٹن ہے)، پھر فائل دوبارہ منسلک "
                      "کر دیں، میں پڑھ لوں گا۔"),
    },
}


def login_gate_reply(prompt, target=None, has_attachments=False):
    """Instant login-required reply for a guest asking for tool work.
    Language matched to the prompt; asks for the target URL when a
    security task has none. Returns None if this is not tool intent."""
    text = user_message_part(prompt)
    if not needs_tools(prompt, target, has_attachments):
        return None
    lang = detect_language(text)
    if has_attachments:
        return _LOGIN_GATE["attachments"][lang]
    if _SECURITY_INTENT_RE.search(text) or (target and str(target).strip()):
        host = ""
        if target and str(target).strip():
            host = str(target).strip().lower()
            host = re.sub(r"^https?://", "", host).split("/")[0]
        if not host:
            m = _DOMAIN_RE.search(text.lower())
            if m:
                host = re.sub(r"^https?://", "", m.group(0)).split("/")[0]
        if host:
            return _LOGIN_GATE["security_target"][lang].format(target=host)
        return _LOGIN_GATE["security"][lang]
    return _LOGIN_GATE["generic"][lang]
