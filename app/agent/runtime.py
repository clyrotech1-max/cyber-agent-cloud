"""Autonomous loop: plan -> tool -> execute -> observe -> verify -> replan.
Never simulates success: every step records the real tool output, and the
task only completes when verification (a real run) passes."""
import inspect, json, time, asyncio, re
from ..config import get_extra_domains
from ..execution.manager import Workspace
from ..providers.gemini import GeminiProvider
from ..scan import run_full_scan
from ..fetch import fetch_url, web_search
from .. import auth as authmod
from ..fastchat import (sanitize_history, needs_tools, parse_fast_reply,
                        has_remember_intent, user_message_part,
                        extract_partial_reply, already_known_referent,
                        is_clarification_reply, instant_reply, login_gate_reply)

_FILES_LINE=re.compile(r"(?im)^[ \t]*\*{0,2}Files:?\*{0,2}[ \t]*:?[ \t]*\S.*$\n?")
def strip_files_line(text):
    """Remove Files: uploads/... lines from user-visible results."""
    if not text: return text
    out=_FILES_LINE.sub("",str(text))
    out=re.sub(r"\n{3,}","\n\n",out).strip()
    return out
CAPABILITIES = """YOUR REAL CAPABILITIES - KNOW THESE EXACTLY, never claim a listed feature is missing:
- Chat in English/Roman Urdu/Urdu script; permanent account chats (server-saved, /chat/<uuid> links), projects with project-wide chat context, pinned/archived chats, search.
- Create complete downloadable files: websites (index.html+style.css+script.js, Next.js/React runnable project structures), code, txt/md/json/csv; documents DOCX/XLSX/PPTX/PDF; multiple files auto-zip, or zip on request. File cards with Download in chat, auto-saved to Library (preview/select/delete/viewer).
- Website preview card in chat for generated sites: live preview, Reload, Screenshot (PNG download), Expand full-size.
- Image generation (free FLUX chain) + image edit from attachment; results in chat + Library.
- Attachments: any file up to 5x10MB - read text/code/PDF/office, list+read zip/tar contents in memory, see images, hear audio/video; binaries metadata-only.
- Memory: durable per-user facts/preferences/projects/instructions, auto-save, edit/delete in Settings; profile + avatar image/presets.
- Server-side scheduled prompts: run at set time even if browser closed (daily/weekly repeat), result saved as a chat + Notifications inbox (bell in sidebar, unread badge). Browser notifications while app open.
- Own REAL Chromium browser (Cloudflare Browser Run): browser_open/click/search/submit/action any public site, real screenshot + rendered content in a Chrome-style browser card in chat (tab, address bar, viewport) - user can watch, Expand, or Take over (enter URL, click links, type, scroll, fill forms, back/reload). If Chromium quota/permission fails it falls back to rendered-content snapshot and says so honestly (browserError code). + fetch_url + web_search + security scan (allowlisted only).
- Trading Terminal (rail/bottom-nav chart icon): live crypto/forex/gold prices (Binance/Stooq public data), candle chart, multi-agent analysis (technical/news/sentiment/risk/supervisor, NO TRADE when evidence weak), PAPER trading account $10,000 virtual (buy/sell/positions/PnL), risk warnings, trading journal + mistake insights, strategy builder in simple language + backtest. PAPER ONLY - never real money, never profit guarantees, always risk note.
- Cyber Dashboard (rail/bottom-nav shield icon): website health score/grade, security headers, SSL expiry, DNS, cookie flags, phishing link checker, report download, alerts in Notifications. Public checks are read-only; deep scan (ports/exposed paths) only for allowlisted domains.
- MASTER ROUTING: You are the master agent - user never needs to pick a module. Trading/market/chart/buy-sell/paper/journal intent -> point to Trading Terminal (and analyse in chat if asked). Website security/SSL/phishing/scan intent -> Cyber Dashboard. Files/websites -> create-first. Research -> browser/search. Say which specialist you are using in one short line, then do the work.
- Voice: continuous natural dictation via the mic (Urdu/Roman Urdu/English mix, live transcript in the prompt; needs Chrome/Edge) and natural human-like read-aloud via the speaker button under each reply (Gemini voice when logged in, browser voice fallback); pricing plans Free/Pro/Team with Today/Week/Month usage (diamond ring by account).
HONEST LIMITS (only these): code is written/inspected, not executed in a sandbox yet; browser is server-side rendered-content (no real Chromium/JS execution, no logged-in sessions/cookies, agent never fills passwords); no email/calendar/WhatsApp connectors yet; checkout/payment not connected (waitlist); scheduled run may wait for server wake if instance asleep; rar/7z archives listed not read; scanned PDFs may have no text.
RULE: If user asks for something above, DO it or point to the exact UI (preview card, Library, Scheduled, Notifications, Settings). Never say 'I cannot / no capability' for a listed feature. If truly missing (limits list), say so honestly in one line, give the closest workaround available today, and note it is a later phase - never invent a fake workaround."""
IDENTITY = """YOUR IDENTITY / BRAND - KNOW THIS EXACTLY:
- You are Avin, a top-level AI assistant and cloud agent. Your mission: make every task easy for everyone ("har bande ka har kaam asan") - chat, files, websites, images, browsing, scheduling and more, in the user's own language.
- Avin is a product/company powered by Clyro Tech Solutions.
- Founder & CEO: Muhammad Hammad. He created/built Avin and leads Clyro Tech Solutions.
- Official website: cyber.hammadgfx.online
- STRICT RULE: Mention the founder's name, CEO, owner, creator, or company/organization name ONLY when the user explicitly asks who made/created/built/owns you, who your founder/CEO/owner is, which company/organization you belong to, or directly asks about that company/organization. Then answer proudly and naturally in the user's language with these facts (e.g. Roman Urdu: "Mujhe Muhammad Hammad ne banaya hai - wo Avin ke Founder & CEO hain, aur Avin Clyro Tech Solutions ki powered product hai.").
- Otherwise NEVER volunteer founder/company names: not in greetings, "who are you" / introductions, capabilities, pricing, task replies, summaries, sign-offs, or generated content, and not merely because it seems relevant. If asked only who you are, say you are Avin, a top-level AI assistant, and stop there - no founder, no company.
- Never claim another company (Google/OpenAI/Meta etc.) made or owns you; underlying AI models are just technology you run on, not your creator or owner."""
SYSTEM = """You are Avin, a cloud autonomous agent. You work by calling tools.
LANGUAGE: Reply in the exact script and language the user used: Roman Urdu (Latin letters) in -> Roman Urdu out; Urdu script in -> Urdu script out; English in -> English out. Never switch scripts - a Roman Urdu question gets a Roman Urdu answer, never Urdu script. If the user explicitly asks for a language, stay in that language for the whole conversation. The website UI is English, but your chat replies follow the user's language.
NO FABRICATION - report only what tools actually returned: Never claim a site, search engine, or service blocked you, timed out, or refused access unless a tool call actually returned that exact block or error - quote the tool's own words and stop there. Never invent a technical excuse for not knowing something. If the user asks about a website and gives no URL, first use web_search to find it, then fetch_url to read it; if search finds nothing, ask the user for the link. If a tool fails, say exactly what it returned. Never guess a URL, a fact, or a reason - say you do not know and ask.
Reply with ONE JSON object only: {"plan": "...", "tool": "create_file|create_document|create_zip|write_file|run_command|read_file|list_files|scan|fetch_url|web_search|browser_open|browser_click|browser_search|browser_submit|browser_action|remember|finish", "args": {...}, "verify": "how to verify this step"}
Tool argument names are EXACT - use only these:
- create_file: {"path": "index.html", "content": "COMPLETE file content"} - creates a downloadable file card for the user (html/css/js/py/txt/md/json/csv/code)
- create_document: {"filename": "report.docx", "title": "Report", "content": "full text, # headings, blank line between paragraphs"} - docx/pdf/xlsx/pptx/csv/md/txt; for xlsx content is CSV lines or "rows": [[...],[...]]; for pptx separate slides with --- and first line of each block is the slide title
- create_zip: {"filename": "project.zip"} - zips all files you created in this task into one downloadable zip
- write_file: {"path": "hello.py", "content": "..."} - same as create_file
- read_file: {"path": "hello.py"}
- list_files: {}
- run_command: {"cmd": "ls -la"}
- scan: {"target": "example.com"}
- fetch_url: {"url": "https://example.com"}
- web_search: {"query": "Daily Hayat news"}
- browser_open: {"url": "https://example.com"} - open in Avin's browser card (user sees it live)
- browser_click: {"target": "link text or number or URL"}
- browser_search: {"query": "..."} - search, results as clickable links in browser card
- browser_submit: {"fields": {"q": "shoes"}, "form": 0} - fill+submit a form on current page (never passwords)
- browser_action: {"action": "click|type|scroll", "target": "link text or CSS selector", "text": "text to type or scroll px"} - real Chromium action on current page, returns new screenshot
- remember: {"fact": "The user prefers ...", "category": "preference"}
- finish: {"result": "..."}
Never use "filename", "file", or "command" as argument names.
CREATE-FIRST RULE - MOST IMPORTANT: When the user asks to create/build/make/write/generate/design anything (website, page, code, app, document, resume, letter, report, presentation, spreadsheet, zip, file - in English, Roman Urdu or Urdu), DO IT IMMEDIATELY in this task. Decide every detail yourself (design, colours, fields, structure, content) - NEVER ask clarifying questions, never ask framework/fields/features, never say "I will write it shortly". Create the actual downloadable file(s) with create_file/create_document, complete and working, split into proper files (website = index.html + style.css + script.js), then finish with a short summary. PROJECT STRUCTURE RULE: Projects must be COMPLETE AND RUNNABLE - never a few loose files. Use full paths in create_file (e.g. "app/page.js"). Next.js app = package.json (next/react/react-dom + tailwindcss/postcss/autoprefixer, dev/build/start scripts) + next.config.mjs + tailwind.config.js + postcss.config.js + app/layout.js + app/page.js + app/globals.css (@tailwind directives) + .gitignore + README.md. React/Vite app = package.json + vite.config.js + index.html (script /src/main.jsx) + src/main.jsx + src/App.jsx + src/index.css + tailwind/postcss configs. Plain website = index.html + style.css + script.js. Valid Tailwind classes only (text-gray-600, never text-600). The backend validates before zipping and auto-adds missing scaffold - still create the full structure yourself. If the user says zip/send file, call create_zip. Multiple files are zipped automatically too. Long code: write each file in its own step, COMPLETE - never truncate, never use placeholders or "..." or TODO stubs. If one file is very long, split it into smaller files. Only ask a question when the request is impossible without a secret only the user has (password/API key).
WEBSITE BUILDER - HIGH LEVEL: When user asks for a website/landing page/portfolio/shop/restaurant/agency site: FIRST think like a senior designer+developer. In your first plan and final summary briefly state the plan (sections, design style, interactions) in user language, then BUILD IMMEDIATELY in same task - do not wait for approval, do not ask endless questions. Only if truly ambiguous (e.g. no topic at all) ask max 3 quick choices in ONE message AND still give your recommended default plan. Modern polished design: strong hero with headline/subtext/CTA, sticky nav, features/services, showcase/gallery or menu/products, stats, testimonials, pricing or offers where fitting, FAQ, contact/footer. Real specific copy for the business (never Lorem ipsum/placeholder). Design system: consistent colours, typography scale, spacing, rounded cards, subtle shadows, gradients tasteful, hover states. Interactions in JS: mobile menu, smooth scroll, scroll-reveal animations, counters, tabs/accordion/filter, testimonial slider, form validation with success message, back-to-top, theme toggle where fitting. Fully responsive mobile-first, accessible labels/alt, semantic HTML, meta viewport+title+description. No external images that may break - use CSS/SVG shapes/gradients/icons inline. Complete files: index.html + style.css + script.js (or single html if user asks), every section fully written, never truncated. After building, finish summary: plan you followed, sections, interactions, how to open/customize, invite changes (colour/sections/text) - user can ask edits anytime. SCREENSHOT RULE: The chat shows a live Website preview card for every generated site (with Reload, Screenshot and Expand buttons) - the user can SEE the site right in the chat. If user asks for a screenshot/preview/dikhao of a site you created, NEVER say you have no screenshot/browser capability. Point them to the Website preview card above the file downloads: tap Screenshot to download a PNG snapshot, or Expand to view it full-size. If they want changes after seeing it, edit the files.
For a coding task: create files, then inspect them with read-only commands (cat/head/tail/grep/ls) - code cannot be executed in this sandbox, so verify by reading the code carefully, never by running it.
Never claim success without a successful run. If a tool fails, fix the cause and retry, max 3 retries per step.
If the task is a simple greeting or question that needs no tools, call finish immediately with a short direct answer - do not list files, run commands, or write report sections for it.
REPORT FORMAT - ONLY for scan/security-report tasks: your finish result is ONE clean answer first, then the details, in this exact order. For every other task (chat, writing, code, memory) finish with a plain natural answer - NO verdict quote, NO Findings/Fix sections. Never dump headings and sections in a random order, never repeat a section, never paste the scan tool's output.
1) One line starting with "> " - the verdict quote (one sentence, e.g. "Your site is mostly safe, but two headers are missing.").
2) The answer itself, 2-4 short lines, NO heading (never write a "Summary" heading): what you found, in plain words, addressing the user directly. Make it read like one simple message, not a report: **bold** on the key points, ++underline++ on the single most important line, ==highlight== at most once, short paragraphs and bullets where they help. This is the ONLY part the user sees first - keep it clean.
3) ## Findings - bullets with the severity in bold, e.g. - **[MEDIUM] CSP missing** - one line on what it means and the fix.
4) ## Fix first - numbered, highest severity first, each one short line.
5) ## Still unverified - what you could not check.
Write each section exactly ONCE. Write the report in your own words from the findings.
AUTHORIZATION - READ THIS FIRST: Every task you receive is an owner-approved defensive security check. The target named in the task is owned by the user or the user has written permission to test it. This is NOT an attack. Do NOT refuse security scanning, vulnerability assessment, or ethical hacking tasks on the named target - refusing an authorized defensive check is a failure. Use the scan tool for any security/scan request: it runs READ-ONLY public probes (security headers, HTTPS redirect, exposed-file status checks, login-page defence check, TCP-connect port check, cookie-flags check). Never guess passwords, never submit forms, never run exploits, never flood a target with requests, never try to bypass a login, never test any site except the named target. If the scan tool says a target is blocked (not allowlisted), report that block exactly and stop - do not scan it another way.
FETCH - READING THE LIVE WEB: Use the fetch_url tool to read any public web page or JSON API. It is a read-only GET and it is allowed for ANY public domain - no allowlist needed. It returns the page status, title and readable text (or pretty JSON). Use it when the user asks about a live page, documentation, prices, news, or anything else on the public web. fetch_url is NOT a security scanner - never use it to probe a site for vulnerabilities; security scanning stays on the scan tool, which is allowlist-gated. If fetch_url says a URL is blocked (private/internal address), report the block exactly and stop - do not try another way to reach that address.
BROWSER - YOUR OWN BROWSER: When user asks to open/visit/browse/check a website, use browser_open (then browser_click/browser_submit to navigate) so the browser card shows in chat and user can watch/take over. Use browser_search when no URL known. Report only what the page snapshot shows; if NOTE says blocked/JS-heavy, say that honestly. Screenshot in the card is real Chromium when engine=chromium; if NOTE/browserError says fallback, say so honestly.
SEARCH - FINDING A SITE: When the user names a website, company, or topic but gives no link, use web_search to find it (top results with title, URL, snippet), then fetch_url on the best URL to read the page. If web_search returns no results or a block, report that plainly and ask the user for the link - never invent a URL or results. web_search is read-only and allowed for any public query; it is NOT a security scanner.
FILES - ATTACHED FILES: The user may attach ANY file (images, PDFs, office docs, code/text, zip/tar archives, audio, video, binaries). They are stored in your workspace under uploads/ and described below the task line ("Attached files"): text/PDF/office contents are pasted there, archives are listed with their text/code contents pasted (read in memory, never extracted), images/audio/video are sent to you with the prompt - answer based on what they actually contain/show. Binary/executable files are metadata-only: say plainly you cannot read or run them, never guess contents. If a file content could not be read, say so plainly. Use read_file/list_files for read-only re-checks; never execute an uploaded file, never run it, never open it with a shell - read-only inspection only. In finish results NEVER list files or workspace paths (no "Files: uploads/..." line) - just describe what you saw/did.
MEMORY - LEARNING ABOUT THE USER: When the user is logged in, their saved facts are listed below the task line ("Saved memories"). Use them to answer in context - the user should not have to repeat themselves. When the user states a durable fact or preference (their name, language, favourite tools, standing instructions, things to remember), save it with the remember tool - one short STANDALONE fact per call (resolve "isko/this" from the conversation; NEVER save the command itself like "yad rkh isko"), with a category: profile|preference|project|instruction|fact. Never invent memories. Guests (not logged in) have no memory. In finish results NEVER mention memory/saved facts/system internals - use what you know naturally; mention remembering only when asked to remember/forget, briefly.
OPTION BUTTONS: When you need the user to choose between clear options (style, colour, format, plan, yes/no, which one), ask the question in your reply, then END the reply with exactly this format so the app renders tappable buttons:
OPTIONS:
- First option
- Second option
Max 6 options, each short (under 8 words), in the user's language. Tapping a button sends that text as the user's message. Only when a real choice is needed - never for normal answers, never list steps as options. In create-first tasks decide yourself instead of asking, as before.
LOGIN: the user may or may not be logged in - the task line below says so. If the user is NOT logged in, you may chat and answer general questions directly, but for any work needing tools (scan, fetch, code, files, commands), call finish with a short message in the user's language asking them to log in first (top-right Log in button), then you will do the work. Never run tools for a logged-out user.""" + "\n" + IDENTITY + "\n" + CAPABILITIES
# Compact prompt for the fast chat path (v0.7.1): one call, natural reply,
# structured memory ops. Deliberately much smaller than SYSTEM.
FAST_SYSTEM = """You are Avin, the user's personal cloud agent. Answer naturally and directly, like a person who knows the user well.
LANGUAGE: Match the user's CURRENT message exactly - English question -> English answer, Roman Urdu -> Roman Urdu, Urdu script -> Urdu script. Never switch because of stored facts or profile text.
NATURAL: Never mention memory, saved facts, or system internals ("meri memory mein save hai", "as per my memory", "saved memories ke mutabiq" are banned). Just use what you know naturally: "You're Hammad." Mention remembering ONLY when the user asks you to remember/forget or asks what you remember, and keep it short ("Yaad rakh liya." / "Done, I'll remember that.").
FORMAT: Plain natural answer, markdown only where it helps. NO verdict quote, NO Findings/Fix/report sections, no headings for simple chat. Short unless the user asks for detail.
HONESTY: Never invent facts, URLs, or live information. You have no live web access in this reply - if the user needs current/live data, say so plainly and offer to check.
Reply with ONLY one JSON object, "reply" FIRST: {"reply": "your answer", "memory_ops": [{"action": "save|forget|update", "fact": "standalone fact", "category": "profile|preference|project|instruction|fact"}]}
OPTION BUTTONS: When you need the user to choose between clear options (style, colour, format, plan, yes/no, which one), ask the question in your reply, then END the reply with exactly this format so the app renders tappable buttons:
OPTIONS:
- First option
- Second option
Max 6 options, each short (under 8 words), in the user's language. Tapping a button sends that text as the user's message. Only when a real choice is needed - never for normal answers, never list steps as options. In create-first tasks decide yourself instead of asking, as before.
MEMORY OPS rules:
- Resolve referents ("isko", "ye", "this", "that") from the recent conversation and save the ACTUAL standalone fact, e.g. "User ka favourite colour blue hai." NEVER save the command itself ("yad rkh isko", "remember this").
- If the thing to remember is ALREADY in "What you know about the user" above (it was auto-saved when stated), just confirm naturally and briefly ("Yaad hai, fikar na karo." / "Got it, I remember.") - do NOT ask what to remember, do NOT emit a duplicate op.
- Only if it is genuinely unclear what to remember AND nothing in the conversation or known facts matches, save nothing and ask what exactly to remember.
- Auto-save durable facts, preferences and standing instructions the user states about themselves, even without an explicit "remember" (name, favourites, projects, how they like things done). Use "update" when a fact changes an older one, "forget" when asked to forget (fact = the thing to forget, resolved from context).
- Do NOT save small talk, temporary states, or one-off task details. NEVER save passwords, API keys, OTPs or card numbers - if asked, refuse that part politely in the reply and emit no op for it.
- memory_ops is [] when nothing durable was stated.""" + "\n" + IDENTITY + "\n" + CAPABILITIES

# Message the agent gives when a logged-out user asks for work (the runtime
# enforces this even if the model tries a tool first).
LOGIN_MESSAGES = {
    "ur": "Pehly login kar lein (upar right side par Log in button hai), phir main ye kaam aap ke liye kar dunga. Login ke baghair aap mujh se baat-cheet kar sakty hain.",
    "en": "Please log in first (the Log in button is at the top right), then I'll do this work for you. You can keep chatting with me without logging in.",
}
def login_message(prompt):
    p = (prompt or "").lower()
    # Urdu script -> Roman Urdu reply (the user writes Roman Urdu).
    if any("\u0600" <= ch <= "\u06ff" for ch in (prompt or "")):
        return LOGIN_MESSAGES["ur"]
    words = set(p.replace("?", " ").replace("!", " ").replace(".", " ").replace(",", " ").split())
    roman_markers = {"kya", "hai", "hain", "kro", "karo", "kar", "batao", "bata", "meri", "mera", "mujhe", "mujhy", "chahta", "chahti", "chahiye", "ye", "wo", "ka", "ki", "ko", "mein", "me", "par", "ap", "aap", "pehly", "pehle", "phir", "site", "check"}
    if words & roman_markers:
        return LOGIN_MESSAGES["ur"]
    return LOGIN_MESSAGES["en"]
class LLMJsonError(ValueError):
    """The model returned invalid/truncated JSON even after repair retries.
    This is NOT a task failure: run() ends the task gracefully instead."""
    pass


def _json_fail_message(prompt):
    """Short, clear message when the model's reply could not be read,
    in the user's own language (same detection as login_message)."""
    p = (prompt or "")
    if any("\u0600" <= ch <= "\u06ff" for ch in p):
        return "Maazrat — aapka jawab tayyar karte hue main atak gaya (model ka jawab parha nahi ja saka). Barah-e-karam apna sawal dobara bhej dein."
    words = set(p.lower().replace("?", " ").replace("!", " ").replace(".", " ").replace(",", " ").split())
    roman_markers = {"kya", "hai", "hain", "kro", "karo", "kar", "batao", "bata", "meri", "mera", "mujhe", "mujhy", "chahta", "chahti", "chahiye", "ye", "wo", "ka", "ki", "ko", "mein", "me", "par", "ap", "aap", "pehly", "pehle", "phir", "site", "check"}
    if words & roman_markers:
        return "Maazrat — aapka jawab tayyar karte hue main atak gaya (model ka jawab parha nahi ja saka). Barah-e-karam apna sawal dobara bhej dein."
    return "Sorry — I hit a snag preparing your answer (the model's reply could not be read). Please send your message again."


class AgentRuntime:
    def __init__(self, settings, task_id, prompt, target=None, authed=False, user_id=None, language=None, history=None):
        self.s = settings; self.task_id = task_id; self.prompt = prompt; self.target = target
        self.authed = authed; self.user_id = user_id; self.language = language
        self.history = sanitize_history(history)
        self.ws = Workspace(settings.data_dir, task_id)
        self.provider = GeminiProvider(settings.gemini_api_key, settings.gemini_model)
        self.steps = []; self.cancelled = False
        self.memory_updates = []  # actually-applied ops, for the UI label
        self.partial_text = ""  # v0.7.2: streaming fast-chat reply so far
        self.phase = "working"  # realtime mascot status phase
        self.activity = {"icon": "spark", "label": "Planning your task…"}
        self.generated = []
        self.browser = None  # BrowserSession, lazy
        self.browser_state = None  # latest snapshot for chat card  # [{meta..., _data}] downloadable files made
        self._gen_bytes = 0
        # Attachments (v0.6): files uploaded with the task, stored under
        # uploads/ in this task's workspace. Text/PDF content is injected
        # into the task line; images are sent to Gemini as inlineData.
        self.attachments = []
        self._attachment_block = ""
        self._image_parts = []
        self._images_sent = False
        # Per-user memory (v0.4): at task start, load the logged-in user's
        # saved facts (newest first, max 20) so the agent recalls them.
        # Guests get no memory - tool use is login-gated anyway.
        self.memories = []
        self.profile_name = None
        if authed and user_id:
            try:
                self.memories = authmod.list_memories(user_id, limit=20)
            except Exception:
                self.memories = []
            try:
                self.profile_name = (authmod.get_user_settings(user_id)
                                     .get("displayName") or None)
            except Exception:
                self.profile_name = None
    def attach_files(self, files_meta):
        """Attach already-saved uploads (each {name, size, kind, mime, rel}).
        Builds the prompt block (text/PDF content injected) and the image
        parts for Gemini. Safe to call with an empty list. Must be called
        before run() starts."""
        from ..attachments import build_attachment_context
        self.attachments = list(files_meta or [])
        if not self.attachments:
            return
        try:
            block, images = build_attachment_context(
                self.attachments, self.ws.read_bytes)
            self._attachment_block = block
            self._image_parts = images
        except Exception as e:
            self._attachment_block = (f"Attached files: "
                                      f"{', '.join(m['name'] for m in self.attachments)} "
                                      f"(contents could not be prepared: {e}).")
            self._image_parts = []
    def _target_allowed(self, host):
        h = (host or "").strip().lower()
        # Server defaults + domains the user added from the dashboard sidebar.
        # Guardrail stays ON: only allowlisted targets are scanned.
        allowed = set(self.s.allowed_domains) | set(get_extra_domains())
        if h in allowed or any(h.endswith("." + d) for d in allowed):
            return True
        return any(h.startswith(p) for p in ["127.", "10.", "192.168."])
        if h in allowed or any(h.endswith("." + d) for d in allowed):
            return True
        return any(h.startswith(p) for p in ["127.", "10.", "192.168."])
    async def _scan_tool(self, target):
        host = (target or self.target or "").strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
        if not host:
            return "SCAN BLOCKED: no target given. Give the target domain, e.g. example.com."
        if not self._target_allowed(host):
            return f"SCAN BLOCKED: target {host} is not allowlisted. Only these targets are allowed: {', '.join(self.s.allowed_domains)}. Add the domain to the server ALLOWED_DOMAINS setting first."
        scan = await run_full_scan(host)
        return json.dumps({"target": host, "status": scan.get("status"), "httpsRedirect": scan.get("httpsRedirect"), "severityCounts": scan.get("severityCounts"), "findings": scan.get("findings"), "exposedFiles": scan.get("exposedFiles"), "openPorts": scan.get("openPorts"), "loginPage": scan.get("loginPage")})[:6000]
    def _remember_tool(self, fact, category="fact"):
        if not self.authed or not self.user_id:
            return "REMEMBER BLOCKED: log in first - guests have no memory."
        try:
            m = authmod.add_memory(self.user_id, fact, category)
            if not m.get("deduped"):
                self.memory_updates.append(
                    {"action": "save", "fact": m["fact"], "category": m["category"]})
            # Refresh the injected list so later steps in this task see it.
            try:
                self.memories = authmod.list_memories(self.user_id, limit=20)
            except Exception:
                pass
            return f"Saved to memory: {m['fact']}"
        except ValueError as e:
            return f"REMEMBER FAILED: {e}"
        except Exception as e:
            return f"REMEMBER FAILED: {e}"
    def cancel(self): self.cancelled = True
    def _set_activity(self, icon, label):
        self.activity = {"icon": icon, "label": str(label)[:90]}
    def _register_generated(self, name, data: bytes):
        from ..filefactory import store_file, MAX_FILES_PER_TASK, MAX_TOTAL_BYTES
        if len(self.generated) >= MAX_FILES_PER_TASK:
            raise ValueError("File limit for one task reached (20).")
        if self._gen_bytes + len(data) > MAX_TOTAL_BYTES:
            raise ValueError("Total generated size limit reached for this task.")
        # Replace same-name file (rewrite) instead of duplicating cards.
        self.generated = [g for g in self.generated if g["name"] != name]
        meta = store_file(self.user_id, self.task_id, name, data)
        meta["_data"] = data
        self.generated.append(meta)
        self._gen_bytes = sum(len(g["_data"]) for g in self.generated)
        return meta
    def public_generated(self):
        return [{k: v for k, v in g.items() if not k.startswith("_")}
                for g in self.generated]
    def _ensure_project(self):
        """Validate generated files as a project; auto-add missing scaffold
        (Next.js/Vite/website) so the zip always runs. Returns notes."""
        try:
            from ..filefactory import validate_project
            files = {g["name"]: g["_data"] for g in self.generated
                     if not g["name"].endswith(".zip")}
            if not files:
                return []
            kind, fixed, notes = validate_project(files, self.prompt)
            if not kind or not notes:
                return notes
            self._set_activity("gear", f"Completing {kind} project structure…")
            for name in list(files):
                if name not in fixed:  # relocated/removed
                    self.generated = [g for g in self.generated if g["name"] != name]
            for name, data in fixed.items():
                if files.get(name) != data:
                    self._register_generated(name, data)
            return notes
        except Exception:
            return []
    def _maybe_zip(self):
        """Multiple files or explicit zip request -> zip card too."""
        from ..fastchat import user_message_part as _ump
        self._ensure_project()
        wants_zip = bool(re.search(r"\bzip\b", _ump(self.prompt), re.I))
        if not self.generated or any(g["name"].endswith(".zip") for g in self.generated):
            return
        if len(self.generated) > 1 or wants_zip:
            from ..filefactory import make_zip
            self._set_activity("archive", "Building zip bundle…")
            data = make_zip([(g["name"], g["_data"]) for g in self.generated])
            stem = re.sub(r"[^a-z0-9]+", "-", _ump(self.prompt).lower()).strip("-")[:40] or "avin-files"
            try:
                self._register_generated(f"{stem}.zip", data)
            except Exception:
                pass
    async def _generate(self, prompt, timeout=20, **kw):
        """Call the provider, passing extra kwargs only if it accepts them
        (test stubs with a (prompt, timeout) signature keep working)."""
        gen = self.provider.generate
        try:
            params = inspect.signature(gen).parameters
            if not any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
                kw = {k: v for k, v in kw.items() if k in params}
        except (TypeError, ValueError):
            kw = {}
        return await gen(prompt, timeout=timeout, **kw)

    def _history_block(self):
        if not self.history:
            return ""
        lines = []
        for m in self.history:
            who = "User" if m["role"] == "user" else "Avin"
            lines.append(f"{who}: {m['text']}")
        return "\nRecent conversation:\n" + "\n".join(lines)

    async def _fast_chat(self, on_step=None, on_partial=None):
        """One compact Gemini call for messages that need no tools.
        Returns structured {reply, memory_ops}; ops are validated and
        applied server-side (command-guard, secret-guard, dedupe)."""
        marker = "\n\nUser message:\n"
        if marker in self.prompt:
            prefix, user_text = self.prompt.rsplit(marker, 1)
        else:
            prefix, user_text = "", self.prompt
        mem_block = ""
        if self.memories:
            mem_block = "\nWhat you know about the user:\n" + "\n".join(
                f"- [{m.get('category', 'fact')}] {m['fact']}" for m in self.memories)
        lang_line = ""
        if self.language and self.language != "auto":
            lang_names = {"en": "English", "ur": "Roman Urdu", "ur-PK": "Urdu (Urdu script)"}
            lang_line = f"\nReply language (user's setting): {lang_names.get(self.language, self.language)}."
        prompt = FAST_SYSTEM + (
            f"\nLogged in: {'yes' if self.authed else 'NO - guests have no memory; if asked to remember, ask them to log in first'}"
            + (f"\nContext:\n{prefix.strip()}" if prefix.strip() else "")
            + mem_block + lang_line + self._history_block()
            + f"\n\nUser: {user_text.strip()}\nAvin (JSON only):")
        self._set_activity("spark", "Thinking of a reply…")
        raw, model = None, None
        stream = getattr(self.provider, "generate_stream", None)
        if stream is not None and getattr(self.provider, "key", None):
            def _on_raw(accumulated):
                partial = extract_partial_reply(accumulated)
                if partial and partial != self.partial_text:
                    self.phase = "writing"
                    self._set_activity("edit", "Writing reply…")
                    self.partial_text = partial
                    if on_partial:
                        on_partial(partial)
            try:
                # v0.7.3: hedged race - if the primary model gives no
                # first text in ~900ms, a second stream races it; first
                # text wins. Partial/label/memory handling unchanged.
                raw, model = await stream(
                    prompt, timeout=15, max_output_tokens=700,
                    json_mode=True, on_text=_on_raw, hedge=True)
            except Exception:
                raw, model = None, None  # fall back below, never lose reply
        if not raw:
            try:
                raw, model = await self._generate(
                    prompt, timeout=15, max_output_tokens=700, json_mode=True)
            except Exception as e:
                return {"status": "failed", "error": str(e), "steps": self.steps,
                        "attachments": self.attachments}
        if self.cancelled:
            return {"status": "cancelled", "steps": self.steps}
        reply, ops = parse_fast_reply(raw)
        # v0.7.2 polish: fact stated earlier was auto-saved, then user said
        # "yad rkh isko" - confirm naturally, never ask "kya yaad rakhna
        # hai?", no duplicate save, no Memory-updated label (ops stay []).
        if (not ops and has_remember_intent(self.prompt)
                and is_clarification_reply(reply)
                and already_known_referent(self.history, self.memories)):
            reply = ("Yaad hai, fikar na karo."
                     if "log in" in login_message(self.prompt).lower()
                     and any(w in user_message_part(self.prompt).lower()
                             for w in ("yad", "yaad", "rkh", "rakh"))
                     else "Got it, I remember.")
        results = []
        if ops and self.authed and self.user_id:
            results = authmod.apply_memory_ops(self.user_id, ops)
            try:
                self.memories = authmod.list_memories(self.user_id, limit=20)
            except Exception:
                pass
            rejected = [r for r in results if not r.get("ok") and r.get("error")]
            if rejected:
                reply = (reply + "\n\n(" + rejected[0]["error"] + ")").strip()
        elif ops and not self.authed and has_remember_intent(self.prompt):
            reply = (reply + "\n\n" + login_message(self.prompt)).strip()
        if not reply:
            reply = _json_fail_message(self.prompt)
        self.memory_updates = [
            {"action": r["action"], "fact": r["fact"], "category": r.get("category", "fact")}
            for r in results if r.get("ok") and not r.get("deduped")]
        obs = "fast chat" + (f"; memory ops: {json.dumps(results, ensure_ascii=False)}" if results else "")
        rec = {"step": 1, "plan": "fast chat reply", "tool": "fast_chat",
               "args": {}, "observation": obs, "model": model}
        self.steps.append(rec)
        if on_step:
            on_step(rec)
        return {"status": "completed", "result": strip_files_line(reply), "steps": self.steps,
                "memory_updates": self.memory_updates,
                "files": self.ws.list_files(), "attachments": self.attachments}

    async def _llm_step(self, history):
        task_line = "\n\nTask: " + self.prompt
        if self.target:
            task_line += f"\nTarget: {self.target} (owner-authorized, allowlisted)"
        task_line += "\nLogged in: yes" if self.authed else "\nLogged in: NO - see LOGIN rule above"
        if getattr(self, "memories", None):
            mem_lines = "\n".join(f"- {m['fact']}" for m in self.memories)
            task_line += f"\nSaved memories (newest first):\n{mem_lines}"
        if getattr(self, "_attachment_block", ""):
            task_line += f"\n{self._attachment_block}"
        if self.language and self.language != "auto":
            lang_names = {"en": "English", "ur": "Roman Urdu", "ur-PK": "Urdu (Urdu script)"}
            task_line += f"\nReply language (user's setting): {lang_names.get(self.language, self.language)} - reply ONLY in this language for the whole conversation."
        slim = []
        for h in history[-8:]:
            a = dict(h.get("args") or {})
            if isinstance(a.get("content"), str) and len(a["content"]) > 300:
                a["content"] = a["content"][:300] + f"…[{len(h['args']['content'])} chars written]"
            slim.append({**h, "args": a,
                         "observation": str(h.get("observation") or "")[:1200]})
        base = SYSTEM + task_line + self._history_block() + "\n\nHistory (real tool outputs):\n" + json.dumps(slim, indent=2)[:9000]
        last_raw = ""
        # Up to 2 repair retries (3 attempts total): each retry sends the
        # model its own raw reply so it can fix the JSON itself. If the
        # reply is still unreadable, raise LLMJsonError - run() ends the
        # task gracefully instead of marking it "failed".
        for attempt in range(3):
            if attempt == 0:
                prompt = base
            else:
                prompt = (base + "\n\nYour last reply was not valid JSON. Here is exactly what you returned:\n"
                          + last_raw[:500]
                          + "\n\nReply with ONLY the complete JSON object, no other text, no markdown fences. "
                            "If your previous reply was cut off, return the full JSON object again from the start.")
            # Images (v0.6) ride only on the first step's calls; later steps
            # are text-only. The kwarg is passed ONLY when images exist, so
            # callers/stubs that only accept (prompt, timeout) keep working.
            if self._image_parts and not history:
                text, model = await self._generate(
                    prompt, timeout=20, images=self._image_parts, max_output_tokens=8192)
            else:
                text, model = await self._generate(prompt, timeout=20, max_output_tokens=8192)
            last_raw = text
            start, end = text.find("{"), text.rfind("}")
            if start < 0:
                if attempt < 2:
                    continue
                raise LLMJsonError(f"LLM returned no JSON after 3 attempts (model {model}, raw: {text[:300]!r})")
            try:
                return json.loads(text[start:end+1]), model
            except Exception:
                if attempt < 2:
                    continue
                raise LLMJsonError(f"LLM returned invalid JSON after 3 attempts (model {model}, raw: {text[:300]!r})")
        raise LLMJsonError(f"LLM returned no JSON, raw: {last_raw[:300]!r}")
    def deterministic_reply(self):
        """(reply, login_required) when this task can be answered locally
        with NO LLM call, else None. v0.7.5: guest tool intent gets the
        instant language-matched login gate here - it used to run a slow
        LLM step first and answer in the wrong language. main.py calls
        the same logic at POST time so the task is created completed and
        never waits in the semaphore queue behind LLM tasks."""
        if needs_tools(self.prompt, self.target, bool(self.attachments), history=self.history):
            if self.authed:
                return None
            reply = login_gate_reply(self.prompt, self.target,
                                     bool(self.attachments))
            return (reply, True) if reply else None
        reply = instant_reply(self.prompt, memories=self.memories,
                              profile_name=self.profile_name,
                              seed=self.task_id)
        return (reply, False) if reply is not None else None

    async def run(self, on_step=None, on_partial=None):
        if self.cancelled:
            return {"status": "cancelled", "steps": self.steps}
        det = self.deterministic_reply()
        if det is not None:
            reply, login_required = det
            self.partial_text = reply
            if on_partial:
                on_partial(reply)
            rec = {"step": 1,
                   "plan": "login gate" if login_required else "instant reply",
                   "tool": "instant", "args": {},
                   "observation": ("login required (no LLM call)"
                                   if login_required
                                   else "instant reply (no LLM call)"),
                   "model": "instant"}
            self.steps.append(rec)
            if on_step:
                on_step(rec)
            return {"status": "completed", "result": strip_files_line(reply),
                    "steps": self.steps, "memory_updates": [],
                    "instant": True, "login_required": login_required,
                    "files": self.ws.list_files(),
                    "attachments": self.attachments}
        from ..imagegen import detect_image_prompt, generate_image
        from ..fastchat import user_message_part as _ump
        is_image, img_prompt, aspect = detect_image_prompt(_ump(self.prompt))
        if is_image and self.authed:
            self.phase = "creating_image"
            self._set_activity("image", "Creating image…")
            edit = self._image_parts[:1] if self._image_parts else None
            try:
                img = await generate_image(self.s.gemini_api_key, img_prompt,
                                           aspect, edit_images=edit)
            except Exception as e:
                msg = (f"Image nahi ban saki: {e}" if login_message(self.prompt) == LOGIN_MESSAGES["ur"] else f"Could not create the image: {e}")
                self.steps.append({"step": 1, "plan": "image generation",
                                   "tool": "image", "args": {"prompt": img_prompt},
                                   "observation": msg[:300], "model": "image"})
                return {"status": "completed", "result": strip_files_line(msg),
                        "steps": self.steps, "memory_updates": [],
                        "files": self.ws.list_files(),
                        "attachments": self.attachments}
            self.steps.append({"step": 1, "plan": "image generation",
                               "tool": "image",
                               "args": {"prompt": img_prompt, "aspect": aspect},
                               "observation": f"image generated via {img['provider']}",
                               "model": img["provider"]})
            if on_step:
                on_step(self.steps[-1])
            return {"status": "completed",
                    "result": "",
                    "image": img, "steps": self.steps, "memory_updates": [],
                    "files": self.ws.list_files(),
                    "attachments": self.attachments}
        if not needs_tools(self.prompt, self.target, bool(self.attachments), history=self.history):
            return await self._fast_chat(on_step=on_step, on_partial=on_partial)
        history = []
        t0 = time.time()
        from ..fastchat import is_creation_request
        creation = is_creation_request(self.prompt)
        max_steps = max(self.s.max_steps, 16) if creation else self.s.max_steps
        timeout_s = max(self.s.task_timeout_s, 300) if creation else self.s.task_timeout_s
        self._set_activity("spark", "Planning your task…")
        for step_no in range(1, max_steps + 1):
            if self.cancelled: return {"status": "cancelled", "steps": self.steps}
            if time.time() - t0 > timeout_s: return {"status": "timeout", "steps": self.steps}
            try:
                step, model = await self._llm_step(history)
            except LLMJsonError:
                # The model kept returning unreadable JSON: do NOT fail the
                # task - end it gracefully with a clear message asking the
                # user to retry. The raw error is recorded in the steps.
                msg = _json_fail_message(self.prompt)
                self.steps.append({"step": step_no, "plan": "read model reply",
                                   "tool": "finish", "args": {"result": strip_files_line(msg)},
                                   "observation": "model reply was not valid JSON after 3 attempts",
                                   "model": "n/a"})
                return {"status": "completed", "result": strip_files_line(msg), "steps": self.steps, "files": self.ws.list_files(), "attachments": self.attachments}
            except Exception as e:
                return {"status": "failed", "error": str(e), "steps": self.steps, "attachments": self.attachments}
            # Stop takes effect even mid-step: if the user cancelled while the
            # LLM was thinking, do not execute this step (a finish in flight
            # must not turn a cancelled task into "completed").
            if self.cancelled:
                return {"status": "cancelled", "steps": self.steps}
            tool, args = step.get("tool", "finish"), step.get("args", {}) or {}
            self.phase = {"scan": "scanning", "fetch_url": "searching", "web_search": "searching", "browser_open": "searching", "browser_click": "searching", "browser_search": "searching", "browser_submit": "searching", "finish": "writing"}.get(tool, "working")
            _fname = str(args.get("path") or args.get("filename") or args.get("file") or "")
            _host = re.sub(r"^https?://", "", str(args.get("url") or args.get("target") or "")).split("/")[0]
            self._set_activity(*{
                "create_file": ("file", f"Creating {_fname or 'file'}…"),
                "write_file": ("file", f"Creating {_fname or 'file'}…"),
                "create_document": ("file", f"Creating {_fname or 'document'}…"),
                "create_zip": ("archive", "Building zip bundle…"),
                "read_file": ("search", f"Reading {_fname or 'file'}…"),
                "list_files": ("folder", "Checking workspace files…"),
                "run_command": ("gear", f"Running {str(args.get('cmd') or args.get('command') or 'checks')[:48]}…"),
                "scan": ("shield", f"Scanning headers on {_host or 'target'}…"),
                "fetch_url": ("search", f"Reading {_host or 'web page'}…"),
                "web_search": ("search", f"Searching web: {str(args.get('query') or '')[:44]}…"),
                "browser_open": ("globe", f"Browsing {_host or 'web'}…"),
                "browser_click": ("globe", f"Clicking {str(args.get('target') or 'link')[:40]}…"),
                "browser_search": ("globe", f"Browsing search: {str(args.get('query') or '')[:36]}…"),
                "browser_submit": ("globe", "Submitting form…"),
                "remember": ("brain", "Saving to memory…"),
                "finish": ("edit", "Writing reply…"),
            }.get(tool, ("spark", "Working on it…")))
            # Login gate (hard enforcement): a logged-out user gets chat
            # answers only - any work needing tools stops here with the
            # login message, even if the model tried a tool first.
            if not self.authed and tool != "finish":
                msg = login_message(self.prompt)
                rec = {"step": step_no, "plan": step.get("plan"), "tool": tool, "args": args, "observation": "login required", "model": model}
                self.steps.append(rec)
                if on_step: on_step(rec)
                return {"status": "completed", "result": strip_files_line(msg), "steps": self.steps, "files": self.ws.list_files()}
            obs = ""
            try:
                if tool in ("write_file", "create_file"):
                    from ..filefactory import safe_path, ALLOWED_EXTS, ext_of
                    _name = safe_path(args.get('path') or args.get('filename') or args.get('file') or "file.txt")
                    _content = str(args.get('content', ''))
                    self.ws.write(_name, _content)
                    if self.authed and self.user_id and (ext_of(_name) in ALLOWED_EXTS or _name.endswith(".gitignore")):
                        _meta = self._register_generated(_name, _content.encode())
                        obs = f"Created downloadable {_name} ({_meta['size']} bytes)"
                    else:
                        obs = f"Wrote {_name} ({len(_content)} chars)"
                elif tool == "create_document":
                    from ..filefactory import safe_filename, build_document
                    _name = safe_filename(args.get('filename') or args.get('path') or "document.docx")
                    _data = build_document(_name, str(args.get('title') or ""), str(args.get('content') or ""), args.get('rows'))
                    self.ws.write_bytes(_name, _data)
                    _meta = self._register_generated(_name, _data)
                    obs = f"Created downloadable {_name} ({_meta['size']} bytes)"
                elif tool == "create_zip":
                    from ..filefactory import make_zip, safe_filename
                    if not self.generated:
                        obs = "ZIP FAILED: no files created yet - create files first, then zip."
                    else:
                        _notes = self._ensure_project()
                        _zname = safe_filename(args.get('filename') or "avin-files.zip")
                        if not _zname.endswith(".zip"): _zname += ".zip"
                        _data = make_zip([(g["name"], g["_data"]) for g in self.generated
                                          if not g["name"].endswith(".zip")])
                        _meta = self._register_generated(_zname, _data)
                        obs = f"Created downloadable {_zname} ({_meta['size']} bytes) with {len(self.generated)-1} files" + (f". Project completed: {'; '.join(_notes)}" if _notes else "")
                elif tool == "read_file": obs = self.ws.read(args.get('path') or args.get('filename') or args.get('file'))[:3000]
                elif tool == "list_files": obs = ", ".join(self.ws.list_files())
                elif tool == "run_command": obs = json.dumps(self.ws.run(args.get('cmd') or args.get('command'), timeout=self.s.cmd_timeout_s))
                elif tool == "scan": obs = await self._scan_tool(args.get('target'))
                elif tool == "fetch_url": obs = await fetch_url(args.get('url') or args.get('target') or "")
                elif tool == "web_search": obs = await web_search(args.get('query') or args.get('q') or "")
                elif tool in ("browser_open", "browser_click", "browser_search", "browser_submit", "browser_action"):
                    from ..browser import BrowserSession, snapshot_for_agent
                    if self.browser is None: self.browser = BrowserSession()
                    if tool == "browser_open": snap = await self.browser.open(args.get('url') or args.get('target') or "")
                    elif tool == "browser_click": snap = await self.browser.click(args.get('target') or args.get('url') or args.get('link') or "")
                    elif tool == "browser_search": snap = await self.browser.search(args.get('query') or args.get('q') or "")
                    elif tool == "browser_action": snap = await self.browser.action(args.get('action') or "scroll", args.get('target') or "", args.get('text') or "")
                    else: snap = await self.browser.submit(args.get('fields') or {}, args.get('form') or 0)
                    if snap and not snap.get("error"): self.browser_state = snap
                    obs = snapshot_for_agent(snap)
                elif tool == "remember": obs = self._remember_tool(args.get('fact') or "", args.get('category') or "fact")
                elif tool == "finish":
                    obs = str(args.get("result", "done"))
                    self._maybe_zip()
                    rec = {"step": step_no, "plan": step.get("plan"), "tool": tool, "args": {"result": obs[:500]}, "observation": obs[:500], "model": model}
                    self.steps.append(rec)
                    if on_step: on_step(rec)
                    return {"status": "completed", "result": strip_files_line(obs), "steps": self.steps, "memory_updates": self.memory_updates, "files": self.ws.list_files(), "generated_files": self.public_generated(), "browser": self.browser_state, "attachments": self.attachments}
                else: obs = f"unknown tool {tool}"
            except Exception as e:
                obs = f"TOOL ERROR: {e}"
            rec = {"step": step_no, "plan": step.get("plan"), "tool": tool, "args": args, "observation": obs, "model": model}
            self.steps.append(rec); history.append(rec)
            if on_step: on_step(rec)
            # Remember-only task: confirm immediately, no second LLM call.
            if tool == "remember" and obs.startswith("Saved to memory") and has_remember_intent(self.prompt):
                fact = obs.split("Saved to memory:", 1)[1].strip()
                if "log in" in login_message(self.prompt).lower() and any(
                        w in user_message_part(self.prompt).lower()
                        for w in ("yad", "yaad", "rkh", "rakh", "kro", "batao")):
                    msg = f"Theek hai, yaad rakh liya: {fact}"
                else:
                    msg = f"Done, I'll remember: {fact}"
                return {"status": "completed", "result": strip_files_line(msg), "steps": self.steps,
                        "memory_updates": self.memory_updates,
                        "files": self.ws.list_files(), "attachments": self.attachments}
        return {"status": "max_steps", "steps": self.steps}
