"""File attachments for tasks (v0.7.6: ANY file).

User order (18 Dec 2026): attach zip / any file, agent sees it and works
accordingly - not images only.

Security rules (never relaxed):
- Uploaded content is NEVER executed, never opened with a shell, never
  served back publicly. Files live only in the task workspace (uploads/).
- Archives are read IN MEMORY only (zipfile/tarfile) - nothing is ever
  extracted to disk, so zip-slip / path traversal cannot write anywhere.
  Entry count, per-entry size, total uncompressed size and compression
  ratio are capped (zip-bomb guard). Executables inside an archive are
  listed by name/size only, flagged, never read or run.
- Known types keep magic-byte checks: a renamed .exe claiming to be a
  .png/.pdf/.zip/.docx is still rejected. Unknown/binary types are
  accepted as metadata-only (name/size/type) - the agent is told plainly
  it cannot read the contents, instead of guessing.
- Text/code/PDF/office content is injected into the prompt, capped.
- Images + audio + video go to Gemini as inlineData within a total
  budget (GIF excluded - not documented for REST inlineData).
"""
import base64
import io
import os
import re
import tarfile
import zipfile

MAX_FILE_BYTES = 10 * 1024 * 1024          # 10 MB per file
MAX_FILES = 5                               # per task
TEXT_INJECT_CHARS = 20_000                  # per file, into the prompt
ARCHIVE_INJECT_CHARS = 60_000               # total text from one archive
IMAGE_BUDGET_BYTES = 18_000_000             # total inlineData per Gemini call
ZIP_MAX_ENTRIES = 200
ZIP_MAX_ENTRY_BYTES = 10 * 1024 * 1024
ZIP_MAX_TOTAL_BYTES = 50 * 1024 * 1024
ZIP_MAX_RATIO = 100                         # uncompressed/compressed

IMAGE_EXTS = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
              "webp": "image/webp", "gif": "image/gif"}
AUDIO_EXTS = {"mp3": "audio/mpeg", "wav": "audio/wav", "ogg": "audio/ogg",
              "m4a": "audio/mp4", "flac": "audio/flac", "aac": "audio/aac"}
VIDEO_EXTS = {"mp4": "video/mp4", "webm": "video/webm", "mov": "video/quicktime",
              "mkv": "video/x-matroska", "avi": "video/x-msvideo"}
OFFICE_EXTS = {"docx", "xlsx", "pptx"}      # OOXML = zip of XML
ARCHIVE_EXTS = {"zip", "tar", "tgz", "gz"}
TEXT_EXTS = {
    "txt", "md", "markdown", "csv", "tsv", "json", "jsonl", "xml", "html",
    "htm", "css", "scss", "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue",
    "svelte", "py", "rb", "php", "java", "c", "h", "cpp", "cc", "hpp",
    "cs", "go", "rs", "swift", "kt", "sql", "sh", "bash", "zsh", "bat",
    "cmd", "ps1", "yml", "yaml", "toml", "ini", "cfg", "conf", "log",
    "env", "gitignore", "dockerfile", "makefile", "gradle", "properties",
    "srt", "vtt", "tex", "r", "lua", "pl", "dart", "ex", "erl", "hs",
    "scala", "clj", "groovy", "tf", "proto", "graphql", "prisma",
}
EXEC_EXTS = {"exe", "dll", "so", "dylib", "bin", "msi", "dmg", "apk", "ipa",
             "com", "scr", "elf", "o", "class", "jar", "wasm"}


def _ext(filename: str) -> str:
    name = (filename or "").lower()
    if name.endswith(".tar.gz"):
        return "tgz"
    return name.rsplit(".", 1)[-1] if "." in name else ""


def classify(filename: str):
    """Returns (kind, mime). Any file classifies - unknown = binary."""
    ext = _ext(filename)
    base = (filename or "").rsplit("/", 1)[-1].lower()
    if ext in IMAGE_EXTS:
        return "image", IMAGE_EXTS[ext]
    if ext == "pdf":
        return "pdf", "application/pdf"
    if ext in AUDIO_EXTS:
        return "audio", AUDIO_EXTS[ext]
    if ext in VIDEO_EXTS:
        return "video", VIDEO_EXTS[ext]
    if ext in OFFICE_EXTS:
        return "office", "application/octet-stream"
    if ext in ARCHIVE_EXTS:
        return "archive", "application/octet-stream"
    if ext in TEXT_EXTS or base in ("dockerfile", "makefile", ".gitignore",
                                    ".env", "readme", "license"):
        return "text", "text/plain"
    if ext in EXEC_EXTS:
        return "executable", "application/octet-stream"
    return "binary", "application/octet-stream"


def _magic_ok(kind, ext, data: bytes) -> bool:
    """Magic-byte check for KNOWN types so a renamed executable cannot
    claim to be an image/pdf/archive/office doc. Unknown binary and
    executable kinds are metadata-only, so no magic promise is made."""
    if kind == "image":
        return (data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff"
                or data[:6] in (b"GIF87a", b"GIF89a")
                or (data[:4] == b"RIFF" and data[8:12] == b"WEBP"))
    if kind == "pdf":
        return data[:5] == b"%PDF-"
    if kind in ("archive", "office"):
        if ext in ("zip", "docx", "xlsx", "pptx"):
            return data[:2] == b"PK"
        if ext in ("gz", "tgz"):
            return data[:2] == b"\x1f\x8b"
        if ext == "tar":
            return len(data) > 262 and data[257:262] == b"ustar"
        return True
    if kind == "audio":
        return (data[:3] == b"ID3" or data[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")
                or (data[:4] == b"RIFF" and data[8:12] == b"WAVE")
                or data[:4] == b"OggS" or data[4:8] == b"ftyp"
                or data[:4] == b"fLaC" or data[:2] == b"\xff\xf1")
    if kind == "video":
        return (data[4:8] == b"ftyp" or data[:4] == b"\x1a\x45\xdf\xa3"
                or (data[:4] == b"RIFF" and data[8:12] == b"AVI "))
    if kind == "text":
        try:
            data.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    return True  # binary / executable: metadata only


def sanitize_filename(name: str) -> str:
    """Strip directories, control chars and separators; never empty."""
    name = (name or "").replace("\\", "/").split("/")[-1].strip()
    name = re.sub(r"[\x00-\x1f\x7f]", "", name)
    name = name.strip(". ")
    if not name or name in (".", ".."):
        name = "file"
    return name[:120]


def validate_upload(filename: str, data: bytes):
    """Returns (meta_dict, error_string). Any file type is accepted;
    only size/empty/magic-mismatch reject."""
    name = sanitize_filename(filename)
    if len(data) > MAX_FILE_BYTES:
        return None, f"File {name} is too large ({len(data) / 1024 / 1024:.1f} MB > 10 MB)."
    if not data:
        return None, f"File {name} is empty."
    kind, mime = classify(name)
    if not _magic_ok(kind, _ext(name), data):
        return None, (f"File {name} does not look like a real {kind} file "
                      "(contents do not match its extension).")
    return {"name": name, "size": len(data), "kind": kind, "mime": mime}, None


def _xml_text(xml_bytes: bytes) -> str:
    """Crude OOXML text: paragraph/cell breaks from tags, tags stripped."""
    try:
        s = xml_bytes.decode("utf-8", "replace")
    except Exception:
        return ""
    s = re.sub(r"</(w:p|a:p|row|si)>", "\n", s)
    s = re.sub(r"</(w:t|a:t|t|v)>", " ", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = (s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
           .replace("&quot;", '"').replace("&apos;", "'"))
    return re.sub(r"[ \t]+", " ", re.sub(r"\n\s*\n+", "\n", s)).strip()


def extract_office_text(ext: str, data: bytes, name: str) -> str:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = zf.namelist()
        parts = []
        if ext == "docx":
            targets = ["word/document.xml"]
        elif ext == "xlsx":
            targets = [n for n in names if n == "xl/sharedStrings.xml"
                       or re.match(r"xl/worksheets/sheet\d+\.xml$", n)]
        else:  # pptx
            targets = sorted(n for n in names
                             if re.match(r"ppt/slides/slide\d+\.xml$", n))
        for t in targets[:30]:
            if t in names and zf.getinfo(t).file_size <= ZIP_MAX_ENTRY_BYTES:
                txt = _xml_text(zf.read(t))
                if txt:
                    parts.append(txt)
        text = "\n".join(parts).strip()
        if not text:
            return f"[NOTE: {name} is a {ext} file with no extractable text.]"
        return text
    except Exception as e:
        return f"[NOTE: {name} could not be read as {ext} ({e}).]"


def extract_text(kind: str, data: bytes, name: str) -> str:
    """Readable text from text/PDF/office, capped. Never raises."""
    if kind == "text":
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return f"[NOTE: {name} could not be read as text.]"
    elif kind == "pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(data))
            parts = []
            for page in reader.pages:
                try:
                    parts.append(page.extract_text() or "")
                except Exception:
                    continue
            text = "\n".join(parts)
            if not text.strip():
                return (f"[NOTE: {name} is a PDF with no extractable text "
                        "(it may be scanned images).]")
        except Exception as e:
            return f"[NOTE: {name} could not be read as a PDF ({e}).]"
    elif kind == "office":
        text = extract_office_text(_ext(name), data, name)
    else:
        return ""
    if len(text) > TEXT_INJECT_CHARS:
        text = text[:TEXT_INJECT_CHARS] + f"\n[NOTE: {name} truncated to {TEXT_INJECT_CHARS} characters.]"
    return text


def _safe_entry_name(name: str) -> str:
    """Display name for an archive entry; traversal segments marked.
    Entries are never written to disk, this is for the listing only."""
    n = (name or "").replace("\\", "/")
    return n[:200]


def _is_traversal(name: str) -> bool:
    n = (name or "").replace("\\", "/")
    return n.startswith("/") or ".." in n.split("/") or re.match(r"^[a-zA-Z]:", n) is not None


def archive_context(data: bytes, name: str) -> str:
    """List archive contents + inject text/code entry contents (capped).
    In-memory only; executables/binaries listed, never read or run."""
    ext = _ext(name)
    entries = []  # (entry_name, size, read_fn or None)
    try:
        if ext == "zip":
            zf = zipfile.ZipFile(io.BytesIO(data))
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if len(infos) > ZIP_MAX_ENTRIES:
                return (f"[NOTE: {name} has {len(infos)} files (limit "
                        f"{ZIP_MAX_ENTRIES}); contents not read.]")
            total = sum(i.file_size for i in infos)
            if total > ZIP_MAX_TOTAL_BYTES:
                return (f"[NOTE: {name} expands to {total // 1048576} MB "
                        f"(limit {ZIP_MAX_TOTAL_BYTES // 1048576} MB); contents not read.]")
            if data and total / max(1, len(data)) > ZIP_MAX_RATIO and total > 1048576:
                return f"[NOTE: {name} looks like a zip bomb (ratio guard); contents not read.]"
            entries = [(i.filename, i.file_size,
                        (lambda n=i.filename: zf.read(n))) for i in infos]
        elif ext in ("tar", "tgz", "gz"):
            mode = "r:gz" if ext in ("tgz", "gz") else "r:"
            tf = tarfile.open(fileobj=io.BytesIO(data), mode=mode)
            members = [m for m in tf.getmembers() if m.isfile()]
            if len(members) > ZIP_MAX_ENTRIES:
                return (f"[NOTE: {name} has {len(members)} files (limit "
                        f"{ZIP_MAX_ENTRIES}); contents not read.]")
            total = sum(m.size for m in members)
            if total > ZIP_MAX_TOTAL_BYTES:
                return (f"[NOTE: {name} expands to {total // 1048576} MB "
                        f"(limit {ZIP_MAX_TOTAL_BYTES // 1048576} MB); contents not read.]")
            def _read(m):
                f = tf.extractfile(m)
                return f.read() if f else b""
            entries = [(m.name, m.size, (lambda m=m: _read(m))) for m in members]
        else:
            return f"[NOTE: {name} archive type not readable.]"
    except Exception as e:
        return f"[NOTE: {name} could not be opened as an archive ({e}).]"

    lines = [f"Archive contents ({len(entries)} files; read in memory, "
             "nothing extracted or executed):"]
    budget = ARCHIVE_INJECT_CHARS
    for entry_name, size, read_fn in entries:
        disp = _safe_entry_name(entry_name)
        kind, _ = classify(disp)
        flags = []
        if _is_traversal(entry_name):
            flags.append("PATH-TRAVERSAL name - ignored, never written to disk")
        if kind == "executable":
            flags.append("executable - listed only, never run")
        lines.append(f"- {disp} ({size} bytes, {kind})"
                     + (f" [{'; '.join(flags)}]" if flags else ""))
        if _is_traversal(entry_name) or kind in ("executable", "binary",
                                                 "archive", "image",
                                                 "audio", "video"):
            continue
        if size > ZIP_MAX_ENTRY_BYTES or budget <= 0:
            continue
        try:
            raw = read_fn()
        except Exception as e:
            lines.append(f"  [could not read: {e}]")
            continue
        if not _magic_ok(kind, _ext(disp), raw):
            lines.append("  [contents do not match extension - skipped]")
            continue
        text = extract_text(kind, raw, disp)
        if not text:
            continue
        if len(text) > budget:
            text = text[:budget] + "\n[NOTE: archive text budget reached, truncated.]"
        budget -= len(text)
        lines.append(f"--- {disp} ---\n{text}")
    return "\n".join(lines)


def build_attachment_context(files_meta, read_bytes):
    """Returns (prompt_block, inline_parts[(mime, base64)]).
    Images/audio/video inline within budget; text/pdf/office/archive
    contents injected; binary/executable metadata-only with honest note."""
    lines = ["Attached files (in your workspace under uploads/; never "
             "execute any of them):"]
    inline = []
    budget_left = IMAGE_BUDGET_BYTES
    for meta in files_meta:
        rel, kind, name, size = meta["rel"], meta["kind"], meta["name"], meta["size"]
        if kind in ("text", "pdf", "office"):
            try:
                text = extract_text(kind, read_bytes(rel), name)
            except Exception as e:
                text = f"[NOTE: {name} could not be read ({e}).]"
            lines.append(f"\n--- file: {name} ({kind}, {size} bytes) ---\n{text}")
        elif kind == "archive":
            try:
                ctx = archive_context(read_bytes(rel), name)
            except Exception as e:
                ctx = f"[NOTE: {name} could not be read ({e}).]"
            lines.append(f"\n--- file: {name} (archive, {size} bytes) ---\n{ctx}")
        elif kind in ("image", "audio", "video"):
            sendable = meta["mime"] in ("image/png", "image/jpeg", "image/webp",
                                        "audio/mpeg", "audio/wav", "audio/ogg",
                                        "audio/mp4", "audio/flac", "audio/aac",
                                        "video/mp4", "video/webm",
                                        "video/quicktime")
            if sendable and size <= budget_left:
                try:
                    data = read_bytes(rel)
                    inline.append((meta["mime"], base64.b64encode(data).decode()))
                    budget_left -= size
                    lines.append(f"\n--- file: {name} ({kind}, {size} bytes) --- "
                                 f"[{kind} sent to you with this prompt - "
                                 "answer based on what it shows/contains]")
                except Exception as e:
                    lines.append(f"\n--- file: {name} ({kind}) --- [NOTE: could not be read ({e}).]")
            elif meta["mime"] == "image/gif":
                lines.append(f"\n--- file: {name} (GIF image, {size} bytes) --- "
                             "[NOTE: GIF cannot be shown inline; answer from "
                             "the filename and the user's prompt.]")
            else:
                lines.append(f"\n--- file: {name} ({kind}, {size} bytes) --- "
                             "[NOTE: not sent inline (format or size budget); "
                             "you know only its name/size/type - say so plainly "
                             "instead of guessing its contents.]")
        else:  # binary / executable
            note = ("executable file - NEVER run it; you can only report its "
                    "name/size/type" if kind == "executable" else
                    "binary/unknown type - contents cannot be read; you know "
                    "only its name/size/type")
            lines.append(f"\n--- file: {name} ({kind}, {size} bytes) --- "
                         f"[NOTE: {note}. Tell the user plainly what you can "
                         "and cannot do with it.]")
    return "\n".join(lines), inline
