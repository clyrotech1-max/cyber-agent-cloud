"""Phase 1 file factory (v0.7.22): downloadable files the agent creates.

Files are stored per-user in the DB (Postgres/SQLite via app.db) as
base64 so they survive Render redeploys, and served only to their owner
through an authenticated download endpoint. Office formats are built
with the stdlib only (docx/xlsx/pptx are zip+XML, pdf is hand-written).
No executables, safe filenames, hard size caps.
"""
import base64, csv, io, re, uuid, zipfile
from xml.sax.saxutils import escape as _xesc

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_TOTAL_BYTES = 12 * 1024 * 1024
MAX_FILES_PER_TASK = 30

MIME = {
    "html": "text/html", "htm": "text/html", "css": "text/css",
    "js": "text/javascript", "mjs": "text/javascript", "ts": "text/typescript",
    "jsx": "text/javascript", "tsx": "text/typescript", "py": "text/x-python",
    "txt": "text/plain", "md": "text/markdown", "json": "application/json",
    "csv": "text/csv", "xml": "application/xml", "svg": "image/svg+xml",
    "yml": "text/yaml", "yaml": "text/yaml", "sql": "text/plain",
    "sh": "text/plain", "php": "text/plain", "java": "text/plain",
    "c": "text/plain", "cpp": "text/plain", "h": "text/plain",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "pdf": "application/pdf", "zip": "application/zip",
}
ALLOWED_EXTS = set(MIME)
BLOCKED_EXTS = {"exe", "bat", "cmd", "com", "msi", "dll", "so", "dylib",
                "app", "dmg", "pkg", "deb", "rpm", "apk", "jar", "class",
                "ps1", "vbs", "scr", "bin", "elf"}


def safe_filename(name, default="file.txt"):
    n = str(name or "").replace("\\", "/").split("/")[-1].strip()
    n = re.sub(r"[^A-Za-z0-9._ -]+", "-", n).strip(" .-")
    if not n or "." not in n:
        return default
    stem, _, ext = n.rpartition(".")
    ext = ext.lower()
    stem = re.sub(r"\s+", "-", stem).strip("-") or "file"
    return f"{stem[:80]}.{ext}"


def ext_of(name):
    return str(name or "").rpartition(".")[2].lower()


def kind_of(name):
    e = ext_of(name)
    if e in ("docx", "pdf", "md", "txt"):
        return "document"
    if e in ("xlsx", "csv"):
        return "spreadsheet"
    if e == "pptx":
        return "presentation"
    if e == "zip":
        return "archive"
    if e in ("html", "htm"):
        return "webpage"
    return "code"


def _db():
    from .db import connect
    return connect()


def store_file(user_id, task_id, name, data: bytes):
    """Persist one generated file; returns public meta dict."""
    name = safe_path(name)
    ext = ext_of(name)
    if name.rsplit("/",1)[-1] in (".gitignore",):
        ext = "txt"
    if ext in BLOCKED_EXTS or ext not in ALLOWED_EXTS:
        raise ValueError(f"File type .{ext} is not allowed for downloads.")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{name} is too large ({len(data)//1024} KB, max {MAX_FILE_BYTES//1024//1024} MB).")
    fid = uuid.uuid4().hex[:16]
    c = _db()
    c.execute(
        "INSERT INTO generated_files VALUES (?,?,?,?,?,?,?,datetime('now'))",
        (fid, user_id, task_id, name, MIME[ext], len(data),
         base64.b64encode(data).decode()))
    c.commit(); c.close()
    return {"id": fid, "name": name, "size": len(data), "mime": MIME.get(ext, "text/plain"),
            "kind": kind_of(name), "download_url": f"/files/{fid}/download"}


def get_file(user_id, fid):
    c = _db()
    row = c.execute(
        "SELECT id,name,mime,size,data_b64 FROM generated_files WHERE id=? AND user_id=?",
        (fid, user_id)).fetchone()
    c.close()
    if not row:
        return None
    return {"id": row[0], "name": row[1], "mime": row[2], "size": row[3],
            "data": base64.b64decode(row[4])}


def make_zip(files):
    """files: [(name, bytes)] -> zip bytes. Names de-duplicated."""
    buf = io.BytesIO()
    used = set()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files:
            n = safe_path(name)
            base, dot, ext = n.rpartition(".")
            k = 2
            while n in used:
                n = f"{base}-{k}.{ext}"; k += 1
            used.add(n)
            z.writestr(n, data)
    return buf.getvalue()


# --- office generators (stdlib only) -------------------------------------
def _paras(content):
    lines = [l.rstrip() for l in str(content or "").splitlines()]
    out, cur = [], []
    for l in lines:
        if l.strip():
            cur.append(l.strip())
        elif cur:
            out.append(" ".join(cur)); cur = []
    if cur:
        out.append(" ".join(cur))
    return out or [""]


def make_docx(title, content):
    body = []
    if title:
        body.append(f'<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr>'
                    f'<w:r><w:t xml:space="preserve">{_xesc(title)}</w:t></w:r></w:p>')
    for p in _paras(content):
        style = ""
        text = p
        m = re.match(r"^(#{1,3})\s+(.*)$", p)
        if m:
            style = f'<w:pPr><w:pStyle w:val="Heading{len(m.group(1))}"/></w:pPr>'
            text = m.group(2)
        body.append(f"<w:p>{style}<w:r><w:t xml:space=\"preserve\">{_xesc(text)}</w:t></w:r></w:p>")
    document = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(body)}</w:body></w:document>")
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/>'
        '<w:rPr><w:b/><w:sz w:val="44"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/>'
        '<w:rPr><w:b/><w:sz w:val="32"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/>'
        '<w:rPr><w:b/><w:sz w:val="28"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/>'
        '<w:rPr><w:b/><w:sz w:val="24"/></w:rPr></w:style></w:styles>')
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
    doc_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", document)
        z.writestr("word/styles.xml", styles)
        z.writestr("word/_rels/document.xml.rels", doc_rels)
    return buf.getvalue()


def _rows_from(content, rows=None):
    if isinstance(rows, list) and rows:
        return [[str(c) for c in r] if isinstance(r, (list, tuple)) else [str(r)]
                for r in rows]
    text = str(content or "").strip()
    if not text:
        return [[""]]
    try:
        return [r for r in csv.reader(io.StringIO(text)) if r]
    except Exception:
        return [[l] for l in text.splitlines()]


def make_xlsx(title, content, rows=None):
    data = _rows_from(content, rows)
    if title and data and data[0] != [title]:
        pass  # title becomes sheet name instead of a row
    sheet = re.sub(r"[\[\]:*?/\\]", " ", str(title or "Sheet1"))[:31] or "Sheet1"
    def col(n):
        s = ""
        n += 1
        while n:
            n, r = divmod(n - 1, 26)
            s = chr(65 + r) + s
        return s
    xml_rows = []
    for ri, row in enumerate(data, 1):
        cells = []
        for ci, val in enumerate(row):
            ref = f"{col(ci)}{ri}"
            try:
                num = float(str(val).replace(",", ""))
                cells.append(f'<c r="{ref}"><v>{num:g}</v></c>')
            except (TypeError, ValueError):
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{_xesc(str(val))}</t></is></c>')
        xml_rows.append(f'<row r="{ri}">{"".join(cells)}</row>')
    sheet_xml = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(xml_rows)}</sheetData></worksheet>")
    workbook = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{_xesc(sheet)}" sheetId="1" r:id="rId1"/></sheets></workbook>')
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
    wb_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        z.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


def make_pptx(title, content):
    # Slides split on --- or ## headings; first line of a block = title.
    blocks = re.split(r"\n\s*---+\s*\n|\n(?=#{1,2}\s)", str(content or "").strip())
    slides = []
    if title:
        slides.append((title, []))
    for b in blocks:
        lines = [re.sub(r"^#{1,2}\s+", "", l).strip() for l in b.splitlines() if l.strip()]
        if lines:
            slides.append((lines[0], lines[1:]))
    if not slides:
        slides = [(title or "Presentation", [])]
    slides = slides[:40]

    def slide_xml(t, bullets):
        def txbox(x, y, cx, cy, paras, sz, bold=False):
            ps = "".join(
                f'<a:p><a:r><a:rPr lang="en" sz="{sz}"{" b=\"1\"" if bold else ""}/>'
                f'<a:t>{_xesc(p)}</a:t></a:r></a:p>' for p in paras)
            return (f'<p:sp><p:spPr><a:xfrm><a:off x="{x}" y="{y}"/>'
                    f'<a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
                    '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>'
                    f'<p:txBody><a:bodyPr wrap="square"/><a:lstStyle/>{ps}</p:txBody></p:sp>')
        shapes = txbox(685800, 457200, 7772400, 1143000, [t], 3200, True)
        if bullets:
            shapes += txbox(685800, 1828800, 7772400, 4114800,
                            ["• " + b for b in bullets[:12]], 2000)
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
            'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            f'<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            f'<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/>'
            f'<a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>{shapes}</p:spTree></p:cSld></p:sld>')

    n = len(slides)
    sld_ids = "".join(f'<p:sldId id="{256+i}" r:id="rId{i+2}"/>' for i in range(n))
    pres = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
        f'<p:sldIdLst>{sld_ids}</p:sldIdLst>'
        '<p:sldSz cx="9144000" cy="6858000"/></p:presentation>')
    pres_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(f'<Relationship Id="rId{i+2}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide{i+1}.xml"/>' for i in range(n))
        + '</Relationships>')
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
        + "".join(f'<Override PartName="/ppt/slides/slide{i+1}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>' for i in range(n))
        + '</Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("ppt/presentation.xml", pres)
        z.writestr("ppt/_rels/presentation.xml.rels", pres_rels)
        for i, (t, bullets) in enumerate(slides):
            z.writestr(f"ppt/slides/slide{i+1}.xml", slide_xml(t, bullets))
    return buf.getvalue()


def make_pdf(title, content):
    lines = []
    if title:
        lines.append((title, 18))
        lines.append(("", 12))
    for p in _paras(content):
        text = re.sub(r"^#{1,3}\s+", "", p)
        size = 15 if p.startswith("#") else 12
        # wrap ~88 chars at 12pt
        words, cur = text.split(), ""
        for w in words:
            if len(cur) + len(w) + 1 > 88:
                lines.append((cur, size)); cur = w
            else:
                cur = (cur + " " + w).strip()
        lines.append((cur, size))
        lines.append(("", 12))
    pages, cur = [], []
    y = 800
    for text, size in lines:
        step = size + 7
        if y - step < 60:
            pages.append(cur); cur = []; y = 800
        cur.append((text, size, y)); y -= step
    pages.append(cur)

    def esc(s):
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") \
                .encode("latin-1", "replace").decode("latin-1")
    objs = []
    def add(body):
        objs.append(body if isinstance(body, bytes) else body.encode("latin-1", "replace"))
        return len(objs)
    font_id = 3 + 2 * len(pages)
    page_ids = [3 + 2 * i for i in range(len(pages))]
    kids = " ".join(f"{i} 0 R" for i in page_ids)
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    for i, page in enumerate(pages):
        content_id = page_ids[i] + 1
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                    f"/Contents {content_id} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> >>".encode())
        stream = []
        for text, size, yy in page:
            if text:
                stream.append(f"BT /F1 {size} Tf 56 {yy} Td ({esc(text)}) Tj ET")
        data = "\n".join(stream).encode("latin-1", "replace")
        objs.append(b"<< /Length " + str(len(data)).encode() + b" >>\nstream\n" + data + b"\nendstream")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\n"
            f"startxref\n{xref}\n%%EOF").encode()
    return bytes(out)


def build_document(name, title, content, rows=None):
    """Return bytes for a document file by extension."""
    ext = ext_of(name)
    if ext == "docx":
        return make_docx(title, content)
    if ext == "xlsx":
        return make_xlsx(title, content, rows)
    if ext == "pptx":
        return make_pptx(title, content)
    if ext == "pdf":
        return make_pdf(title, content)
    if ext == "csv":
        buf = io.StringIO()
        csv.writer(buf).writerows(_rows_from(content, rows))
        return buf.getvalue().encode()
    text = str(content or "")
    if title and ext in ("md", "txt", "html", "htm"):
        text = (f"# {title}\n\n{text}" if ext == "md" else
                f"{title}\n\n{text}" if ext == "txt" else text)
    return text.encode()

# --- project templates + validation (v0.7.23) -----------------------------
# The agent once shipped a "Next.js app" zip with only index.js/globals.css/
# package.json at root - it could not run. Paths are now preserved and every
# project is validated (and auto-completed from templates) before zipping.

def safe_path(name, default="file.txt"):
    """Like safe_filename but keeps safe relative directories (app/page.js).
    Rejects traversal; dotfiles like .gitignore allowed."""
    parts = []
    for seg in str(name or "").replace("\\", "/").split("/"):
        seg = seg.strip()
        if seg in ("", ".", ".."):
            continue
        if seg.startswith(".") and len(seg) > 1 and "." not in seg[1:]:
            seg = "." + re.sub(r"[^A-Za-z0-9_-]+", "-", seg[1:]).strip("-")
            if len(seg) > 1:
                parts.append(seg)
            continue
        seg = re.sub(r"[^A-Za-z0-9._ -]+", "-", seg).strip(" -")
        if seg:
            parts.append(seg)
    if not parts:
        return default
    if "." in parts[-1] and not parts[-1].startswith("."):
        parts[-1] = safe_filename(parts[-1], default)
    return "/".join(parts[:6])

_TW_FIX = re.compile(r"(?<![\w-])(text|bg|border|ring|from|via|to|fill|stroke)-(\d{2,3})(?![\w/-])")
def fix_tailwind_classes(text):
    """text-600 is not a Tailwind class; text-gray-600 is."""
    return _TW_FIX.sub(lambda m: f"{m.group(1)}-gray-{m.group(2)}", text)

_NEXT_PKG = {
    "name": "avin-nextjs-app", "version": "1.0.0", "private": True,
    "scripts": {"dev": "next dev", "build": "next build", "start": "next start"},
    "dependencies": {"next": "^15.1.0", "react": "^19.0.0", "react-dom": "^19.0.0"},
    "devDependencies": {"tailwindcss": "^3.4.17", "postcss": "^8.4.49",
                        "autoprefixer": "^10.4.20"},
}
_VITE_PKG = {
    "name": "avin-react-app", "version": "1.0.0", "private": True, "type": "module",
    "scripts": {"dev": "vite", "build": "vite build", "preview": "vite preview"},
    "dependencies": {"react": "^19.0.0", "react-dom": "^19.0.0"},
    "devDependencies": {"@vitejs/plugin-react": "^4.3.4", "vite": "^6.0.0",
                        "tailwindcss": "^3.4.17", "postcss": "^8.4.49",
                        "autoprefixer": "^10.4.20"},
}

def _pkg_json(base, existing=None):
    import json as _json
    pkg = dict(base)
    if existing:
        try:
            old = _json.loads(existing)
            if isinstance(old, dict):
                pkg.update({k: v for k, v in old.items()
                            if k not in ("scripts", "dependencies", "devDependencies")})
                for k in ("scripts", "dependencies", "devDependencies"):
                    merged = dict(base[k]); merged.update(old.get(k) or {})
                    # template versions win for framework deps (modern, runnable)
                    for dep in base[k]:
                        if dep in ("next", "react", "react-dom", "vite",
                                   "@vitejs/plugin-react", "tailwindcss"):
                            merged[dep] = base[k][dep]
                    pkg[k] = merged
        except Exception:
            pass
    return _json.dumps(pkg, indent=2) + "\n"

_TAILWIND_CFG = """/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./app/**/*.{js,jsx}", "./src/**/*.{js,jsx}", "./index.html"],
  theme: { extend: {} },
  plugins: [],
};
"""
_POSTCSS_CFG = """module.exports = {
  plugins: { tailwindcss: {}, autoprefixer: {} },
};
"""
_GLOBALS_CSS = """@tailwind base;
@tailwind components;
@tailwind utilities;

body { font-family: system-ui, -apple-system, sans-serif; }
"""
_GITIGNORE = "node_modules/\n.next/\ndist/\n.env*.local\n"
_NEXT_LAYOUT = """import "./globals.css";

export const metadata = { title: "Avin App", description: "Built with Avin" };

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
"""
_NEXT_PAGE = """export default function Home() {
  return (
    <main className="min-h-screen grid place-items-center bg-gray-50 p-6">
      <div className="text-center">
        <h1 className="text-4xl font-bold text-gray-900">Hello from Avin</h1>
        <p className="mt-3 text-gray-600">Your Next.js app is running.</p>
      </div>
    </main>
  );
}
"""
_VITE_CFG = """import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({ plugins: [react()] });
"""
_VITE_INDEX = """<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Avin App</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.jsx"></script>
  </body>
</html>
"""
_VITE_MAIN = """import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import "./index.css";

createRoot(document.getElementById("root")).render(
  <React.StrictMode><App /></React.StrictMode>
);
"""
_VITE_APP = """export default function App() {
  return (
    <main className="min-h-screen grid place-items-center bg-gray-50 p-6">
      <div className="text-center">
        <h1 className="text-4xl font-bold text-gray-900">Hello from Avin</h1>
        <p className="mt-3 text-gray-600">Your React app is running.</p>
      </div>
    </main>
  );
}
"""

def detect_project(files, prompt=""):
    """files: {path: bytes}. Returns 'nextjs'|'vite'|'website'|None."""
    p = str(prompt or "").lower()
    pkg = files.get("package.json", b"").decode("utf-8", "ignore").lower()
    if "next" in pkg or re.search(r"next\.?js", p):
        return "nextjs"
    if "vite" in pkg or re.search(r"\bvite\b", p) or (
            re.search(r"\breact\b", p) and "package.json" in files):
        return "vite"
    if any(n.endswith((".html", ".htm")) for n in files) or \
            re.search(r"website|web ?page|landing page|html", p):
        return "website"
    return None

def validate_project(files, prompt=""):
    """Return (kind, fixed_files, notes). fixed_files is the complete,
    runnable file set: missing scaffold added, misplaced root files
    relocated, invalid Tailwind classes corrected, package.json modernised.
    Non-project file sets pass through unchanged."""
    kind = detect_project(files, prompt)
    out = dict(files)
    notes = []
    if not kind:
        return None, out, notes
    def text(name):
        return out.get(name, b"").decode("utf-8", "ignore")
    def put(name, content, why):
        if name not in out:
            out[name] = content.encode() if isinstance(content, str) else content
            notes.append(f"added {name} ({why})")
    # fix invalid tailwind classes everywhere
    for name in list(out):
        if name.endswith((".js", ".jsx", ".tsx", ".html")):
            t = text(name); fixed = fix_tailwind_classes(t)
            if fixed != t:
                out[name] = fixed.encode(); notes.append(f"fixed Tailwind classes in {name}")
    if kind == "nextjs":
        # relocate misplaced root files into app/
        for root_name, dest in (("index.js", "app/page.js"), ("index.jsx", "app/page.js"),
                                ("page.js", "app/page.js"), ("globals.css", "app/globals.css"),
                                ("layout.js", "app/layout.js")):
            if root_name in out and dest not in out:
                out[dest] = out.pop(root_name); notes.append(f"moved {root_name} -> {dest}")
            elif root_name in out:
                del out[root_name]; notes.append(f"removed duplicate root {root_name}")
        css = text("app/globals.css")
        if "@tailwind" not in css:
            out["app/globals.css"] = (_GLOBALS_CSS + "\n" + css).encode()
            notes.append("added Tailwind directives to app/globals.css")
        put("app/page.js", _NEXT_PAGE, "Next.js needs app/page.js")
        put("app/layout.js", _NEXT_LAYOUT, "Next.js needs app/layout.js")
        put("tailwind.config.js", _TAILWIND_CFG, "Tailwind config")
        put("postcss.config.js", _POSTCSS_CFG, "PostCSS config")
        put("next.config.mjs", "/** @type {import('next').NextConfig} */\nexport default {};\n",
            "Next.js config")
        put("jsconfig.json", '{\n  "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"] } }\n}\n',
            "path aliases")
        new_pkg = _pkg_json(_NEXT_PKG, text("package.json") or None)
        if text("package.json") != new_pkg:
            out["package.json"] = new_pkg.encode(); notes.append("modernised package.json")
        put(".gitignore", _GITIGNORE, "gitignore")
        put("README.md", "# Next.js App\n\n```bash\nnpm install\nnpm run dev\n```\n\nOpen http://localhost:3000\n",
            "run instructions")
    elif kind == "vite":
        for root_name, dest in (("App.jsx", "src/App.jsx"), ("App.js", "src/App.jsx"),
                                ("main.jsx", "src/main.jsx"), ("index.css", "src/index.css")):
            if root_name in out and dest not in out:
                out[dest] = out.pop(root_name); notes.append(f"moved {root_name} -> {dest}")
        css = text("src/index.css")
        if "@tailwind" not in css:
            out["src/index.css"] = (_GLOBALS_CSS + "\n" + css).encode()
            notes.append("added Tailwind directives to src/index.css")
        put("index.html", _VITE_INDEX, "Vite entry HTML")
        if "/src/main.jsx" not in text("index.html"):
            out["index.html"] = _VITE_INDEX.encode(); notes.append("fixed index.html entry script")
        put("src/main.jsx", _VITE_MAIN, "React entry")
        put("src/App.jsx", _VITE_APP, "root component")
        put("vite.config.js", _VITE_CFG, "Vite config")
        put("tailwind.config.js", _TAILWIND_CFG, "Tailwind config")
        put("postcss.config.js", _POSTCSS_CFG, "PostCSS config")
        new_pkg = _pkg_json(_VITE_PKG, text("package.json") or None)
        if text("package.json") != new_pkg:
            out["package.json"] = new_pkg.encode(); notes.append("modernised package.json")
        put(".gitignore", _GITIGNORE, "gitignore")
        put("README.md", "# React + Vite App\n\n```bash\nnpm install\nnpm run dev\n```\n",
            "run instructions")
    elif kind == "website":
        if "index.html" not in out:
            html = [n for n in out if n.endswith(".html")]
            if html:
                out["index.html"] = out.pop(html[0]); notes.append(f"renamed {html[0]} -> index.html")
            else:
                put("index.html", "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n<title>Avin Website</title>\n<link rel=\"stylesheet\" href=\"style.css\">\n</head>\n<body>\n<h1>Hello from Avin</h1>\n<script src=\"script.js\"></script>\n</body>\n</html>\n",
                    "website entry")
        html = text("index.html")
        for ref in re.findall(r'(?:href|src)="([^"#]+)"', html):
            if ref.startswith(("http://", "https://", "//", "data:", "mailto:")):
                continue
            ref_path = safe_path(ref)
            if ref_path not in out and ext_of(ref_path) in ("css", "js"):
                put(ref_path, "/* created by Avin */\n" if ref_path.endswith(".css")
                    else "// created by Avin\n", "referenced by index.html")
    return kind, out, notes
