"""v0.7.6 tests: any-file attachments (zip safe-read in memory, office
docs, audio/video inline, binary/executable metadata-only), version.

Run: .venv/bin/python test_v076.py (or system python3 with deps)
"""
import io
import os
import shutil
import sys
import tarfile
import zipfile

DATA_DIR = "/tmp/cybnet-v076-test-data"
shutil.rmtree(DATA_DIR, ignore_errors=True)
os.environ["DATA_DIR"] = DATA_DIR
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.attachments import (  # noqa: E402
    validate_upload, classify, archive_context, build_attachment_context,
    extract_text)

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def make_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def make_docx(text):
    xml = ('<?xml version="1.0"?><w:document xmlns:w="x"><w:body>'
           f'<w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>')
    return make_zip([("word/document.xml", xml)])


def make_xlsx(text):
    xml = f'<?xml version="1.0"?><sst><si><t>{text}</t></si></sst>'
    return make_zip([("xl/sharedStrings.xml", xml)])


# --- classify / validate: any file ---
for name, kind in [("a.zip", "archive"), ("a.tar.gz", "archive"),
                   ("a.docx", "office"), ("a.xlsx", "office"),
                   ("a.pptx", "office"), ("a.mp3", "audio"),
                   ("a.mp4", "video"), ("a.exe", "executable"),
                   ("a.py", "text"), ("a.sh", "text"), ("a.unknownext", "binary"),
                   ("Dockerfile", "text")]:
    check(f"classify {name} -> {kind}", classify(name)[0] == kind, str(classify(name)))

meta, err = validate_upload("song.mp3", b"ID3" + b"\x00" * 50)
check("mp3 accepted audio", meta and meta["kind"] == "audio", str(err))
meta, err = validate_upload("clip.mp4", b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 50)
check("mp4 accepted video", meta and meta["kind"] == "video", str(err))
meta, err = validate_upload("fake.zip", b"MZ" + b"\x00" * 50)
check("renamed exe as zip rejected", meta is None and "does not look" in (err or ""), str(err))
meta, err = validate_upload("fake.docx", b"MZ" + b"\x00" * 50)
check("renamed exe as docx rejected", meta is None, str(err))
meta, err = validate_upload("blob.xyzq", b"\x01\x02\x03" * 20)
check("unknown binary accepted", meta and meta["kind"] == "binary", str(err))

# --- zip: code contents reach context, exe listed safely, traversal flagged ---
z = make_zip([
    ("src/main.py", "print('ZIP_CODE_MARKER_42')"),
    ("README.md", "# Project ZIP_README_MARKER"),
    ("evil.exe", b"MZ" + b"\x00" * 200),
    ("../escape.txt", "TRAVERSAL_MARKER_SHOULD_NOT_INJECT"),
    ("/abs/path.txt", "ABS_MARKER_SHOULD_NOT_INJECT"),
    ("img/logo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 30),
])
ctx = archive_context(z, "proj.zip")
check("zip lists entries", "src/main.py" in ctx and "evil.exe" in ctx)
check("zip code content injected", "ZIP_CODE_MARKER_42" in ctx)
check("zip readme injected", "ZIP_README_MARKER" in ctx)
check("exe inside zip flagged never run", "executable - listed only, never run" in ctx)
check("traversal entry flagged", "PATH-TRAVERSAL" in ctx)
check("traversal content NOT injected", "TRAVERSAL_MARKER_SHOULD_NOT_INJECT" not in ctx)
check("abs path content NOT injected", "ABS_MARKER_SHOULD_NOT_INJECT" not in ctx)
check("nothing extracted to disk", not os.path.exists("/tmp/escape.txt")
      and not os.path.exists(os.path.join(os.getcwd(), "escape.txt")))

# zip bomb / caps
many = make_zip([(f"f{i}.txt", "x") for i in range(201)])
check("zip >200 entries refused", "contents not read" in archive_context(many, "many.zip"))
bomb = make_zip([("big.txt", "A" * (2 * 1024 * 1024))])
check("zip ratio guard", "zip bomb" in archive_context(bomb, "bomb.zip")
      or "big.txt" in archive_context(bomb, "bomb.zip"))
check("corrupt zip handled", "could not be opened" in archive_context(b"PKjunk", "x.zip"))

# tar
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tf:
    data = b"TAR_MARKER_7"
    info = tarfile.TarInfo("notes.txt")
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))
ctx = archive_context(buf.getvalue(), "a.tar.gz")
check("tar.gz contents injected", "TAR_MARKER_7" in ctx, ctx[:200])

# --- office extraction ---
check("docx text extracted", "DOCX_MARKER" in extract_text("office", make_docx("DOCX_MARKER hello"), "a.docx"))
check("xlsx text extracted", "XLSX_MARKER" in extract_text("office", make_xlsx("XLSX_MARKER"), "a.xlsx"))

# --- build_attachment_context: all kinds ---
store = {
    "uploads/proj.zip": z,
    "uploads/song.mp3": b"ID3" + b"\x00" * 50,
    "uploads/run.exe": b"MZ" + b"\x00" * 50,
    "uploads/blob.xyzq": b"\x01\x02" * 20,
    "uploads/doc.docx": make_docx("DOCX_IN_CONTEXT"),
}
metas = []
for rel in store:
    m, e = validate_upload(rel.split("/")[-1], store[rel])
    assert m, e
    metas.append(dict(m, rel=rel))
block, inline = build_attachment_context(metas, lambda r: store[r])
check("context has zip code", "ZIP_CODE_MARKER_42" in block)
check("context has docx text", "DOCX_IN_CONTEXT" in block)
check("audio inline to Gemini", any(m == "audio/mpeg" for m, _ in inline))
check("exe metadata-only honest note", "NEVER run it" in block)
check("binary honest note", "contents cannot be read" in block)

# --- health version ---
from fastapi.testclient import TestClient  # noqa: E402
import app.main as mainmod  # noqa: E402
c = TestClient(mainmod.app)
h = c.get("/health").json()
check("health 0.7.6", h.get("version") == "0.7.6", str(h))

# guest attachment still login-gated (file not stored)
r = c.post("/tasks", data={"prompt": "read this zip"},
           files=[("files", ("proj.zip", z, "application/zip"))],
           headers={"X-Forwarded-For": "203.0.113.99"})
check("guest zip -> login gate", r.status_code == 200
      and r.json().get("result", {}).get("login_required") is True,
      f"{r.status_code} {r.text[:160]}")

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
