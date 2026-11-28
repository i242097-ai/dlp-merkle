import os, json, sqlite3, time, hmac, io, re, base64, zipfile
from flask import Flask, request, jsonify, render_template
import merkle as m

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024          # 5MB limit (DoS mitigation)
ADMIN = os.environ.get("ADMIN_TOKEN", "change-me")
THRESH = float(os.environ.get("THRESHOLD", "0.6"))

def db():
    c = sqlite3.connect("dlp.db"); c.row_factory = sqlite3.Row
    c.executescript("""CREATE TABLE IF NOT EXISTS bl(id INTEGER PRIMARY KEY, name TEXT, mode TEXT, root TEXT, leaves TEXT);
                       CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, fname TEXT, verdict TEXT, detail TEXT);""")
    return c

def scan_one(data):
    con, hits = db(), []
    for mode in ("line", "block"):
        lv = m.leaves(data, mode)
        if not lv: continue
        root = m.build(lv)[-1][0].hex()
        have = {x.hex() for x in lv}
        for row in con.execute("SELECT * FROM bl WHERE mode=?", (mode,)):
            if hmac.compare_digest(row["root"], root):
                hits.append(dict(file=row["name"], mode=mode, score=1.0, type="exact")); continue
            bl = json.loads(row["leaves"])
            score = sum(1 for x in bl if x in have) / len(bl) if bl else 0
            if score >= THRESH:
                hits.append(dict(file=row["name"], mode=mode, score=round(score, 2), type="partial"))
    return hits

MAX_DEPTH = 3                       # decode/unzip at most 3 layers (stops zip bombs)
MAX_UNZIPPED = 20 * 1024 * 1024     # total unzipped size limit (20MB)

def expand(data, depth=0):
    """Return the file plus any hidden content: Base64-decoded text and zip members."""
    out = [data]
    if depth >= MAX_DEPTH:
        return out
    try:                                            # 1) ZIP archive -> scan every file inside
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                total = 0
                for info in z.infolist()[:20]:
                    total += info.file_size
                    if info.is_dir() or total > MAX_UNZIPPED:
                        continue
                    out += expand(z.read(info), depth + 1)
    except Exception:
        pass
    s = re.sub(rb"\s+", b"", data)
    if len(s) >= 40 and re.fullmatch(rb"[A-Za-z0-9+/=]+", s):   # 2) Base64 text -> decode and scan
        try:
            out += expand(base64.b64decode(s, validate=True), depth + 1)
        except Exception:
            pass
    return out

def scan_bytes(data):
    best = {}
    for variant in expand(data):
        for h in scan_one(variant):
            k = (h["file"], h["mode"])
            if k not in best or h["score"] > best[k]["score"]:
                best[k] = h
    return list(best.values())

@app.get("/")
def index(): return render_template("index.html")

@app.post("/api/blacklist")
def add_bl():
    if not hmac.compare_digest(request.headers.get("X-Admin-Token", ""), ADMIN):
        return jsonify(error="unauthorized"), 401
    f = request.files["file"]; data = f.read(); con = db()
    for mode in ("line", "block"):
        lv = m.leaves(data, mode)
        if lv:
            con.execute("INSERT INTO bl(name,mode,root,leaves) VALUES(?,?,?,?)",
                        (f.filename, mode, m.build(lv)[-1][0].hex(), json.dumps([x.hex() for x in lv])))
    con.commit(); return jsonify(ok=True)

@app.post("/api/scan")
def scan():
    f = request.files["file"]; hits = scan_bytes(f.read())
    verdict = "BLOCK" if hits else "ALLOW"
    con = db(); con.execute("INSERT INTO audit(ts,fname,verdict,detail) VALUES(?,?,?,?)",
                            (time.time(), f.filename, verdict, json.dumps(hits))); con.commit()
    return jsonify(verdict=verdict, matches=hits)

@app.get("/api/audit")
def audit():
    rows = db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 50").fetchall()
    return jsonify([dict(r) for r in rows])

@app.get("/api/blacklist")
def list_bl():
    rows = db().execute("SELECT DISTINCT name FROM bl").fetchall()
    return jsonify([r["name"] for r in rows])
