import requests, base64, zipfile, io

API = "http://localhost:5000/api/scan"
orig = open("secret.py", "rb").read()

def make_zip(data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("x.py", data)
    return buf.getvalue()

lines = orig.splitlines()
tests = {
    "1 Rename only":            ("renamed.txt", orig),
    "2 Comment + whitespace":   ("a.py", b"# harmless\n" + orig.replace(b"    ", b"\t")),
    "3 Remove 20% lines":       ("b.py", b"\n".join(lines[:-max(1, len(lines)//5)])),
    "4 Base64 encode":          ("c.txt", base64.b64encode(orig)),
    "5 Zip archive":            ("d.zip", make_zip(orig)),
    "6 Unrelated file":         ("e.py", b"print('hello world, harmless file')\n"),
}
for name, (fn, data) in tests.items():
    r = requests.post(API, files={"file": (fn, data)}).json()
    print(f"{name:26} -> {r['verdict']}  {r['matches']}")
