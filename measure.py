import time, json, random
import merkle as m

random.seed(1)

def make_code(n, tag="a"):
    return "\n".join(
        "    value_%d = compute_%s_%d(x, %d)  # step %d" % (i, tag, i, random.randint(1000, 99999), i)
        for i in range(n)).encode()

print("TEST 1: scan time and storage vs file size")
print("%7s %8s | %-6s %7s %9s %10s" % ("lines", "size KB", "mode", "leaves", "time ms", "stored KB"))
for n in (50, 500, 5000, 30000):
    data = make_code(n)
    for mode in ("line", "block"):
        t = time.perf_counter()
        for _ in range(5):
            lv = m.leaves(data, mode)
            m.build(lv)
        ms = (time.perf_counter() - t) / 5 * 1000
        kb = len(json.dumps([x.hex() for x in lv])) / 1024
        print("%7d %8.1f | %-6s %7d %9.2f %10.1f" % (n, len(data) / 1024, mode, len(lv), ms, kb))

print("\nTEST 2: threshold trade-off (line mode, 100-line secret file)")
orig = make_code(100).splitlines()
bl = {x.hex() for x in m.leaves(b"\n".join(orig), "line")}

def score(data):
    have = {x.hex() for x in m.leaves(data, "line")}
    return sum(1 for x in bl if x in have) / len(bl)

def verdict(s, th):
    return "BLOCK" if s >= th else "ALLOW"

print("%-34s %6s | %-6s %-6s %-6s" % ("File", "score", "T=0.3", "T=0.6", "T=0.8"))
rows = []
for pct in (0, 10, 20, 30, 40, 50, 60, 70, 80):
    edited = [("changed line %d xyz" % i).encode() if i < pct else l for i, l in enumerate(orig)]
    rows.append(("Leak with %d%% lines changed" % pct, score(b"\n".join(edited))))
shared = orig[:35] + make_code(65, "other").splitlines()
rows.append(("Normal file sharing 35% lines", score(b"\n".join(shared))))
rows.append(("Completely unrelated file", score(make_code(100, "zzz"))))
for name, s in rows:
    print("%-34s %6.2f | %-6s %-6s %-6s" % (name, s, verdict(s, .3), verdict(s, .6), verdict(s, .8)))
