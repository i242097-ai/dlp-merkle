import hashlib, re
BLOCK = 4096

def h_leaf(b):  return hashlib.sha256(b"\x00" + b).digest()          # domain separation
def h_node(l, r): return hashlib.sha256(b"\x01" + l + r).digest()    # (second-preimage attack se bachav)

def chunk(data, mode="line"):
    if mode == "block":                       # fixed 4KB blocks
        return [data[i:i+BLOCK] for i in range(0, len(data), BLOCK)]
    lines = [re.sub(rb"\s+", b" ", l).strip() for l in data.splitlines()]
    return [l for l in lines if len(l) >= 8]  # whitespace normalize, trivial lines (e.g. "}") ignore

def leaves(data, mode): return [h_leaf(c) for c in chunk(data, mode)]

def build(lv):
    levels = [lv]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        if len(cur) % 2: cur = cur + [cur[-1]]
        levels.append([h_node(cur[i], cur[i+1]) for i in range(0, len(cur), 2)])
    return levels                              # levels[-1][0] = Merkle root

def proof(levels, idx):                        # inclusion proof for one block
    p = []
    for lvl in levels[:-1]:
        if len(lvl) % 2: lvl = lvl + [lvl[-1]]
        sib = idx ^ 1
        p.append((lvl[sib].hex(), "L" if sib < idx else "R"))
        idx //= 2
    return p

def verify(leaf, p, root):
    cur = leaf
    for s, side in p:
        s = bytes.fromhex(s)
        cur = h_node(s, cur) if side == "L" else h_node(cur, s)
    return cur == root
