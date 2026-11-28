# Merkle-Tree Hash-Based DLP Gateway

## What it does
Detects and blocks exfiltration of proprietary source code using
Merkle tree (SHA-256) fingerprints, with exact and partial match detection.
Only hashes of the protected files are stored in the blacklist, never the
original source code.

## Features
- Merkle tree fingerprinting (SHA-256, with 0x00/0x01 domain separation)
- Two chunking modes: line-level and fixed 4KB block-level
- Exact match (same Merkle root) and partial match (60%+ of the leaf hashes match)
- Recursive inspection: Base64 text and ZIP archives (stored or DEFLATE) are decoded and every layer is scanned
- Local file gateway (watcher.py) that monitors a staging folder and
  moves blocked files to quarantine
- Web UI with guided walkthrough, blacklist manager and audit log
- Audit log of every decision (BLOCK and ALLOW)
- Attack simulation script (attacks.py) with documented mitigations
- Measurement script (measure.py) for the security vs. usability trade-offs

## How it works
1. An admin adds a secret file to the blacklist. The server stores only the Merkle root and leaf hashes.
2. A file placed in the staging folder is sent by `watcher.py` to `POST /api/scan` over HTTPS.
3. The gateway decodes Base64 and unpacks ZIP layers, chunks each layer, and builds the Merkle tree
   (leaf = `SHA-256(0x00 + chunk)`, node = `SHA-256(0x01 + left + right)`).
4. The result is compared with the blacklist. Exact or partial match means BLOCK (file quarantined),
   otherwise ALLOW. Both decisions are written to the audit log.

## Run locally
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
export ADMIN_TOKEN="choose-a-strong-token"
python -m flask --app app run
```

Open http://localhost:5000, enter the admin token and add a secret file to the blacklist.
Then, in a second terminal, start the file gateway:

```bash
python watcher.py ./staging
```

Files copied into `./staging` are scanned automatically. You can also upload files in the
**Outbound Gateway** card of the web page.

## API
| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/blacklist` | Add a file to the blacklist (requires `X-Admin-Token` header) |
| POST | `/api/scan` | Scan a file, returns BLOCK or ALLOW with the matches |
| GET | `/api/audit` | Audit log |

## Security evaluation
Run the simulated attacks (the blacklist must contain `secret.py`):
```bash
python attacks.py
```

| # | Attack | Before patch | After patch |
|---|---|---|---|
| 1 | Rename only | BLOCK | BLOCK |
| 2 | Comment + whitespace | BLOCK | BLOCK |
| 3 | Remove 20% of lines | BLOCK | BLOCK |
| 4 | Base64 encode | ALLOW | BLOCK |
| 5 | ZIP (DEFLATE) | ALLOW | BLOCK |
| 6 | Unrelated file | ALLOW | ALLOW |

Limits against denial of service and zip bombs: maximum 3 nested layers, 20 files per ZIP, 20 MB total unpacked size.

Known limitations: password-protected archives, encryption, other encodings (hex, XOR) and more than
3 layers of nesting can still bypass detection.

## Security vs. usability
```bash
python measure.py
```
For a 1.6 MB file, line mode takes about 223 ms and stores about 1992 KB of hashes, while block mode takes
about 9 ms and stores about 28 KB. The partial-match threshold is 0.6: 0.3 blocks normal files that share
35% of their lines, and 0.8 misses leaks with more than 20% of lines changed.

## Live Demo
https://eshaaslamm.pythonanywhere.com

## Repository
https://github.com/i242097-ai/dlp-merkle

## Documentation
Technical report: [info_report.pdf](info_report.pdf)

## Team
- Esha Aslam
- Fatima Azhar
- Saira Irfan
