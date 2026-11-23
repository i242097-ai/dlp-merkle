# Merkle-Tree Hash-Based DLP Gateway
CS-3002 Information Security Term Project

## What it does
Detects and blocks exfiltration of proprietary source code using
Merkle tree (SHA-256) fingerprints, with exact and partial match detection.
Only hashes of the protected files are stored in the blacklist, never the
original source code.

## Features
- Merkle tree fingerprinting (SHA-256, with 0x00/0x01 domain separation)
- Two chunking modes: line-level and fixed 4KB block-level
- Exact match (same Merkle root) and partial match (60%+ blocks match)
- Local file gateway (watcher.py) that monitors a staging folder and
  moves blocked files to quarantine
- Web UI with guided walkthrough, blacklist manager and audit log
- Attack simulation script (attacks.py) with documented mitigations

## Run locally
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m flask --app app run
python watcher.py ./staging

## Live Demo
https://PASTE-YOUR-RENDER-LINK-HERE.onrender.com

## Repository
https://github.com/PASTE-YOUR-GITHUB-USERNAME/dlp-merkle

## Documentation
Technical report: docs/report.pdf

## Team
- Esha
- Fatima
- Saira
