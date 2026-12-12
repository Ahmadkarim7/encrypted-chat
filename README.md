# Encrypted Chat — Cryptography Final Project

Due December 14, 2026. Three-person starter repository. **Crypto is not implemented yet; the original client sends plaintext. Do not use it for private messages.**

Read PROJECT_DESCRIPTION.md (professor), TASKS.md (three assignments), PROTOCOL.md (proposed shared design). STARTER_README.md documents the original networking code. Update this README when secure integration works.

## Setup
```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
```

## Run the original networking demo locally (not secure)
Terminal 1: `python3 relay_server.py --host 127.0.0.1`
Terminals 2 and 3: `python3 client.py 127.0.0.1 5000`
Register distinct team-prefixed usernames using REGISTER, then LIST. Only use dummy text until encryption is implemented.

## Planned secure commands (not implemented)
REGISTER teamX-alice / REGISTER teamX-bob; `/secure teamX-bob`; `MSG teamX-bob hello`; `/close teamX-bob`; QUIT.

## Testing after implementation
Professor relay: 167.172.239.107, ports 5000 normal, 5001 relay view, 5002 tamper after five messages per sender/recipient, 5003 replay after five. Both clients must use the same port. Local alternatives are in STARTER_README.md. Capture screenshots without secrets. Never test against other teams; use only your own test users.

## Workflow
Assign the three rows in progress.csv. Create branches in TASKS.md, review protocol, implement assigned files, test, merge in dependency order and verify together. Paper authors write their own sections under paper/. Complete AI_USAGE.md. Do not commit keys/ or .venv/.
