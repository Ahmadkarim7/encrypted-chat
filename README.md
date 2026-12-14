# Encrypted Chat — Cryptography Final Project

**Due date:** December 14, 2026

For our final project, we built a secure chat application in Python. Two users can communicate through a relay server without the server being able to read their private messages. We used the professor's original relay server and added cryptography to the client.

## Table of Contents

- [Installation](#installation)
- [How to Run the Project](#how-to-run-the-project)
- [Available Commands](#available-commands)
- [How Our Security Works](#how-our-security-works)
- [Security Demonstrations](#security-demonstrations)
- [Using the Professor's Server](#using-the-professors-server)
- [Security Limitations](#security-limitations)
- [Project Files](#project-files)

## Installation

Make sure Python 3.10 or newer is installed. Open the project folder in VS Code and run these commands in the terminal:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

To run our unit tests:

```bash
python -m pytest -v
```

All 18 unit tests passed. These tests cover identity keys, the handshake, encryption, decryption and replay protection.

Activate the virtual environment in each new terminal if needed.

## How to Run the Project

Open three terminals in the project folder.

### Step 1 — Start the server (Terminal 1)

```bash
python3 relay_server.py --host 127.0.0.1 --port 5000
```

### Step 2 — Start Alice (Terminal 2)

```bash
python3 client.py 127.0.0.1 5000
```

Register Alice:

```text
REGISTER team3-alice
```

### Step 3 — Start Bob (Terminal 3)

```bash
python3 client.py 127.0.0.1 5000
```

Register Bob:

```text
REGISTER team3-bob
```

### Step 4 — Start a secure session

After both users are registered, enter this in Alice's terminal:

```text
/secure team3-bob
```

Wait until both terminals display `Session established`.

### Step 5 — Send messages

Alice sends:

```text
MSG team3-bob Hello Bob
```

Bob replies:

```text
MSG team3-alice Hello Alice
```

The messages are encrypted before being sent to the server and decrypted by the receiving client.

### Step 6 — Close or restart a session

Alice can close the secure session using:

```text
/close team3-bob
```

After Bob receives the close notification, Alice can start a new session with `/secure team3-bob`.

Enter `QUIT` in each client to disconnect. If port 5000 is already taken, choose another free port and use that same port in all three terminals.

## Available Commands

| Command | What it does |
|---|---|
| `REGISTER username` | Registers a user and loads or creates their identity keys |
| `LIST` | Shows online users |
| `/secure peer` | Starts a secure session with another user |
| `MSG peer message` | Sends an encrypted message after a session is established |
| `/close peer` | Sends an authenticated close message and removes the session |
| `QUIT` | Disconnects from the server and clears session state |

## How Our Security Works

| Technology | Why we use it |
|---|---|
| Ed25519 | Creates long-term identity keys and digital signatures |
| TOFU (Trust On First Use) | Remembers a user's public key and rejects unexpected changes later |
| SHA-256 | Creates public key fingerprints that users can compare through a trusted channel |
| X25519 | Allows two users to create a shared secret using fresh temporary keys |
| HKDF-SHA256 | Derives separate sending and receiving keys from the shared secret |
| AES-256-GCM | Encrypts messages and detects unauthorized changes |
| Sequence numbers | Create unique 96-bit nonces for each directional key and reject replayed or older messages |
| JSON and Base64 | Convert packets and binary data into text that the relay can forward |

We authenticate the packet headers using associated data (AAD). Close messages are also encrypted and authenticated. Base64 is only an encoding method, not encryption.

We generate fresh keys for every secure session. Session secrets are kept in memory, not saved to disk, and session state is discarded when the session closes or the client disconnects. Our client does not send plaintext chat messages when a secure session is missing.

For more details, see [PROTOCOL.md](PROTOCOL.md) and the [paper folder](paper/).

## Security Demonstrations

We use the professor's relay modes to demonstrate our security features. For each test, stop the previous relay, start the new one, reconnect both clients using the same port, register both users and start a secure session.

### 1. Normal secure chat

```bash
python3 relay_server.py --host 127.0.0.1 --port 5000
```

Send messages in both directions to check that Alice and Bob can communicate securely.

### 2. Relay view — ciphertext

```bash
python3 relay_server.py --host 127.0.0.1 --port 5001 --relay-view
```

Send a message and check the `INFO RELAY-VIEW` output. The relay sees an encoded packet containing ciphertext, while Bob can read the original message.

### 3. Tampering detection

```bash
python3 relay_server.py --host 127.0.0.1 --port 5002 --tamper --tamper-after 5
```

After establishing a secure session, send at least four chat messages from Alice, one at a time. Alice's first two packets are part of the handshake, so her fourth chat message normally triggers tampering.

The receiver should reject the modified packet. The relay may damage the packet encoding itself, causing a parsing error instead of an AES-GCM authentication error. Our unit tests separately check ciphertext authentication.

### 4. Replay protection (bonus)

```bash
python3 relay_server.py --host 127.0.0.1 --port 5003 --replay-after 5
```

Send at least four chat messages from Alice after the handshake, one at a time. The relay sends duplicates after the first five packets from that sender to that recipient. Bob should accept a message only once and reject the duplicate.

### 5. Identity key change

This test shows what happens when a previously trusted user gets a different identity key. Use disposable test accounts only.

First, establish trust between Alice and Bob, then disconnect both clients. Back up Bob's original private key from the project folder:

```bash
python3 - <<'PY'
from identity import Identity
p = Identity('team3-bob').key_path
backup = p.with_suffix('.key.bak')
if backup.exists():
    raise FileExistsError('Backup already exists; stop and check it')
p.rename(backup)
PY
```

Do not change Alice's known-peer file. Reconnect both clients with the same usernames. Bob will generate a new identity key. Start a secure session from Alice using `/secure team3-bob`. Alice should reject the changed identity.

After the test, disconnect both clients and restore Bob's original key:

```bash
python3 - <<'PY'
from identity import Identity
p = Identity('team3-bob').key_path
backup = p.with_suffix('.key.bak')
if not backup.is_file():
    raise FileNotFoundError('Original key backup missing')
backup.replace(p)
PY
```

Never ignore a real user's key-change warning without verifying their identity separately.

### 6. Close and restart a secure session

Use a normal relay. In Alice's terminal, send a message, close the session and start a new one:

```text
MSG team3-bob First session
/close team3-bob
/secure team3-bob
```

Wait for the new session confirmation, then send:

```text
MSG team3-bob Second session
```

The two session IDs should be different, and both messages should be received successfully.

Our demonstration screenshots are in the [screenshots folder](screenshots/). The final paper explains the actual results.

## Using the Professor's Server

Our client follows the professor's original relay protocol. Instead of starting a local server, both users can connect to raisinbrain:

```bash
python3 client.py 167.172.239.107 5000
```

| Port | Mode |
|---|---|
| 5000 | Normal chat |
| 5001 | Relay view |
| 5002 | Tampering |
| 5003 | Replay |

Both clients must use the same port. Use only your own team's usernames.

We verified local secure chat, relay view and replay protection. Connection to the professor's remote relay has not yet been verified in the available test results. The assignment also allows local demonstration screenshots.

## Security Limitations

Our project protects message contents, but it does not protect against every possible attack.

- TOFU assumes the first public key is genuine. An attacker could impersonate someone during the first connection unless users verify fingerprints separately.
- The relay can still see usernames, message timing and approximate message lengths. It can also delay or drop messages.
- Older messages that arrive out of order are rejected.
- We provide session-level forward secrecy, not per-message forward secrecy. If someone steals the session keys, that session's messages may be exposed.
- Identity private keys are stored locally without encryption at rest, but with restricted file permissions where supported.
- Python cannot guarantee that discarded secrets are completely erased from memory.

This project is for learning cryptography and has not been independently audited for real-world use.

## Project Files

| File or folder | Purpose |
|---|---|
| `client.py` | Runs the chat client and connects all crypto modules |
| `relay_server.py` | Original server provided by our professor |
| `identity.py` | Manages identity keys, signatures, TOFU and fingerprints |
| `handshake.py` | Establishes secure sessions and derives keys |
| `messaging.py` | Encrypts and decrypts messages and checks for replays |
| `wire.py` | Handles JSON and Base64 encoding |
| `test_*.py` | Unit tests for our three modules |
| [paper/](paper/) | Our paper sections and final report |
| [screenshots/](screenshots/) | Security demonstration evidence |
| [TASKS.md](TASKS.md) | Three team assignments |
| [progress.csv](progress.csv) | Team progress tracker |
| [AI_USAGE.md](AI_USAGE.md) | AI usage and team contributions |
| [PROJECT_DESCRIPTION.md](PROJECT_DESCRIPTION.md) | Professor's original project instructions |
| [PROTOCOL.md](PROTOCOL.md) | Our protocol design |
| [STARTER_README.md](STARTER_README.md) | Original client and server guide |
| `requirements.txt` | Required Python packages |

**Important:** Never commit `keys/`, private keys, backup keys, session secrets or `.venv/` to GitHub. Do not include secrets in screenshots or claim that unverified tests passed.
