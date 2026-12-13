# Encrypted Chat — Cryptography Final Project

Due December 14, 2026. A Python command-line chat application with end-to-end encryption using the professor's unchanged TCP relay. The relay forwards packets without needing the users' private keys or session keys.

## Setup

Requires Python 3.10 or newer. From the repository root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v
```

The team reported 18 passing unit tests covering identity, handshake and messaging. Activate the virtual environment in each new terminal if needed.

## Run locally

Open three terminals in the repository root. Start the relay in terminal 1:

```sh
python3 relay_server.py --host 127.0.0.1 --port 5000
```

In terminals 2 and 3, start one client each:

```sh
python3 client.py 127.0.0.1 5000
```

In terminal 2 (Alice), enter:

```text
REGISTER team3-alice
```

In terminal 3 (Bob), enter:

```text
REGISTER team3-bob
```

Wait for both registration confirmations. In Alice's terminal:

```text
/secure team3-bob
```

Wait for both clients to show `Session established`. Alice sends:

```text
MSG team3-bob Hello Bob
```

Bob replies:

```text
MSG team3-alice Hello Alice
```

To end the session, Alice enters `/close team3-bob`. After Bob receives the close notification, Alice can use `/secure team3-bob` again to establish a fresh session. Use `QUIT` to exit each client. If port 5000 is occupied, choose another free port and use it consistently in all three terminals.

## Commands

| Command | Purpose |
|---|---|
| `REGISTER username` | Register with the relay and load or generate a local identity |
| `LIST` | List online users |
| `/secure peer` | Start an authenticated key exchange |
| `MSG peer message` | Send an encrypted message; requires an established session |
| `/close peer` | Send an authenticated close packet and discard local session state |
| `QUIT` | Disconnect and discard session state |

## Security design

- Ed25519: persistent identity keys and digital signatures.
- Trust On First Use (TOFU): remember peer public keys and reject unexpected changes. SHA-256 fingerprints can be compared through a trusted separate channel.
- X25519 and HKDF-SHA256: fresh ephemeral key exchange and separate directional session keys.
- AES-256-GCM: encrypt and authenticate messages, including authenticated session-close packets.
- Sequence numbers: generate unique 96-bit nonces per directional key and reject duplicate or older messages. Packet headers are authenticated as associated data.
- Base64 and canonical JSON: encode packets for the relay's text protocol; Base64 itself is not encryption.

Session secrets remain in memory and are discarded when sessions close or the client disconnects. The application rejects plaintext chat without an active secure session. See `PROTOCOL.md` for the packet design and `paper/` for the security analysis.

## Security demonstrations

For each mode, stop the previous local relay and reconnect both clients using the selected port. Register both users and establish a new secure session before sending chat messages.

| Mode | Local relay command | Expected behavior |
|---|---|---|
| Normal | `python3 relay_server.py --host 127.0.0.1 --port 5000` | Secure messages work in both directions |
| Relay view | `python3 relay_server.py --host 127.0.0.1 --port 5001 --relay-view` | RELAY-VIEW shows encoded packets containing ciphertext, not chat plaintext |
| Tampering | `python3 relay_server.py --host 127.0.0.1 --port 5002 --tamper --tamper-after 5` | Modified packets are rejected without displaying their contents |
| Replay | `python3 relay_server.py --host 127.0.0.1 --port 5003 --replay-after 5` | Duplicate messages are rejected |

For tampering and replay, send at least four chat messages individually from Alice after the four-message handshake. The first two packets Alice sent were handshake packets, so her fourth chat message normally triggers the relay's attack mode. The tampering relay may corrupt the outer encoding, causing a parsing rejection rather than an AES-GCM tag error. The unit tests separately check ciphertext authentication.

For the session restart demonstration, send a message, use `/close team3-bob`, then `/secure team3-bob` and send another message after confirmation. Compare the two session IDs; they should differ.

### Identity-change demonstration

Use disposable test accounts only. Establish trust between Alice and Bob first. Disconnect both clients. In the repository root, back up Bob's existing private key without changing Alice's known-peer store:

```sh
python3 - <<'PY'
from identity import Identity
p = Identity('team3-bob').key_path
backup = p.with_suffix('.key.bak')
if backup.exists():
    raise FileExistsError('Backup already exists; stop and check it')
p.rename(backup)
PY
```

Reconnect both clients and register the same usernames. Bob generates a new key. Alice runs `/secure team3-bob` and should reject the changed identity. After the demonstration, disconnect both clients and restore Bob's original key:

```sh
python3 - <<'PY'
from identity import Identity
p = Identity('team3-bob').key_path
backup = p.with_suffix('.key.bak')
if not backup.is_file():
    raise FileNotFoundError('Original key backup missing')
backup.replace(p)
PY
```

Never bypass a key-change warning for a real peer without independently verifying their identity.

## Professor's relay

The client uses the original relay protocol. To test against raisinbrain, run both clients with the same port:

```sh
python3 client.py 167.172.239.107 5000
```

The professor provides ports 5000 (normal), 5001 (relay view), 5002 (tampering) and 5003 (replay). Use only your own team-prefixed usernames. Local secure chat, relay-view and replay demonstrations have been observed; remote relay connectivity has not yet been verified in the available test results. Local captures are allowed by the assignment.

## Limitations

TOFU cannot prevent first-contact impersonation without independent fingerprint verification. The relay can see usernames, timing and message lengths and can drop or delay traffic. Older out-of-order messages are rejected. Session-level forward secrecy does not protect a session whose session keys are compromised; there is no per-message ratchet. Local identity private keys are stored without encryption at rest, with restricted file permissions where supported. Python cannot guarantee memory zeroization. This is an educational protocol, not an audited production messenger.

## Repository guide

| File | Purpose |
|---|---|
| `client.py` | Terminal commands and integration of all cryptographic modules |
| `relay_server.py` | Original professor-provided relay |
| `identity.py` | Persistent identities, signatures, TOFU and fingerprints |
| `handshake.py` | Authenticated key exchange and session management |
| `messaging.py` | AES-GCM, counters and replay checks |
| `wire.py` | Canonical JSON and Base64 helpers |
| `test_*.py` | Unit tests |
| `paper/` | Paper sections and final report |
| `screenshots/` | Evidence for the demonstrations |
| `TASKS.md`, `progress.csv` | Team assignments and progress |
| `AI_USAGE.md` | AI-use documentation and team contributions |
| `PROJECT_DESCRIPTION.md`, `PROTOCOL.md`, `STARTER_README.md` | Assignment, protocol and original networking guide |

Do not commit `keys/`, private keys, backup keys, session secrets or `.venv/`. Keep screenshots free of secrets. Document actual demonstration results in the final paper rather than claiming unverified tests passed.
