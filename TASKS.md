# Encrypted Chat — Team Tasks

**Deadline:** Monday, December 14, 2026  
**Team:** Three people, one task per person.

## 1. Before starting

Read this file and `PROTOCOL.md`. Agree on the proposed design together: Ed25519 identity signatures, TOFU, ephemeral X25519, HKDF-SHA256, AES-256-GCM and sequence numbers. These are our proposed choices, not algorithms mandated by the professor. Keep the existing public function signatures so the three modules fit together. Discuss any protocol changes before implementing them.

Each person should implement their module, run its tests, write their own paper section and open a pull request in one focused work session. Final integration requires everyone’s code; it is part of Task 3, not a fourth task.

Setup from the repository root (Python 3.10+):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The original client is NOT secure yet. Use dummy messages only. Never commit private keys, session secrets or `keys/`.

## 2. What each file does

| File / folder | Purpose | Owner |
|---|---|---|
| `client.py` | Connects to relay, reads user commands, receives messages; will connect all crypto modules | Task 3 |
| `relay_server.py` | Professor’s message-forwarding server; includes demo attack modes | Leave unchanged |
| `identity.py` | Persistent identity keys, signatures, peer trust and fingerprints | Task 1 |
| `handshake.py` | Authenticated key exchange and session key creation | Task 2 |
| `messaging.py` | Encrypts and authenticates chat/close messages; rejects replays | Task 3 |
| `wire.py` | Shared canonical JSON and Base64 helpers for sending binary data as text | Shared; do not change interfaces without agreement |
| `test_identity.py` | Identity and trust tests | Task 1 |
| `test_handshake.py` | Handshake and session tests | Task 2 |
| `test_messaging.py` | Encryption, tampering and replay tests | Task 3 |
| `paper/identity.md` | Identity design and trust analysis | Task 1 |
| `paper/handshake.md` | Protocol description, diagram and forward secrecy | Task 2 |
| `paper/messaging.md` | Message protection, threat model and demonstrations | Task 3 |
| `screenshots/` | Terminal evidence for the final paper | Each person contributes; Task 3 organizes |
| `README.md` | Final installation, commands and testing instructions | Task 3 |
| `PROTOCOL.md` | Exact packet formats, signing rules and key derivation | Shared design reference |
| `PROJECT_DESCRIPTION.md` | Original professor instructions and grading rubric | Read only |
| `STARTER_README.md` | Original relay and client usage guide | Read only |
| `TASKS.md` | Three assignments and completion criteria | Shared reference |
| `progress.csv` | One progress row per person | Update your own row |
| `AI_USAGE.md` | AI chat links/exports and contribution statement | Everyone contributes; Task 3 consolidates |
| `requirements.txt` | Python dependencies (cryptography, pytest) | Shared |
| `.gitignore` | Excludes keys, virtual environment and generated files | Shared |

## Task 1 — Identity and authentication

**Owner:** Person 1  
**Branch:** `feature/identity`  
**Work on:** `identity.py`, `test_identity.py`, `paper/identity.md`.

**Goal:** Give each user a permanent cryptographic identity and detect unexpected changes to a previously trusted peer’s key. No networking or encryption of chat messages is required in this task.

### A. Implementation — what to do and how

| Step | Function / work | How to approach it |
|---|---|---|
| 1 | `Identity.__init__(username, directory)` | Validate username using `wire.valid_username`. Use a safe per-user filename (e.g. SHA-256 of username) in `keys/` or the supplied directory. If a private key already exists, load it; otherwise generate an Ed25519 private key using `cryptography`. Save the raw private bytes with restricted permissions (0600 where supported). Use atomic writes and do not silently regenerate a corrupt key. |
| 2 | `public_bytes()` | Obtain the public key from the private key and serialize in raw format. Return 32 bytes, not Base64 text. |
| 3 | `sign(data)` and `verify(public_key, data, signature)` | Use the Ed25519 library methods. Reconstruct a public key from raw bytes for verification. Return normally on success and raise on invalid input/signature. Do not implement signature mathematics yourself. |
| 4 | `check_peer(username, public_key)` | Keep a separate known-peer JSON store for each local user. Store public keys as Base64 strings. After the caller verifies the peer's signature, pin an unknown peer's key; accept an exact match later; reject a changed key with a clear error. Do not overwrite a trusted key automatically. Validate names and key lengths. |
| 5 | `fingerprint(public_key)` | Return SHA-256 of the raw public key as a hexadecimal string. This is a value users can compare through a trusted separate channel. A fingerprint alone does not establish trust. |
| 6 | Identity reset demonstration | Document the exact local identity file path and how to regenerate a test user's identity while offline. Keep the other user's known-peer store unchanged so they can detect the change. Never reset actual trusted keys just to bypass a warning. |

**Useful library classes:** `Ed25519PrivateKey`, `Ed25519PublicKey`, raw serialization from `cryptography.hazmat.primitives.serialization`, `hashlib`, `pathlib`, `json`. Read the identity section of `PROTOCOL.md` before starting.

### B. Test your work

Run `python -m pytest test_identity.py -q`. Remove the starter `xfail` marker when implemented. Add tests using pytest's `tmp_path`, not real identity files.

- [ ] Reopening Alice's identity returns the same public key; Bob has a different key.
- [ ] A valid signature verifies; a changed message or wrong public key fails.
- [ ] First contact pins a peer; the same key is accepted again after reopening.
- [ ] A different key for a pinned username is rejected and the old pin remains unchanged.
- [ ] Fingerprint is stable; different users have different fingerprints; invalid input is rejected.

### C. Paper — `paper/identity.md`

Write in your own words, based on the implementation. Suggested headings:

1. **Long-term identities:** What Ed25519 does, why usernames are not proof of identity, and how keys are stored and reused.
2. **Key distribution and trust:** Explain TOFU step by step, including first contact, later connections and changed keys. Explain why a self-signed first contact is not proof of the real person's identity.
3. **Security tradeoffs:** Explain first-session MITM, out-of-band fingerprint comparison, how compromised identity keys allow impersonation, and why this differs from decrypting previous sessions. Be clear whether fingerprint comparison is manual or enforced by code.
4. **Demonstration:** After integration, help Task 3 capture the identity-change rejection. Explain what the screenshot proves and what it does not prove.

Cite the documentation you used (Ed25519, TOFU, fingerprint hashing). Identity trust analysis is particularly important in the professor's 25-point security-analysis criterion. Record your own contribution and AI chat links/exports.

**Done when:** Identity tests pass, keys persist separately, changed keys are rejected, paper section is written, no secrets are committed. The integrated screenshot can be collected jointly at the final merge.

## Task 2 — Authenticated key exchange and sessions

**Owner:** Person 2  
**Branch:** `feature/handshake`  
**Work on:** `handshake.py`, `test_handshake.py`, `paper/handshake.md`.

**Goal:** Allow Alice and Bob to establish matching secret session keys, authenticate both endpoints and create fresh keys for every new session. Task 3 owns `client.py`; this task only implements the handshake module.

### A. Implementation — what to do and how

| Step | Function / work | How to approach it |
|---|---|---|
| 1 | `Handshake.__init__(identity, username)` | Store the identity object and local username. Maintain per-peer pending handshake state, timestamps and used session IDs. Define expected stages and reject unexpected transitions. |
| 2 | `start(peer)` | Generate a fresh X25519 private/public pair and random 32-byte session ID. Build and sign HELLO using the exact canonical bytes and prefix in `PROTOCOL.md`. Return a dictionary for Task 3 to send. |
| 3 | `receive(peer, packet)` — HELLO / REPLY | Check packet type, fields, lengths, sender/recipient and session ID. Verify signatures and then call `Identity.check_peer`. Responder generates fresh X25519 keys and signs the transcript in REPLY. Initiator checks the full transcript and prepares FINISH. |
| 4 | Derive session keys | Use X25519 `.exchange()` and HKDF-SHA256 as specified in `PROTOCOL.md`: 128 bytes split into two directional AES keys and two confirmation keys. Use the transcript hash as salt. Reject invalid exchange. Both sides must agree on transcript bytes and key ordering. |
| 5 | `receive()` — FINISH / ACK | Verify FINISH signature and HMAC confirmation; responder returns ACK and its `SessionKeys`. Initiator verifies ACK before returning its keys. Use the library HMAC verification API. Return `(response_or_None, keys_or_None)` throughout. |
| 6 | `SessionKeys` and `cancel(peer)` | Preserve the existing dataclass fields (`peer`, `session_id`, `send_key`, `recv_key`). Map key direction to local role. Cancel pending state when asked, expire stale handshakes, resolve simultaneous starts using the username tie-breaker, reject replayed handshake IDs and discard temporary secrets after use. Coordinate active-session handling with Task 3. Never persist secrets to disk. |

**Useful library classes:** `X25519PrivateKey`, `X25519PublicKey`, `HKDF`, `hashes.SHA256`, `cryptography.hazmat.primitives.hmac`. Use `wire.canonical`, `b64`, `unb64` and the exact labels in `PROTOCOL.md` rather than inventing a different handshake.

### B. Test your work

Run `python -m pytest test_handshake.py -q`. Remove the starter `xfail` marker when implemented. If Task 1 is unfinished, use a temporary in-memory test identity implementing the same API with actual Ed25519 signatures; rerun with real `Identity` after merge. Do not bypass signature checks in production.

- [ ] Drive HELLO → REPLY → FINISH → ACK between two objects without a relay.
- [ ] Alice's send key equals Bob's receive key and vice versa; the two directions differ.
- [ ] Modify a signed ephemeral key, signature or confirmation; the handshake fails without creating a usable session.
- [ ] Reject wrong sender, wrong session, out-of-order/repeated handshake packets and expired pending state.
- [ ] Simultaneous starts resolve to one session; cancel then establish a fresh session with different keys.

### C. Paper — `paper/handshake.md`

Suggested headings:

1. **Protocol overview:** Describe identity, handshake and secure messaging phases. Explain what X25519, digital signatures and HKDF each do.
2. **Message-flow diagram:** Draw Alice → relay → Bob (or Alice ↔ Bob through relay), with HELLO, REPLY, FINISH and ACK in order. List each packet's actual fields from the implementation. Label what is public, signed, HMAC-authenticated or encrypted. Handshake fields are public in the proposed design; private keys and shared secrets never travel.
3. **Key derivation:** Explain how both sides compute the same secret and derive directional AES keys and confirmation keys. Explain why signatures bind both identities and ephemeral keys.
4. **Forward secrecy:** Explain fresh ephemeral keys, session teardown, what stealing a long-term identity key later does and does not reveal, and the limits of Python memory cleanup. No per-message ratchet is implemented in the proposed design.

Cite the library documentation and relevant protocol references. Record your AI usage and contribution. Help Task 3 demonstrate successful setup and teardown/re-establishment after merge.

**Done when:** Handshake tests pass with real identities after merge, signatures and confirmations are checked, session keys match and are fresh, paper and diagram are written.

## Task 3 — Secure messaging, integration and demonstrations

**Owner:** Person 3  
**Branch:** `feature/messaging`  
**Work on:** `messaging.py`, `test_messaging.py`, `client.py`, `README.md`, `screenshots/`, `paper/messaging.md`. Assemble final paper from the three authors' sections.

**Goal:** Turn the existing terminal client into a working encrypted chat application and collect evidence for the professor. You can implement messaging independently using synthetic session keys before Tasks 1 and 2 are merged.

### A. Implementation — what to do and how

| Step | Function / work | How to approach it |
|---|---|---|
| 1 | `SecureChannel.__init__(username, keys)` | Store `SessionKeys`; create AESGCM objects for send/receive keys. Start send counter at 0 and receive high-water mark at -1. |
| 2 | `encrypt(plaintext, kind='CHAT')` | Build DATA header (`type`, `from`, `to`, `sid`, `seq`). Convert sequence number to 12-byte big-endian nonce. Use canonical header bytes as AAD. Encrypt canonical JSON containing `kind` and `text`; put Base64 ciphertext and tag in `ct`. Advance counter after encryption; never reuse it, even if sending fails. Reject counter overflow. |
| 3 | `decrypt(packet)` | Validate fields, peer, session ID, sequence integer and bounds (reject bool). Reject duplicate or older sequence numbers. Reconstruct nonce and AAD; call AESGCM decrypt. Only after authentication and payload validation update receive state and return `(kind, plaintext)`. Report failures without displaying unauthenticated text. |
| 4 | `client.py` — outgoing commands | Keep original relay connection code. On successful REGISTER, initialize identity/handshake. `/secure peer` calls `start`; `MSG peer text` requires an active secure channel and calls `encrypt`; `/close peer` sends encrypted CLOSE then removes channel. LIST and QUIT remain relay commands. Encode packets with `wire.encode` and send through the original MSG command. Do not send unknown commands or plaintext fallback. |
| 5 | `client.py` — incoming messages | In `handle_server_line`, separate FROM packets from INFO/ERROR/USERLIST. Decode and validate E2EE packets; route handshake packets to `receive` and DATA to the matching channel. Send returned handshake response before allowing chat; install returned keys when appropriate. Reject unsolicited handshakes for active sessions. Handle authenticated CLOSE, disconnects, expired state and errors without crashing. |
| 6 | Thread safety and limits | Use a shared `threading.RLock` for handshake/channel state and socket writes; do not hold it while waiting for keyboard input. Keep full outgoing lines below the relay's 64 KB limit. Clear state on disconnect; do not log secrets. Keep `relay_server.py` unchanged. |

**Useful library class:** `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. Follow the messaging and client sections of `PROTOCOL.md` exactly.

### B. Unit tests

Run `python -m pytest test_messaging.py -q`. Remove the starter `xfail` marker when implemented. Construct matching synthetic `SessionKeys` for Alice/Bob (swap send/receive keys), as in the existing test. Never use those fixed keys in the real client.

- [ ] Encrypt/decrypt messages in both directions, including Unicode.
- [ ] Reject modified ciphertext/tag/header, wrong session/peer and invalid payloads.
- [ ] Reject duplicate and older messages; a failed authentication must not advance receive state.
- [ ] Check nonce/counter progression; close messages authenticate; fresh channels use fresh handshake keys.

### C. Integrated testing and screenshots

After the three branches merge, run `python -m pytest -q` and use two distinct team-prefixed usernames. Start one local relay and two client terminals. Both clients must connect to the same port.

| Evidence | How to demonstrate | Suggested filename |
|---|---|---|
| Secure setup and chat | Normal relay, port 5000; register, `/secure`, exchange messages | `01-secure-session.png` |
| Ciphertext-only relay | Port 5001; show plaintext at endpoints and RELAY-VIEW encoded ciphertext | `02-relay-view.png` |
| Tamper rejection | Port 5002; after handshake, send enough dummy chat messages to trigger modification; receiver rejects it | `03-tampering.png` |
| Replay rejection (extension) | Port 5003; send enough dummy chat messages to trigger duplicate delivery; show only one accepted | `04-replay.png` |
| Identity change | Establish trust, disconnect a test user, regenerate only that user's identity, reconnect; peer rejects changed key | `05-key-change.png` |
| Close and re-establish | `/close peer`, then `/secure peer`; demonstrate new session and successful chat | `06-new-session.png` |

Local alternatives (one relay at a time, or separate ports):

```bash
python3 relay_server.py --host 127.0.0.1 --port 5000
python3 relay_server.py --host 127.0.0.1 --port 5001 --relay-view
python3 relay_server.py --host 127.0.0.1 --port 5002 --tamper --tamper-after 5
python3 relay_server.py --host 127.0.0.1 --port 5003 --replay-after 5
```

Connect each client with `python3 client.py 127.0.0.1 PORT` (replace PORT). Professor's relay is `167.172.239.107` on the same ports. Tamper/replay triggers count messages per sender/recipient connection, including handshake packets; send more dummy messages as needed. Local `--tamper` without `--tamper-after` is useful for testing handshake rejection. Local captures are allowed by the assignment. Try the professor's unmodified relay too; document any connection blocker. Never test against other teams or include secrets in screenshots.

Update `README.md` with actual working setup, commands, key-reset instructions from Task 1, local/remote testing and limitations. Do not describe unimplemented features as working.

### D. Paper — `paper/messaging.md`

Suggested headings:

1. **AEAD messaging:** Explain AES-GCM, directional keys, nonce uniqueness, ciphertext/tag and AAD; describe how CHAT and CLOSE are protected.
2. **Threat model:** Define Eve's ability to observe, modify, replay, drop and reorder relay traffic; explain the assumed security of endpoints and trusted keys.
3. **Security and limitations:** Explain replay counters and rejected out-of-order messages, metadata visible to relay, denial of service, endpoint/session-key compromise and why there is no per-message forward secrecy. Coordinate identity-specific discussion with Task 1.
4. **Demonstrations:** Include the actual captures from `screenshots/` in the final paper, with a brief explanation of each. State expected versus observed behavior, and honestly report failures or untested cases.

Cite the AES-GCM and other documentation used. Record AI use and contribution. Combine all three paper sections and ask the team to review them.

**Done when:** Unit and integrated tests pass, secure clients work with the unmodified relay protocol, required screenshots are collected, README is accurate, final paper and documentation are assembled.

## 3. How we write one paper together

The professor allows groups of 1–3 and one submission per group (`PROJECT_DESCRIPTION.md`, Collaboration). Each person writes their own assigned section in their own voice. The final paper must explain our actual design, not simply repeat AI-generated text. AI assistance with code is expected, but document all use with chat links or exports.

Suggested final order (not a required page count):

| Final paper section | Source / author |
|---|---|
| Introduction and protocol overview | Task 2, reviewed together |
| Identity and key distribution background | Task 1 |
| Handshake, message-flow diagram and key derivation | Task 2 |
| AEAD message protection | Task 3 |
| Demonstrations with screenshots and explanations | Task 3, evidence from all |
| Security analysis: threat model, identity trust, forward secrecy, limitations | Task 3 + Task 1 + Task 2, respectively |
| References | Each author provides sources; consolidate |
| Team contribution statement and AI-use appendix (or separate AI file) | Everyone contributes; Task 3 consolidates |

Task 3 can assemble a final `paper/final.md` (or agreed document format) from everyone's sections. Remove duplicate explanations, keep consistent terminology, embed the actual diagram and captures, and review together. There is no minimum length. Submit one paper per group with the code and README. The professor assigns 55 points to the paper, including 25 for security analysis, so do not leave the explanations until after submission.

## 4. GitHub workflow and final completion gate

Each person branches from main using their assigned branch name:

```bash
git switch main
git pull
git switch -c feature/identity  # replace with your assigned branch
# Implement, test, write paper section; stage only your assigned files.
git add <assigned-files>
git commit -m "Complete assigned project task"
git push -u origin feature/identity  # replace with your assigned branch
```

Open a pull request. Update your row in `progress.csv` (coordinate edits to shared files to avoid conflicts). Merge Task 1 → Task 2 → Task 3; Task 3 pulls merged changes and runs final checks. Independent development can happen in parallel using the agreed interfaces. Do not mark the whole project complete before integration.

- [ ] All three modules implemented, all tests pass without starter expected-failure markers.
- [ ] Secure chat works with the unmodified relay; no plaintext fallback or committed secrets.
- [ ] All required demos captured; replay extension demonstrated if implemented.
- [ ] Final README, paper (including diagram, citations and limitations), AI documentation and team contributions complete.
- [ ] Everyone reviews the final design and can explain their work; one person submits for the group.

No GUI, double ratchet or extra task is needed. Focus on the professor's rubric and the Monday deadline.
