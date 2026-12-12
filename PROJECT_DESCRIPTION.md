# Encrypted Chat App – Final Project

**Due: Monday, December 14, 2026**

## Overview

For this project you will create an **end-to-end encrypted chat application**.

To give you an idea of how to start, I am providing some of the code from my own solution, plus a short demo video of the app:

**Demo video:** https://youtu.be/MuZmGNwPx5s

You may either **start completely from scratch**, or **base your solution on my code**. Either way, your client must work with **my relay server, raisinbrain (`167.172.239.107`)**, using the relay's line-based protocol. I am attaching:

- `client.py` – a basic command-line client
- `relay_server.py` – the relay server code running on raisinbrain. You may also run it on your own computer for development (see Practical Notes).
- `basic_client_server_readme.md` – a quick-start guide

Neither program does any cryptography. They just set up basic networked communication of text over TCP:

- The **relay server** runs on raisinbrain (and, if you like, on your own computer while developing).
- Users run the **client** on their own machines (you can simulate two users with two terminals on one computer).
- When client A wants to chat with client B, they send a message through the relay. In the starter code, the message goes through in **plaintext**.

Your job is to add cryptography to turn this into an end-to-end encrypted chat system.

## Cryptographic Requirements

I want to leave some aspects of the design up to you, but these are the **non-negotiable minimum requirements**. Your implementation must:

1. **Use long-term public/private key pairs for identity** (e.g., Ed25519, RSA, or another modern signature scheme).
   - Each user has a long-term key pair that represents their identity.
   - You must decide how these public keys are distributed and learned: trust-on-first-use (SSH-style), manual fingerprint verification over a secondary channel, X.509 certificates, or something similar.

2. **Perform an authenticated key exchange** (e.g., Diffie–Hellman or ECDH with signatures) between the two endpoints to derive a session key.
   - The key exchange must be authenticated using the long-term identity keys.
   - The handshake should bind together *who I think I am talking to* and *which ephemeral DH keys this session is based on*.

3. **Use an AEAD scheme for message protection** (e.g., AES-GCM or ChaCha20-Poly1305), so that messages are both
   - **encrypted** (confidentiality), and
   - **integrity-protected / authenticated** (no undetectable tampering).

4. **Provide forward secrecy, at least at the session level.**
   - Use ephemeral DH keys per session (e.g., a new X25519 key pair for each secure session).
   - Compromise of a long-term key in the future must **not** allow an attacker to decrypt past sessions.

5. **Hide plaintext from the relay server once secure mode is established.**
   - After the secure session is set up, the relay should see only ciphertext and metadata (who is talking to whom), never message contents.

6. **Use production-strength cryptographic libraries, not "home-rolled" crypto.**
   - Use well-reviewed libraries (e.g., the `cryptography` package in Python, libsodium, etc.).
   - Do **not** implement AES, DH, MACs, etc. by hand.
   - You **may** (and should) design your own protocol on top of those primitives. That's the point of the project.

Your app should be as secure as you can make it. Beyond the minimum, you may optionally implement ideas from Signal or other modern systems, such as:

- per-message keys, ratchets, and double-ratchet-style key updates,
- re-keying within a session,
- better identity-verification UX (fingerprints, QR codes, TOFU warnings),
- multiple devices per user.

These are not required, but they are excellent ways to go deeper and distinguish your project.

## Practical Notes

### The relay

- **raisinbrain, `167.172.239.107`**, runs four relays. Each port is a separate relay, so both users in a conversation must connect to the same one:

  | Port | Mode | Use it for |
  |------|------|------------|
  | `5000` | Normal relay | Everyday development and testing |
  | `5001` | **Relay view** | After each message you send, the relay sends you back `INFO RELAY-VIEW <you> -> <recipient>: <text>`, exactly what it saw and forwarded. Use this to show what the relay can see: plaintext before your crypto, ciphertext after. |
  | `5002` | **Evil relay** | Your first 5 messages to each recipient (per connection) pass through untouched, so your handshake can complete. After that, **every** message is altered: one character is changed in every base64/hex-looking field of 16+ characters (ciphertext, nonces, signatures, ...), keeping it valid base64/hex. Use this to show your AEAD/signature checks catching tampering. To show that your *handshake* rejects tampering, send 5 throwaway messages first and then start the handshake, or use a local relay with `--tamper`. |
  | `5003` | **Replaying relay** | Your first 5 messages to each recipient pass through normally. After that, every message is delivered **twice**. Use this to show your replay protection. |

- **Running your own relay.** You may run `relay_server.py` on your own computer for development and testing, e.g. if raisinbrain is down or your network blocks its ports. Connect your clients to `127.0.0.1` (or your computer's address on the local network). The same modes are available as options:

  ```bash
  python3 relay_server.py                            # normal relay, port 5000
  python3 relay_server.py --port 5001 --relay-view   # relay view
  python3 relay_server.py --port 5002 --tamper       # evil relay, tampering from the first message
  python3 relay_server.py --port 5002 --tamper --tamper-after 5   # same as raisinbrain's 5002
  python3 relay_server.py --port 5003 --replay-after 5            # same as raisinbrain's 5003
  ```

  Your client must still work with the unmodified relay, and screenshots from either raisinbrain or a local relay are fine.

- **Usernames.** Everyone in the class shares raisinbrain, so use team-prefixed usernames (e.g., `team3-alice`), and address messages with the full name (`MSG team3-bob ...`). Usernames may contain only letters, digits, `_`, `.` and `-` (max 32 characters). If your client disconnects uncleanly (e.g., your laptop sleeps), your old username may stay taken for a couple of minutes.

- **Limits.** Each message must be one line of UTF-8 text, at most 64 KB. A longer line, or invalid UTF-8, gets your client **disconnected** with an `ERROR`. More than about 20 commands per second are dropped with `ERROR Rate limit ...`. A connection that doesn't `REGISTER` within 5 minutes is closed.

- **Can't connect?** Some networks block outgoing connections to unusual ports. Try a different network (e.g., a phone hotspot), or run a local relay, and let me know.

### Setup

- You'll need Python 3 and the `cryptography` package: `pip install cryptography`. If you want to use a language other than Python, check with me first.

### Things your design needs to handle

- **Encoding.** Ciphertext, keys, signatures, and nonces are binary, so encode them (base64 or hex) and make sure nothing you send contains a newline.
- **Nonces.** Never reuse an AEAD nonce with the same key. Random 96-bit nonces or per-message counters are both fine if you explain your choice.
- **Replay and reordering.** What stops Eve (or the relay) from re-sending an old ciphertext? Sequence numbers in the associated data (AAD) are one approach. Port 5003 lets you test this.
- **Relay usernames are not identities.** Anyone can register as `team3-alice` if the real Alice is offline. Your protocol should not trust the `FROM <name>` the relay reports.
- **Unexpected input.** The relay sends `INFO ... has joined/left the chat.` notices at any time, including mid-handshake, and anyone on the relay can send you a message. Your client should ignore or reject anything it doesn't expect, without crashing. In the starter client, incoming lines go through `handle_server_line()`, and an exception there is reported without ending the session.
- **Both users must be online.** The relay stores nothing; a message to a user who isn't connected fails with `ERROR No such user`.
- **Simultaneous handshakes.** Decide what happens if both users start a handshake at the same moment.
- **Key storage.** If you run two clients from the same folder, make sure they don't share one identity-key or known-keys file; e.g., name the files after the username. For the key-change screenshot, you'll also need a way to generate a new identity key.

## Deliverables

You will submit **both code and a paper**. One submission per group.

### 1. Code

- Your client code. It must work with the unmodified relay (the one on raisinbrain).
- A brief **README** that explains:
  - how to run two clients and establish a secure session,
  - any special commands your client supports (for example `/secure`, `/list`, `/peer`; these are only examples, so name yours however you like).

A text-based / command-line UI is fine. The focus is cryptographic correctness, not GUI design.

### 2. Paper

Your paper must do **all** of the following.

**(a) Protocol description and background.** Explain your protocol at a high level, with enough background to show that you understand the underlying technologies and techniques:

- What are the main phases of your protocol (identity / key distribution, handshake / key exchange, secure messaging)?
- What is sent in each message of the handshake? Which fields are plaintext, which are signed, and which are encrypted?
- How is the session key derived (e.g., Diffie–Hellman → HKDF → AEAD key)?
- What guarantees does your AEAD scheme provide (confidentiality, integrity, authenticity)?

Include at least one **message-flow diagram** showing who sends what to whom in the handshake and what is signed or encrypted.

**(b) Demonstrations / screenshots.** Provide screenshots (or terminal captures) that demonstrate the crucial cryptographic capabilities of your program, for example:

- two users establishing a secure session;
- evidence that the relay sees only ciphertext (the `RELAY-VIEW` lines on port 5001, next to the plaintext the users typed and read);
- tampering being detected (using the evil relay on port 5002);
- a replayed message being detected (using the replaying relay on port 5003), if your protocol defends against replays;
- what happens when an identity key changes (a TOFU warning, or the equivalent for your key-distribution scheme);
- a secure session being torn down and re-established.

**(c) Security analysis and tradeoffs.** Analyze the tradeoffs and shortcomings of your method. Under what assumptions could Eve defeat your system? In particular, address:

- **Threat model.** What does Eve control: the network? the relay server? the ability to record traffic? Which attacks are in scope (MITM, replay, key theft, etc.)?
- **Key exchange and identity.** How do users first learn each other's public keys (TOFU, manual fingerprint comparison, certificates / CA, something else)? What attacks become possible because of this choice (e.g., a first-session MITM with TOFU)?
- **Forward secrecy and ratcheting.** At what granularity do you get forward secrecy (per session, per message)? What would an attacker need to compromise to decrypt past messages? Future messages?
- **Limitations.** What important attacks does your system *not* handle?

Part (c) is particularly interesting with respect to **how your users first exchange or verify public keys**. Be sure to emphasize that design choice, its tradeoffs, and its potential vulnerabilities.

The paper should be long enough to accomplish these goals, but it does not need to be longer. There is no minimum length, and a concise paper that covers everything will score better than a long one that pads. Appropriately cite the research literature (or documentation) that your cryptographic primitives and protocols derive from. Bibliography format is up to you.

## Use of AI

It is **expected** that you will use AI to help with the code for this project. However:

- **The protocol design should be yours.** You should be able to explain why your protocol is designed the way it is, and what security properties it does or does not provide.
- **Final papers must be written in your own voice.** Writing the explanation of your ideas yourself is part of the learning process. I am grading your understanding, not just the code.
- **Document all AI use** by including links to (or exports of) the relevant chats, e.g., as a short appendix or a separate file.

If you cannot explain your own code and protocol in person or in writing, you will not receive full credit, regardless of how good the code looks.

## Collaboration

- You may partner with **up to 2 other people** (teams of 1–3).
- One submission per group.
- The paper should include a brief statement of **who did what** (e.g., protocol design, coding, testing, writeup).

## Grading (100 points)

I grade from your submission: the code, README and paper. I may also run your client against the relay on raisinbrain to check that it works as your README and screenshots describe, and I may ask your team to walk me through your protocol.

### Code (40 points)

| Points | Criterion | Full credit looks like |
|---|---|---|
| 8 | **Identity keys and key distribution** | Each user has a long-term key pair that is stored and reused. Peers' public keys are learned and checked as your paper describes (TOFU, fingerprints, certificates, ...), and a changed key is detected. |
| 10 | **Authenticated key exchange** | Ephemeral DH/ECDH, authenticated with the long-term keys. The signatures cover the ephemeral keys and the identities, so a man in the middle without the identity keys is rejected. The session key is derived with a KDF (e.g., HKDF), not used raw. |
| 8 | **AEAD messaging** | Messages are encrypted with AES-GCM or ChaCha20-Poly1305, nonces are never reused under one key, and a message that fails authentication is rejected and reported, not displayed. |
| 6 | **Forward secrecy** | Fresh ephemeral keys for every session; ephemeral private keys and session keys are not saved to disk. |
| 4 | **Relay sees only ciphertext; real libraries** | After the secure session is set up, no message content crosses the relay in plaintext. All primitives come from well-reviewed libraries. |
| 4 | **Works as documented** | Runs by following your README, works with the unmodified relay, and survives unexpected input (join/leave notices, garbage, tampered messages) without crashing. |

### Paper (55 points)

| Points | Criterion | Full credit looks like |
|---|---|---|
| 15 | **(a) Protocol description** | Clear phases. Each handshake message is specified, including which fields are plaintext, signed and encrypted. The key derivation is explained. At least one accurate message-flow diagram. Enough background to show you understand DH, signatures, KDFs and AEAD. |
| 10 | **(b) Demonstrations** | Screenshots that clearly show a secure session being set up, the relay seeing only ciphertext, tampering being detected, an identity-key change being handled, and a session being torn down and re-established. Each one is briefly explained. |
| 25 | **(c) Security analysis** | An explicit threat model. A careful treatment of how users first learn and verify public keys: the choice, its tradeoffs, and the attacks it allows (this part carries the most weight). Forward secrecy explained at the granularity you actually achieve. An honest account of what your system does **not** protect against, and under what assumptions Eve wins. |
| 5 | **Writing and citations** | Your own voice, clear and concise. The primitives and protocols you use are cited. |

### Documentation (5 points)

| Points | Criterion |
|---|---|
| 3 | AI use documented with links or exports of the relevant chats. |
| 2 | A statement of who did what. |

### Extensions (up to 5 bonus points)

Going beyond the minimum and explaining it in the paper: for example, replay protection (demonstrated on port 5003), per-message keys or a ratchet, re-keying within a session, or better fingerprint-verification UX. Total score is capped at 100.

### Things that cost more than their row

- **"Home-rolled" cryptographic primitives** (your own AES, DH, MAC, etc.): at most half credit for the code.
- **Plaintext message content visible to the relay** after secure mode is established: no credit for "Relay sees only ciphertext", and it will usually affect the AEAD and analysis rows too.
- **Not being able to explain your own protocol or code** (see Use of AI): no full credit, regardless of how good the code looks.
