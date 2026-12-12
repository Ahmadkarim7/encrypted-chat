
# **Using the Chat Client (Quick Start)**

Open **two terminals**.

We will simulate two users:

* Terminal 1 → **Alice**
* Terminal 2 → **Bob**

The relay server is **raisinbrain**, at `167.172.239.107`, port `5000`.
(Ports 5001–5003 are special demo relays; see section 8. You can also run a relay on your own computer; see section 9.)

The whole class shares the relay, so the examples use team-prefixed usernames. Replace `team3` with your own team's prefix.

---

## **1. Start the client in both terminals**

### Terminal 1 (Alice)

```bash
python3 client.py 167.172.239.107 5000
```

### Terminal 2 (Bob)

```bash
python3 client.py 167.172.239.107 5000
```

---

## **2. Register usernames**

### Alice’s terminal

```
REGISTER team3-alice
```

### Bob’s terminal

```
REGISTER team3-bob
```

Usernames may contain only letters, digits, `_`, `.` and `-` (max 32 characters).
If a name is invalid or already taken, the server tells you, and you can simply try another.
If your client disconnected uncleanly (e.g., your laptop slept), your old name may stay taken for a couple of minutes.
You have 5 minutes after connecting to register.

---

## **3. See who is online**

In either terminal:

```
LIST
```

You should see something like this (plus everyone else who is online):

```
USERLIST team3-alice team3-bob ...
```

---

## **4. Send a message**

### Alice sends to Bob

```
MSG team3-bob hello bob
```

### Bob’s terminal will show:

```
FROM team3-alice hello bob
```

---

## **5. Reply**

### Bob replies

```
MSG team3-alice hi alice
```

### Alice sees:

```
FROM team3-bob hi alice
```

---

## **6. Quit**

In either terminal:

```
QUIT
```

---

## **7. Notes**

* Commands are **case-insensitive**, but use uppercase for clarity (usernames are case-sensitive)
* Messages are currently **NOT encrypted**
* The server can read everything (for now)
* Each message is **one line of UTF-8 text** (max 64 KB). Once you add crypto, encode ciphertext, keys, and signatures as base64 or hex. A longer line or invalid UTF-8 gets you disconnected.
* More than about 20 commands per second are dropped (`ERROR Rate limit ...`).
* You'll also see `INFO ... has joined/left the chat.` notices for everyone on the relay; your client should ignore them.
* Once you add crypto: you'll need `pip install cryptography`. In `client.py`, incoming lines go through `handle_server_line()`, which is where incoming messages get parsed and decrypted.

---

## **8. Demo ports on raisinbrain**

raisinbrain runs four separate relays. Both users must connect to the same port.

| Port | Mode | What it does |
|------|------|--------------|
| `5000` | Normal | Plain relay; use it for development |
| `5001` | Relay view | After each message you send, the relay sends you back `INFO RELAY-VIEW <you> -> <recipient>: <text>`, exactly what it saw and forwarded |
| `5002` | Evil relay | Your first 5 messages to each recipient pass through untouched (so a handshake can finish). After that, every message is altered: one character changes in every base64/hex field of 16+ characters |
| `5003` | Replaying relay | Your first 5 messages to each recipient pass through normally. After that, every message is delivered twice |

```bash
python3 client.py 167.172.239.107 5001   # relay view
python3 client.py 167.172.239.107 5002   # evil relay
python3 client.py 167.172.239.107 5003   # replaying relay
```

Use port 5001 for screenshots showing that the relay sees only ciphertext, port 5002 to show that your
client detects modified messages, and port 5003 to show that it detects replayed messages.

If you can't connect at all, your network may block these ports; try another network (e.g., a phone hotspot),
or run your own relay (section 9).

---

## **9. Running your own relay (optional)**

For development, you can run the relay on your own computer and connect your clients to `127.0.0.1`:

```bash
python3 relay_server.py                                         # normal relay on port 5000
python3 client.py 127.0.0.1 5000                                # in each client terminal
```

The demo modes are available as options:

```bash
python3 relay_server.py --port 5001 --relay-view                # relay view
python3 relay_server.py --port 5002 --tamper                    # evil relay, from the first message
python3 relay_server.py --port 5002 --tamper --tamper-after 5   # like raisinbrain's 5002
python3 relay_server.py --port 5003 --replay-after 5            # like raisinbrain's 5003
```

`python3 relay_server.py --help` lists all the options.

---

## **10. Summary of Commands**

```
REGISTER <username>
LIST
MSG <recipient> <message>
QUIT
```
