#!/usr/bin/env python3
"""
relay_server.py

A simple centralized chat relay server (NO CRYPTO YET).

Protocol (line-based, UTF-8; one message per line, so any binary data such
as ciphertext, keys, or signatures must be encoded, e.g. base64 or hex):

Client -> Server:
    REGISTER <username>
    MSG <recipient> <message text...>
    LIST
    QUIT

Server -> Client:
    INFO <text>
    ERROR <text>
    USERLIST <u1> <u2> ...
    FROM <sender> <message text...>

Usernames: 1-32 characters from A-Z a-z 0-9 _ . -

The shared class relay runs on raisinbrain (167.172.239.107) as four instances:

    port 5000   normal relay
    port 5001   relay view:  --relay-view
    port 5002   evil relay:  --tamper --tamper-after 5
    port 5003   replaying relay:  --replay-after 5

You can also run your own copy for development (then connect to 127.0.0.1):

    python3 relay_server.py                          # normal relay on port 5000
    python3 relay_server.py --port 6000 --relay-view
    python3 relay_server.py --tamper                 # tamper from the very first message

Options:
    --relay-view     After relaying a message, send the sender a copy of
                     exactly what the relay forwarded:
                         INFO RELAY-VIEW <sender> -> <recipient>: <text>
                     This shows what the relay can see: plaintext before
                     your crypto, ciphertext after.
    --tamper         "Evil relay" mode: in each relayed message, change one
                     character in every base64/hex-looking token of 16+
                     characters (or in the longest token, if none is that
                     long), keeping it valid base64/hex. Shows that your
                     AEAD / signatures detect tampering. --tamper-rate sets
                     the fraction of messages to modify (default 1.0).
    --tamper-after N Leave each sender's first N messages to each recipient
                     (per connection) untouched, so a handshake can complete
                     before tampering starts.
    --replay-after N "Replaying relay": after each sender's first N messages
                     to each recipient (per connection), deliver every
                     message twice, to show replay detection.
    -v / --verbose   Server-side log of every relayed message (operator use;
                     leave off on the shared server).

Limits: lines over 65,536 characters or invalid UTF-8 get the client
disconnected; registration must happen within 5 minutes; a client sending
more than ~20 commands/second gets "ERROR Rate limit" and those commands
are dropped.
"""

import argparse
import random
import re
import socket
import string
import struct
import threading
import time
from typing import Dict, Optional, Tuple

DEFAULT_HOST = "0.0.0.0"   # listen on all interfaces
DEFAULT_PORT = 5000

MAX_LINE_CHARS = 65536     # longest accepted line; longer lines get the client disconnected
SEND_TIMEOUT_SECS = 5      # per-send timeout; a client that stops reading is dropped (typically within ~15s)
LOG_PREVIEW_CHARS = 200    # how much of each message to print in verbose mode
REGISTER_TIMEOUT_SECS = 300  # connections that don't register within this time are closed
MAX_CONNECTIONS = 500      # simultaneous connections; extra ones are refused
RATE_PER_SEC = 20          # sustained commands/second per connection ...
RATE_BURST = 60            # ... with bursts up to this many
TAMPER_MIN_TOKEN = 16      # tamper with every token at least this long

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def log(msg: str):
    print(f"{time.strftime('%H:%M:%S')} [Relay] {msg}", flush=True)


class Client:
    """One connected client: its socket plus a lock so that only one thread
    writes to the socket at a time (otherwise long lines sent concurrently by
    different threads could interleave)."""

    def __init__(self, conn: socket.socket, addr):
        self.conn = conn
        self.addr = addr
        self.send_lock = threading.Lock()

    def send_line(self, line: str) -> bool:
        """Send one line. On failure (including a send timeout) drop the
        client; its handler thread will then clean up."""
        data = (line + "\n").encode("utf-8")
        try:
            with self.send_lock:
                self.conn.sendall(data)
            return True
        except OSError:
            self.disconnect()
            return False

    def disconnect(self):
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


# username -> Client
clients: Dict[str, Client] = {}
clients_lock = threading.Lock()

# Set from the command line in main()
VERBOSE = False
RELAY_VIEW = False
TAMPER_RATE = 0.0
TAMPER_AFTER = 0
REPLAY_AFTER: Optional[int] = None   # None = replay mode off

active_connections = 0
active_lock = threading.Lock()


class LineTooLong(Exception):
    pass


def read_line(conn_file) -> Optional[str]:
    """Read one line (without its line ending), or None on EOF. Raises
    LineTooLong if the client sends more than MAX_LINE_CHARS without a
    newline. Only "\n" ends a line (the socket file is opened with
    newline="\n"), so a stray "\r" can't split a message in two."""
    line = conn_file.readline(MAX_LINE_CHARS + 1)
    if not line:
        return None
    if len(line) > MAX_LINE_CHARS and not line.endswith("\n"):
        raise LineTooLong()
    return line.rstrip("\r\n")


class RateLimiter:
    """Token bucket: allows RATE_BURST commands at once, refilling at
    RATE_PER_SEC. Stops a buggy client loop from flooding its peer."""

    def __init__(self):
        self.tokens = float(RATE_BURST)
        self.last = time.monotonic()

    def allow(self) -> bool:
        now = time.monotonic()
        self.tokens = min(RATE_BURST, self.tokens + (now - self.last) * RATE_PER_SEC)
        self.last = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


def configure_socket(conn: socket.socket):
    """Send timeout (so a stalled client can't block other threads forever)
    and TCP keepalive (so a vanished client is noticed within a few minutes
    and its username is freed)."""
    try:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO,
                        struct.pack("ll", SEND_TIMEOUT_SECS, 0))
    except OSError:
        pass
    try:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):            # Linux
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        elif hasattr(socket, "TCP_KEEPALIVE"):         # macOS
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, 60)
        if hasattr(socket, "TCP_KEEPINTVL"):
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15)
        if hasattr(socket, "TCP_KEEPCNT"):
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 4)
    except OSError:
        pass


def preview(text: str) -> str:
    if len(text) <= LOG_PREVIEW_CHARS:
        return text
    return f"{text[:LOG_PREVIEW_CHARS]}... ({len(text)} chars)"


B64_STD = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
B64_URL = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"


def tamper_token(s: str) -> Tuple[str, int, str, str]:
    """Change one character of a base64/hex/decimal token so that it stays
    valid in the same encoding. Returns (new_token, index, old, new)."""
    positions = [i for i, c in enumerate(s) if c != "="]
    i = random.choice(positions)
    c = s[i]
    if s.isdigit():
        # decimal: stay a digit
        new = str((int(c) + 5) % 10)
    elif all(ch in string.hexdigits for ch in s):
        # hex: flip the high bit of this nibble, keeping the original case
        new = format(int(c, 16) ^ 8, "x")
        new = new.upper() if c.isupper() else new
    else:
        alphabet = B64_URL if ("-" in s or "_" in s) else B64_STD
        if c in alphabet:
            # flip the top bit of this 6-bit group; that bit is always
            # significant, even in the last character before '=' padding
            new = alphabet[alphabet.index(c) ^ 32]
        else:
            new = "A" if c != "A" else "B"
    return s[:i] + new + s[i + 1:], i, c, new


def tamper(text: str) -> Tuple[str, str]:
    """Modify the message the way an active attacker would, while keeping
    every field decodable, so the tampering has to be caught by the
    cryptography. One character is changed in every base64/hex-looking token
    of TAMPER_MIN_TOKEN+ characters (ciphertext, nonces, tags, signatures,
    fingerprints...), or in the longest token if none is that long.
    Returns (new_text, description)."""
    # A token is a run of base64/hex characters plus optional '=' padding,
    # so in "ct=AbC..." the field name "ct" and the value are separate tokens.
    tokens = [m for m in re.finditer(r"[A-Za-z0-9+/_-]+=*", text)
              if m.group().rstrip("=")]
    if not tokens:
        return text, "nothing to tamper with"
    targets = [m for m in tokens if len(m.group().rstrip("=")) >= TAMPER_MIN_TOKEN]
    if not targets:
        targets = [max(tokens, key=lambda m: len(m.group()))]

    changes = []
    out = text
    for m in reversed(targets):            # right to left keeps offsets valid
        new_tok, i, old, new = tamper_token(m.group())
        out = out[:m.start()] + new_tok + out[m.end():]
        changes.append(f"char {m.start() + i} {old!r}->{new!r}")
    return out, "changed " + ", ".join(reversed(changes))


def broadcast_info(msg: str):
    """Send an INFO message to all connected clients."""
    with clients_lock:
        targets = list(clients.values())
    # Send outside the lock so one slow client can't stall everyone else
    for client in targets:
        client.send_line(f"INFO {msg}")


def register(client: Client, conn_file) -> Optional[str]:
    """Registration phase. Lets the user retry if the name is invalid or
    taken. Returns the registered username, or None if the client left."""
    client.send_line("INFO Welcome to the relay server. Please register:")
    client.send_line("INFO Use: REGISTER <username>  (letters, digits, _ . -; max 32)")

    while True:
        line = read_line(conn_file)
        if line is None:
            return None
        if not line.strip():
            continue

        parts = line.split()
        cmd = parts[0].upper()
        if cmd == "QUIT":
            client.send_line("INFO Goodbye.")
            return None
        if cmd != "REGISTER" or len(parts) != 2:
            client.send_line("ERROR First command must be: REGISTER <username>")
            continue

        requested_name = parts[1]
        if not USERNAME_RE.match(requested_name):
            client.send_line("ERROR Invalid username. Use 1-32 characters: "
                             "letters, digits, _ . -")
            continue

        with clients_lock:
            if requested_name in clients:
                taken = True
            else:
                clients[requested_name] = client
                taken = False
        if taken:
            client.send_line("ERROR Username already in use. Try another.")
            continue
        return requested_name


def handle_client(conn: socket.socket, addr):
    """
    Handle a single client connection: registration + message loop.
    """
    global active_connections
    client = Client(conn, addr)
    username = None
    sent_counts: Dict[str, int] = {}   # recipient -> messages sent on this connection
    limiter = RateLimiter()
    try:
        conn_file = conn.makefile("r", encoding="utf-8", newline="\n")

        # 1. Registration phase (time-limited, so idle connections don't pile up)
        conn.settimeout(REGISTER_TIMEOUT_SECS)
        try:
            username = register(client, conn_file)
        except socket.timeout:
            client.send_line("ERROR Registration timed out. Disconnecting.")
            return
        if username is None:
            return
        conn.settimeout(None)
        configure_socket(conn)

        log(f"{addr[0]}:{addr[1]} registered as {username}")
        client.send_line(f"INFO Registered as {username}")
        broadcast_info(f"{username} has joined the chat.")

        # 2. Main loop: handle commands
        while True:
            line = read_line(conn_file)
            if line is None:
                break
            if not line.strip():
                continue
            if not limiter.allow():
                client.send_line("ERROR Rate limit exceeded (max ~20 commands/second); command dropped.")
                continue

            parts = line.split(maxsplit=2)
            cmd = parts[0].upper()

            if cmd == "LIST":
                # Return online users
                with clients_lock:
                    names = " ".join(sorted(clients.keys()))
                client.send_line(f"USERLIST {names}")

            elif cmd == "MSG":
                if len(parts) < 3:
                    client.send_line("ERROR Usage: MSG <recipient> <message>")
                    continue
                recipient = parts[1]
                message_text = parts[2]

                with clients_lock:
                    target = clients.get(recipient)

                if target is None:
                    client.send_line(f"ERROR No such user: {recipient}")
                    continue

                if VERBOSE:
                    log(f"{username} -> {recipient}: {preview(message_text)}")

                sent_counts[recipient] = sent_counts.get(recipient, 0) + 1
                if (TAMPER_RATE > 0 and sent_counts[recipient] > TAMPER_AFTER
                        and random.random() < TAMPER_RATE):
                    message_text, what = tamper(message_text)
                    log(f"TAMPERED {username} -> {recipient}: {what}")

                # Deliver message to recipient
                if target.send_line(f"FROM {username} {message_text}"):
                    if REPLAY_AFTER is not None and sent_counts[recipient] > REPLAY_AFTER:
                        target.send_line(f"FROM {username} {message_text}")
                        log(f"REPLAYED {username} -> {recipient} (message #{sent_counts[recipient]})")
                    # Optional: ack
                    client.send_line("INFO Message sent.")
                    if RELAY_VIEW:
                        client.send_line(f"INFO RELAY-VIEW {username} -> {recipient}: {message_text}")
                else:
                    client.send_line("ERROR Failed to deliver message.")

            elif cmd == "QUIT":
                client.send_line("INFO Goodbye.")
                break

            else:
                client.send_line("ERROR Unknown command.")

    except LineTooLong:
        log(f"Client {addr} ({username}) sent a line over {MAX_LINE_CHARS} chars; disconnecting")
        client.send_line(f"ERROR Line too long (max {MAX_LINE_CHARS} characters). Disconnecting.")
    except UnicodeDecodeError:
        log(f"Client {addr} ({username}) sent invalid UTF-8; disconnecting")
        client.send_line("ERROR Invalid UTF-8 (encode binary data as base64 or hex). Disconnecting.")
    except (ConnectionError, socket.timeout):
        pass  # client vanished (reset/closed); treated as a normal disconnect
    except Exception as e:
        # Server-side debug
        log(f"Error with client {addr}: {e}")
    finally:
        # Cleanup on disconnect
        if username is not None:
            with clients_lock:
                if clients.get(username) is client:
                    del clients[username]
            log(f"{username} disconnected")
            broadcast_info(f"{username} has left the chat.")

        try:
            conn.close()
        except Exception:
            pass
        with active_lock:
            active_connections -= 1


def main():
    global VERBOSE, RELAY_VIEW, TAMPER_RATE, TAMPER_AFTER, REPLAY_AFTER, active_connections

    parser = argparse.ArgumentParser(description="Simple chat relay server")
    parser.add_argument("--host", default=DEFAULT_HOST,
                        help=f"interface to listen on (default {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"TCP port (default {DEFAULT_PORT})")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="log the contents of every relayed message (operator use)")
    parser.add_argument("--relay-view", action="store_true",
                        help="send each sender a copy of what the relay forwarded")
    parser.add_argument("--tamper", action="store_true",
                        help="malicious relay: modify relayed messages")
    parser.add_argument("--tamper-rate", type=float, default=1.0,
                        help="fraction of messages to modify with --tamper (default 1.0)")
    parser.add_argument("--tamper-after", type=int, default=0,
                        help="with --tamper, leave each sender's first N messages "
                             "to each recipient untouched (default 0)")
    parser.add_argument("--replay-after", type=int, default=None, metavar="N",
                        help="replaying relay: after each sender's first N messages "
                             "to each recipient, deliver every message twice")
    args = parser.parse_args()

    VERBOSE = args.verbose
    RELAY_VIEW = args.relay_view
    TAMPER_RATE = args.tamper_rate if args.tamper else 0.0
    TAMPER_AFTER = max(0, args.tamper_after)
    REPLAY_AFTER = None if args.replay_after is None else max(0, args.replay_after)

    log(f"Starting relay server on {args.host}:{args.port}")
    if VERBOSE:
        log("Verbose mode: relayed messages will be printed")
    if TAMPER_RATE > 0:
        log(f"*** TAMPER MODE: modifying {TAMPER_RATE:.0%} of relayed messages"
            f" after the first {TAMPER_AFTER} per sender/recipient ***")
    if RELAY_VIEW:
        log("Relay-view mode: senders get a copy of what the relay forwarded")
    if REPLAY_AFTER is not None:
        log(f"*** REPLAY MODE: delivering every message twice"
            f" after the first {REPLAY_AFTER} per sender/recipient ***")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((args.host, args.port))
        s.listen()
        log("Listening for connections...")

        while True:
            try:
                conn, addr = s.accept()
            except OSError as e:
                # e.g. out of file descriptors: back off instead of crashing
                log(f"accept() failed: {e}")
                time.sleep(1)
                continue

            with active_lock:
                full = active_connections >= MAX_CONNECTIONS
                if not full:
                    active_connections += 1
            if full:
                log(f"Refusing {addr[0]}:{addr[1]}: {MAX_CONNECTIONS} connections already open")
                try:
                    conn.sendall(b"ERROR Server full. Try again later.\n")
                    conn.close()
                except OSError:
                    pass
                continue

            log(f"New connection from {addr[0]}:{addr[1]}")
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()


if __name__ == "__main__":
    main()
