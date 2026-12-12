#!/usr/bin/env python3
"""
client.py

Command-line client for the relay_server (NO CRYPTO YET).

Usage example:
    python3 client.py 167.172.239.107 5000

Once connected:
    REGISTER team3-alice
    LIST
    MSG team3-bob hello there
    QUIT

Where to add your code:
    - handle_server_line(): every line from the relay arrives here
      (INFO / ERROR / USERLIST / FROM). This is where incoming messages
      would be parsed, verified and decrypted.
    - send_loop(): every line the user types goes out here. This is where
      outgoing messages would be encrypted, and local commands added.
    The two functions run in different threads; if they share state
    (session keys, counters, ...), protect it with a threading.Lock.
"""

import os
import socket
import sys
import threading

CONNECT_TIMEOUT_SECS = 10


def handle_server_line(line: str):
    """
    Handle one line received from the relay. Right now it just prints it.

    The relay (and anyone else on it) can send you anything at any time:
    "INFO <user> has joined the chat." notices, messages from strangers,
    garbled or tampered data. Code here should reject bad input gracefully
    rather than crash.
    """
    print(f"\n{line}")


def recv_loop(sock: socket.socket):
    """
    Receive lines from the server and pass each one to handle_server_line().
    Runs in a background thread.
    """
    try:
        conn_file = sock.makefile("r", encoding="utf-8", newline="\n")
        for line in conn_file:
            line = line.rstrip("\r\n")
            try:
                handle_server_line(line)
            except Exception as e:
                # A bad message (e.g. one that fails to decrypt or parse)
                # should be reported, not end the whole session.
                print(f"\n[System] Error handling message: {type(e).__name__}: {e}")
            print("> ", end="", flush=True)
    except Exception as e:
        print(f"\n[System] Receive error: {e}")
    finally:
        print("\n[System] Disconnected from server.")
        try:
            sock.close()
        except Exception:
            pass
        # End the program; the main thread is blocked waiting for input()
        sys.stdout.flush()
        os._exit(0)


def send_loop(sock: socket.socket):
    """
    Read user input and send it to the server.
    """
    try:
        while True:
            msg = input("> ")
            # Allow local shortcut /quit
            if msg.strip().lower() in {"/quit", "quit", "exit"}:
                sock.sendall(b"QUIT\n")
                break

            # Always send as a full line
            msg_line = msg.strip() + "\n"
            sock.sendall(msg_line.encode("utf-8"))
    except (EOFError, KeyboardInterrupt):
        print("\n[System] Exiting...")
        try:
            sock.sendall(b"QUIT\n")
        except Exception:
            pass
    except OSError:
        # The connection was already closed (e.g. the server went away)
        print("[System] Connection is closed. Exiting.")
    finally:
        try:
            sock.close()
        except Exception:
            pass


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 client.py <server_host> <server_port>")
        sys.exit(1)

    server_host = sys.argv[1]
    server_port = int(sys.argv[2])

    print(f"[System] Connecting to {server_host}:{server_port} ...")
    try:
        sock = socket.create_connection((server_host, server_port),
                                        timeout=CONNECT_TIMEOUT_SECS)
    except OSError as e:
        print(f"[System] Could not connect: {e}")
        print("[System] Check the address and port. If you are on a network that blocks "
              "this port, try another network or run a local relay (see the README).")
        sys.exit(1)
    sock.settimeout(None)
    print("[System] Connected.")

    # Start receiver thread
    t = threading.Thread(target=recv_loop, args=(sock,), daemon=True)
    t.start()

    # This will block until user quits
    send_loop(sock)


if __name__ == "__main__":
    main()
