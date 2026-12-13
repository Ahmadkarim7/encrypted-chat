#!/usr/bin/env python3
"""End-to-end encrypted terminal client for the original relay."""
import socket
import sys
import threading
from identity import Identity
from handshake import Handshake
from messaging import SecureChannel
from wire import encode, decode, valid_username


class ChatClient:
    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.RLock()
        self.identity = None
        self.handshake = None
        self.registering = None
        self.channels = {}
        self.closed = threading.Event()

    def send_line(self, line):
        data = (line + '\n').encode('utf-8')
        if len(data) >= 65536 or '\n' in line or '\r' in line:
            raise ValueError('Invalid or oversized outgoing line')
        with self.lock:
            self.sock.sendall(data)

    def send_packet(self, peer, packet):
        self.send_line(f'MSG {peer} {encode(packet)}')

    def drop_session(self, peer):
        self.channels.pop(peer, None)
        self.handshake.close_session(peer)

    def handle_server_line(self, line):
        with self.lock:
            if line.startswith('INFO Registered as '):
                username = line.removeprefix('INFO Registered as ')
                if self.identity is not None or username != self.registering:
                    raise ValueError('Unexpected registration response')
                self.identity = Identity(username)
                self.handshake = Handshake(self.identity)
                self.registering = None
                print(f'\n[System] Registered as {username}', flush=True)
                print('[System] Fingerprint:', self.identity.fingerprint(self.identity.public_bytes()), flush=True)
                return
            if line.startswith('ERROR '):
                if self.identity is None:
                    self.registering = None
                print('\n' + repr(line), flush=True)
                return
            if not line.startswith('FROM '):
                # Notices are not authenticated; never use them to change sessions.
                print('\n' + repr(line), flush=True)
                return
            if self.handshake is None:
                raise ValueError('Register first')
            parts = line.split(' ', 2)
            if len(parts) != 3:
                raise ValueError('Malformed relay message')
            _, peer, payload = parts
            packet = decode(payload)
            if not valid_username(peer) or packet.get('from') != peer or packet.get('to') != self.identity.username:
                raise ValueError('Routing identity mismatch')
            kind = packet.get('type')
            if kind in ('HELLO', 'REPLY', 'FINISH', 'ACK'):
                if peer in self.channels:
                    raise ValueError('Session already active')
                response, keys = self.handshake.receive(packet)
                try:
                    if response is not None:
                        self.send_packet(peer, response)
                    if keys is not None:
                        self.channels[peer] = SecureChannel(self.identity.username, keys)
                        print(f'\n[Secure] Session established with {peer}; ID: {keys.session_id}', flush=True)
                except Exception:
                    self.drop_session(peer)
                    raise
            elif kind == 'DATA':
                channel = self.channels.get(peer)
                if channel is None:
                    raise ValueError('No active secure session')
                message_kind, text = channel.decrypt(packet)
                if message_kind == 'CLOSE':
                    self.drop_session(peer)
                    print(f'\n[Secure] Session closed by {peer}', flush=True)
                else:
                    print(f'\n[Secure] {peer}: {text!r}', flush=True)
            else:
                raise ValueError('Unknown packet type')

    def handle_command(self, line):
        parts = line.strip().split(maxsplit=2)
        if not parts:
            return True
        command = parts[0].upper()
        with self.lock:
            if command in ('QUIT', '/QUIT', 'EXIT') and len(parts) == 1:
                self.send_line('QUIT')
                return False
            if command == 'REGISTER' and len(parts) == 2:
                if self.identity is not None or self.registering is not None:
                    raise ValueError('Already registered or awaiting registration')
                if not valid_username(parts[1]):
                    raise ValueError('Invalid username')
                self.registering = parts[1]
                self.send_line('REGISTER ' + parts[1])
                return True
            if self.handshake is None:
                raise ValueError('Register first')
            if command == 'LIST' and len(parts) == 1:
                self.send_line('LIST')
            elif command == '/SECURE' and len(parts) == 2:
                peer = parts[1]
                packet = self.handshake.start(peer)
                try:
                    self.send_packet(peer, packet)
                except Exception:
                    self.handshake.cancel(peer)
                    raise
                print(f'[Secure] Starting handshake with {peer}', flush=True)
            elif command == 'MSG' and len(parts) == 3:
                peer, text = parts[1:]
                if peer not in self.channels:
                    raise ValueError('No secure session; use /secure first')
                self.send_packet(peer, self.channels[peer].encrypt(text))
                print('[Secure] Encrypted message sent', flush=True)
            elif command == '/CLOSE' and len(parts) == 2:
                peer = parts[1]
                if peer not in self.channels:
                    raise ValueError('No active session')
                self.send_packet(peer, self.channels[peer].encrypt('', 'CLOSE'))
                self.drop_session(peer)
                print(f'[Secure] Session closed with {peer}', flush=True)
            else:
                raise ValueError('Use REGISTER, LIST, /secure, MSG, /close or QUIT')
        return True

    def recv_loop(self):
        try:
            with self.sock.makefile('r', encoding='utf-8') as stream:
                for line in stream:
                    try:
                        self.handle_server_line(line.rstrip('\r\n'))
                    except Exception as exc:
                        print(f'\n[Rejected] {str(exc)!r}', flush=True)
        except (OSError, UnicodeError) as exc:
            print(f'\n[System] Receive error: {exc}', flush=True)
        finally:
            self.cleanup()
            print('\n[System] Disconnected. Press Enter to exit.', flush=True)

    def cleanup(self):
        with self.lock:
            self.closed.set()
            self.channels.clear()
            if self.handshake is not None:
                self.handshake.clear_sessions()
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()

    def send_loop(self):
        try:
            while not self.closed.is_set():
                line = input('> ')
                if self.closed.is_set():
                    break
                try:
                    if not self.handle_command(line):
                        break
                except ValueError as exc:
                    print(f'[System] {exc}', flush=True)
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        finally:
            self.cleanup()


def main():
    if len(sys.argv) != 3:
        print('Usage: python3 client.py <server_host> <server_port>')
        return
    try:
        sock = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=10)
    except (OSError, ValueError) as exc:
        print(f'[System] Connection failed: {exc}')
        return
    sock.settimeout(None)
    print('[System] Connected.', flush=True)
    client = ChatClient(sock)
    threading.Thread(target=client.recv_loop, daemon=True).start()
    client.send_loop()


if __name__ == '__main__':
    main()
