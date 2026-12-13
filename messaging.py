"""Task 3: AES-GCM messaging and replay protection."""
import json
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from handshake import SessionKeys
from wire import canonical, b64, unb64, valid_username

MAX_SEQ = 2**96 - 1


class SecureChannel:
    def __init__(self, username: str, keys: SessionKeys):
        if not valid_username(username) or not valid_username(keys.peer) or username == keys.peer:
            raise ValueError("Invalid session usernames")
        if len(keys.send_key) != 32 or len(keys.recv_key) != 32:
            raise ValueError("Expected 256-bit session keys")
        if keys.send_key == keys.recv_key:
            raise ValueError("Directional keys must differ")
        self.username = username
        self.keys = keys
        self.sender = AESGCM(keys.send_key)
        self.receiver = AESGCM(keys.recv_key)
        self.send_seq = 0
        self.recv_seq = -1

    def encrypt(self, plaintext: str, kind: str = 'CHAT') -> dict:
        if kind not in ('CHAT', 'CLOSE') or not isinstance(plaintext, str):
            raise ValueError("Invalid message payload")
        if self.send_seq > MAX_SEQ:
            raise ValueError("Counter exhausted; establish a new session")
        header = {
            'type': 'DATA',
            'from': self.username,
            'to': self.keys.peer,
            'sid': self.keys.session_id,
            'seq': self.send_seq,
        }
        nonce = self.send_seq.to_bytes(12, 'big')
        payload = canonical({'kind': kind, 'text': plaintext})
        ciphertext = self.sender.encrypt(nonce, payload, canonical(header))
        self.send_seq += 1
        return {**header, 'ct': b64(ciphertext)}

    def decrypt(self, packet: dict) -> tuple[str, str]:
        if not isinstance(packet, dict) or set(packet) != {'type', 'from', 'to', 'sid', 'seq', 'ct'}:
            raise ValueError("Invalid DATA packet")
        if (packet['type'] != 'DATA' or packet['from'] != self.keys.peer
                or packet['to'] != self.username or packet['sid'] != self.keys.session_id):
            raise ValueError("Wrong peer or session")
        seq = packet['seq']
        if type(seq) is not int or not 0 <= seq <= MAX_SEQ:
            raise ValueError("Invalid sequence number")
        if seq <= self.recv_seq:
            raise ValueError("Replay or old message detected")
        header = {k: v for k, v in packet.items() if k != 'ct'}
        ciphertext = unb64(packet['ct'])
        if b64(ciphertext) != packet['ct']:
            raise ValueError("Invalid ciphertext encoding")
        nonce = seq.to_bytes(12, 'big')
        try:
            plaintext = self.receiver.decrypt(nonce, ciphertext, canonical(header))
        except InvalidTag as exc:
            raise ValueError("Authentication failed: message tampered with") from exc
        payload = json.loads(plaintext)
        if (not isinstance(payload, dict) or set(payload) != {'kind', 'text'}
                or payload['kind'] not in ('CHAT', 'CLOSE')
                or not isinstance(payload['text'], str)):
            raise ValueError("Invalid authenticated payload")
        self.recv_seq = seq
        return payload['kind'], payload['text']
