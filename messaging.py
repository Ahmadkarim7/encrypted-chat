"""Task 3: AEAD messaging and replay checks."""
from handshake import SessionKeys

class SecureChannel:
    def __init__(self, username: str, keys: SessionKeys):
        raise NotImplementedError('Task 3')

    def encrypt(self, plaintext: str, kind: str = 'CHAT') -> dict:
        """Return DATA packet; kind is CHAT or CLOSE (encrypted)."""
        raise NotImplementedError('Task 3')

    def decrypt(self, packet: dict) -> tuple[str, str]:
        """Return (kind, plaintext) only after authentication and replay checks."""
        raise NotImplementedError('Task 3')
