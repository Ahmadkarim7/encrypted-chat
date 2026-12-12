"""Task 1: persistent Ed25519 identity and TOFU. See PROTOCOL.md."""
from pathlib import Path

class Identity:
    def __init__(self, username: str, directory: Path = Path('keys')):
        raise NotImplementedError('Task 1')

    def public_bytes(self) -> bytes:
        raise NotImplementedError('Task 1')

    def sign(self, data: bytes) -> bytes:
        raise NotImplementedError('Task 1')

    def check_peer(self, username: str, public_key: bytes) -> None:
        """Pin first key; reject changed keys. Call only after signature verification."""
        raise NotImplementedError('Task 1')

    @staticmethod
    def verify(public_key: bytes, data: bytes, signature: bytes) -> None:
        """Return normally on success; raise on invalid signature."""
        raise NotImplementedError('Task 1')

    @staticmethod
    def fingerprint(public_key: bytes) -> str:
        raise NotImplementedError('Task 1')
