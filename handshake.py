"""Task 2: signed ephemeral X25519 handshake and session lifecycle."""
from dataclasses import dataclass
from identity import Identity

@dataclass(frozen=True)
class SessionKeys:
    peer: str
    session_id: str
    send_key: bytes
    recv_key: bytes

class Handshake:
    def __init__(self, identity: Identity, username: str):
        raise NotImplementedError('Task 2')

    def start(self, peer: str) -> dict:
        """Create HELLO payload."""
        raise NotImplementedError('Task 2')

    def receive(self, peer: str, packet: dict) -> tuple[dict | None, SessionKeys | None]:
        """Process HELLO/REPLY/FINISH/ACK; return response and newly established keys."""
        raise NotImplementedError('Task 2')

    def cancel(self, peer: str) -> None:
        raise NotImplementedError('Task 2')
