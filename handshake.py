import hashlib
import hmac
import os
import time
from dataclasses import dataclass
from threading import RLock
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from identity import Identity
from wire import canonical, b64, unb64, valid_username


# protocol constants
PROTOCOL_PREFIX = b"E2EE1 "
HELLO_PREFIX = b"E2EE1 HELLO:"
REPLY_PREFIX = b"E2EE1 REPLY:"
FINISH_PREFIX = b"E2EE1 FINISH:"
FINISH_CONFIRM_PREFIX = b"E2EE1 FINISH:"
ACK_CONFIRM_PREFIX = b"E2EE1 ACK:"

SESSION_KEY_INFO = b"E2EE1 session keys"

SID_BYTES = 32
PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64
SESSION_KEY_BYTES = 32

PENDING_TIMEOUT = 60.0

# Public session object

@dataclass(frozen=True)
class SessionKeys:
    """Directional keys for an established session."""

    peer: str
    session_id: str
    send_key: bytes
    recv_key: bytes


# Cryptographic helpers

def generate_ephemeral():
    """Generate a fresh X25519 private/public key pair."""
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_key, public_key


def derive_keys(shared_secret: bytes, transcript: bytes) -> tuple:
    """Derive four 32-byte keys from the X25519 shared secret.

    Return order:
        initiator-to-responder encryption key
        responder-to-initiator encryption key
        initiator confirmation key
        responder confirmation key
    """
    if not isinstance(shared_secret, bytes) or len(shared_secret) != 32:
        raise ValueError("Invalid X25519 shared secret")

    if shared_secret == bytes(32):
        raise ValueError("Invalid all-zero X25519 shared secret")

    salt = hashlib.sha256(transcript).digest()

    material = HKDF(
        algorithm=hashes.SHA256(),
        length=128,
        salt=salt,
        info=SESSION_KEY_INFO,
    ).derive(shared_secret)

    return (
        material[0:32],
        material[32:64],
        material[64:96],
        material[96:128],
    )


def make_confirmation(key: bytes, label: bytes, transcript: bytes) -> bytes:
    """Create a transcript-bound HMAC confirmation."""
    return hmac.digest(key, label + transcript, "sha256")


def verify_confirmation(
    key: bytes,
    label: bytes,
    transcript: bytes,
    received: bytes,
) -> None:
    """Verify a transcript-bound HMAC confirmation."""
    expected = make_confirmation(key, label, transcript)

    if not hmac.compare_digest(expected, received):
        raise ValueError("Invalid handshake confirmation")


def decode_field(value, expected_length: int, field_name: str) -> bytes:
    """Decode and validate a canonical Base64 field."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a Base64 string")

    try:
        decoded = unb64(value)
    except Exception as exc:
        raise ValueError(f"Invalid Base64 in {field_name}") from exc

    if len(decoded) != expected_length:
        raise ValueError(f"Invalid length for {field_name}")

    # Require canonical Base64 encoding.
    if b64(decoded) != value:
        raise ValueError(f"Non-canonical Base64 in {field_name}")

    return decoded


def unsigned(packet: dict) -> dict:
    """Return a copy of a packet without its signature."""
    return {key: value for key, value in packet.items() if key != "sig"}


def make_transcript(hello: dict, reply: dict) -> bytes:
    """Create the canonical transcript shared by both parties."""
    return canonical({
        "hello": unsigned(hello),
        "reply": unsigned(reply),
    })



# Handshake implementation

class Handshake:
    """Manages authenticated E2EE1 handshakes with one or more peers."""

    def __init__(
        self,
        identity: Identity,
        timeout: float = PENDING_TIMEOUT,
    ):
        if not isinstance(identity, Identity):
            raise TypeError("identity must be an Identity instance")

        if not valid_username(identity.username):
            raise ValueError("Invalid local username")

        if timeout <= 0:
            raise ValueError("timeout must be positive")

        self.identity = identity
        self.username = identity.username
        self.timeout = float(timeout)

        # At most one pending handshake per peer
        self.pending = {}

        # Established sessions, indexed by peer username
        self.active = {}

        # Session IDs already used/observed by this instance
        self.seen_sids = set()

        self._lock = RLock()

    
    # Internal validation + utility methods

    def _sign(self, data: bytes) -> bytes:
        return self.identity.sign(data)

    @staticmethod
    def _verify(public_key: bytes, data: bytes, signature: bytes):
        try:
            Identity.verify(public_key, data, signature)
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise ValueError("Invalid handshake signature") from exc

    def _trust_peer(self, username: str, public_key: bytes):
        """Pin a peer only after their signature has been verified."""
        self.identity.check_peer(username, public_key)

    def _new_session_id(self) -> str:
        sid = b64(os.urandom(SID_BYTES))

        if sid in self.seen_sids:
            raise RuntimeError("Unexpected session ID collision")

        self.seen_sids.add(sid)
        return sid

    def _expire_pending(self):
        """Remove pending handshakes that have exceeded the timeout."""
        now = time.monotonic()
        expired = []

        for peer, state in self.pending.items():
            if now - state["created"] > self.timeout:
                expired.append(peer)

        for peer in expired:
            self.pending.pop(peer, None)

    def _validate_header(self, packet: dict, expected_type: str):
        if not isinstance(packet, dict):
            raise ValueError("Handshake packet must be an object")

        if packet.get("type") != expected_type:
            raise ValueError("Unexpected handshake message type")

        sender = packet.get("from")
        recipient = packet.get("to")
        sid = packet.get("sid")

        if not valid_username(sender):
            raise ValueError("Invalid sender username")

        if not valid_username(recipient):
            raise ValueError("Invalid recipient username")

        if sender == self.username:
            raise ValueError("Received a message claiming to be from self")

        if recipient != self.username:
            raise ValueError("Handshake message addressed to another user")

        decode_field(sid, SID_BYTES, "sid")

        return sender, sid

    @staticmethod
    def _check_fields(packet: dict, expected: set):
        if set(packet.keys()) != expected:
            raise ValueError("Unexpected or missing handshake fields")

    def _derive_shared(self, private_key, peer_public_bytes: bytes) -> bytes:
        try:
            peer_public = x25519.X25519PublicKey.from_public_bytes(
                peer_public_bytes
            )
            shared = private_key.exchange(peer_public)
        except (ValueError, TypeError) as exc:
            raise ValueError("Invalid X25519 public key or exchange") from exc

        if shared == bytes(32):
            raise ValueError("Invalid all-zero X25519 shared secret")

        return shared

    def _make_session(
        self,
        peer: str,
        sid: str,
        keys: tuple,
        role: str,
    ) -> SessionKeys:
        i_to_r, r_to_i, _, _ = keys

        if role == "I":
            return SessionKeys(
                peer=peer,
                session_id=sid,
                send_key=i_to_r,
                recv_key=r_to_i,
            )

        if role == "R":
            return SessionKeys(
                peer=peer,
                session_id=sid,
                send_key=r_to_i,
                recv_key=i_to_r,
            )

        raise ValueError("Invalid handshake role")

    def _check_no_active_session(self, peer: str):
        if peer in self.active:
            raise ValueError("An active session already exists with this peer")

    
    # Initiator -  begin a handshake

    def start(self, peer: str) -> dict:
        """Start a handshake and return the HELLO packet to send."""
        with self._lock:
            self._expire_pending()

            if not valid_username(peer) or peer == self.username:
                raise ValueError("Invalid peer username")

            self._check_no_active_session(peer)

            if peer in self.pending:
                raise ValueError("A handshake is already pending with this peer")

            sid = self._new_session_id()
            ephemeral_private, ephemeral_public = generate_ephemeral()

            hello = {
                "type": "HELLO",
                "from": self.username,
                "to": peer,
                "sid": sid,
                "id": b64(self.identity.public_bytes()),
                "eph": b64(ephemeral_public),
            }

            hello["sig"] = b64(
                self._sign(HELLO_PREFIX + canonical(unsigned(hello)))
            )

            self.pending[peer] = {
                "role": "I",
                "stage": "WAIT_REPLY",
                "sid": sid,
                "hello": hello,
                "ephemeral_private": ephemeral_private,
                "created": time.monotonic(),
            }

            return hello

    # Receive + process handshake messages

    def receive(self, packet: dict):
        """Process a received handshake packet.

        Returns:
            (outgoing_packet, established_session)

        Either value may be None. For example:
            HELLO  -> (REPLY, None)
            REPLY  -> (FINISH, None)
            FINISH -> (ACK, responder_session)
            ACK    -> (None, initiator_session)

        The caller is responsible for sending any returned packet.
        """
        with self._lock:
            self._expire_pending()

            if not isinstance(packet, dict):
                raise ValueError("Handshake packet must be an object")

            message_type = packet.get("type")

            if message_type == "HELLO":
                return self._receive_hello(packet)

            if message_type == "REPLY":
                return self._receive_reply(packet)

            if message_type == "FINISH":
                return self._receive_finish(packet)

            if message_type == "ACK":
                return self._receive_ack(packet)

            raise ValueError("Unknown handshake message type")

    # Responder: Receive HELLO, send reply 

    def _receive_hello(self, packet: dict):
        expected = {
            "type", "from", "to", "sid", "id", "eph", "sig"
        }
        self._check_fields(packet, expected)

        peer, sid = self._validate_header(packet, "HELLO")

        self._check_no_active_session(peer)

        if sid in self.seen_sids:
            raise ValueError("Replayed or reused session ID")

        peer_identity = decode_field(
            packet["id"], PUBLIC_KEY_BYTES, "id"
        )
        peer_ephemeral = decode_field(
            packet["eph"], PUBLIC_KEY_BYTES, "eph"
        )
        signature = decode_field(
            packet["sig"], SIGNATURE_BYTES, "sig"
        )

        # Authenticate HELLO before trusting/pinning the identity key
        self._verify(
            peer_identity,
            HELLO_PREFIX + canonical(unsigned(packet)),
            signature,
        )
        self._trust_peer(peer, peer_identity)

        # Simultaneous initiation:
        # The smaller username remains the initiator
        existing = self.pending.get(peer)

        if existing is not None:
            if existing["role"] == "R":
                raise ValueError("A responder handshake is already pending")

            if self.username < peer:
                raise ValueError("Simultaneous initiation: keep local handshake")

            # Our username is larger, so abandon our outgoing attempt
            self.pending.pop(peer, None)

        ephemeral_private, ephemeral_public = generate_ephemeral()
        shared_secret = self._derive_shared(
            ephemeral_private,
            peer_ephemeral,
        )

        reply = {
            "type": "REPLY",
            "from": self.username,
            "to": peer,
            "sid": sid,
            "id": b64(self.identity.public_bytes()),
            "eph": b64(ephemeral_public),
        }

        transcript = make_transcript(packet, reply)

        reply["sig"] = b64(
            self._sign(REPLY_PREFIX + transcript)
        )

        keys = derive_keys(shared_secret, transcript)

        # The responder no longer needs its ephemeral private key
        ephemeral_private = None
        shared_secret = None

        self.seen_sids.add(sid)

        self.pending[peer] = {
            "role": "R",
            "stage": "WAIT_FINISH",
            "sid": sid,
            "hello": packet,
            "reply": reply,
            "transcript": transcript,
            "keys": keys,
            "peer_identity": peer_identity,
            "created": time.monotonic(),
        }

        return reply, None

    # Initiator - receive reply, send finish 

    def _receive_reply(self, packet: dict):
        expected = {
            "type", "from", "to", "sid", "id", "eph", "sig"
        }
        self._check_fields(packet, expected)

        peer, sid = self._validate_header(packet, "REPLY")

        state = self.pending.get(peer)

        if state is None:
            raise ValueError("Unexpected REPLY: no pending handshake")

        if state["role"] != "I" or state["stage"] != "WAIT_REPLY":
            raise ValueError("REPLY received in the wrong handshake state")

        if state["sid"] != sid:
            raise ValueError("REPLY session ID does not match")

        peer_identity = decode_field(
            packet["id"], PUBLIC_KEY_BYTES, "id"
        )
        peer_ephemeral = decode_field(
            packet["eph"], PUBLIC_KEY_BYTES, "eph"
        )
        signature = decode_field(
            packet["sig"], SIGNATURE_BYTES, "sig"
        )

        transcript = make_transcript(state["hello"], packet)

        # Authenticate the REPLY before trusting/pinning the peer
        self._verify(
            peer_identity,
            REPLY_PREFIX + transcript,
            signature,
        )
        self._trust_peer(peer, peer_identity)

        shared_secret = self._derive_shared(
            state["ephemeral_private"],
            peer_ephemeral,
        )
        keys = derive_keys(shared_secret, transcript)

        # Initiator no longer needs its ephemeral private key
        state["ephemeral_private"] = None
        shared_secret = None

        i_confirm_key = keys[2]
        confirmation = make_confirmation(
            i_confirm_key,
            FINISH_CONFIRM_PREFIX,
            transcript,
        )

        finish = {
            "type": "FINISH",
            "from": self.username,
            "to": peer,
            "sid": sid,
            "sig": b64(
                self._sign(FINISH_PREFIX + transcript)
            ),
            "confirm": b64(confirmation),
        }

        state["stage"] = "WAIT_ACK"
        state["reply"] = packet
        state["transcript"] = transcript
        state["keys"] = keys
        state["peer_identity"] = peer_identity

        return finish, None

    # Responder - receive FINISH, then send ACK 

    def _receive_finish(self, packet: dict):
        expected = {
            "type", "from", "to", "sid", "sig", "confirm"
        }
        self._check_fields(packet, expected)

        peer, sid = self._validate_header(packet, "FINISH")

        state = self.pending.get(peer)

        if state is None:
            raise ValueError("Unexpected FINISH: no pending handshake")

        if state["role"] != "R" or state["stage"] != "WAIT_FINISH":
            raise ValueError("FINISH received in the wrong handshake state")

        if state["sid"] != sid:
            raise ValueError("FINISH session ID does not match")

        signature = decode_field(
            packet["sig"], SIGNATURE_BYTES, "sig"
        )
        confirmation = decode_field(
            packet["confirm"], 32, "confirm"
        )

        transcript = state["transcript"]
        peer_identity = state["peer_identity"]
        keys = state["keys"]

        self._verify(
            peer_identity,
            FINISH_PREFIX + transcript,
            signature,
        )

        verify_confirmation(
            keys[2],
            FINISH_CONFIRM_PREFIX,
            transcript,
            confirmation,
        )

        ack_confirmation = make_confirmation(
            keys[3],
            ACK_CONFIRM_PREFIX,
            transcript,
        )

        ack = {
            "type": "ACK",
            "from": self.username,
            "to": peer,
            "sid": sid,
            "confirm": b64(ack_confirmation),
        }

        session = self._make_session(peer, sid, keys, "R")

        # Only establish the session after successful verification.
        self.active[peer] = session
        self.pending.pop(peer, None)

        return ack, session

    # Initiator - receieve ACK + establish session

    def _receive_ack(self, packet: dict):
        expected = {
            "type", "from", "to", "sid", "confirm"
        }
        self._check_fields(packet, expected)

        peer, sid = self._validate_header(packet, "ACK")

        state = self.pending.get(peer)

        if state is None:
            raise ValueError("Unexpected ACK: no pending handshake")

        if state["role"] != "I" or state["stage"] != "WAIT_ACK":
            raise ValueError("ACK received in the wrong handshake state")

        if state["sid"] != sid:
            raise ValueError("ACK session ID does not match")

        confirmation = decode_field(
            packet["confirm"], 32, "confirm"
        )

        keys = state["keys"]
        transcript = state["transcript"]

        verify_confirmation(
            keys[3],
            ACK_CONFIRM_PREFIX,
            transcript,
            confirmation,
        )

        session = self._make_session(peer, sid, keys, "I")

        self.active[peer] = session
        self.pending.pop(peer, None)

        return None, session

    # Session + pending state management 
    def get_session(self, peer: str) -> Optional[SessionKeys]:
        """Return an active session for a peer, or None."""
        with self._lock:
            return self.active.get(peer)

    def cancel(self, peer: str) -> bool:
        """Cancel a pending handshake with a peer.

        Returns True if a pending handshake was removed.
        """
        with self._lock:
            return self.pending.pop(peer, None) is not None

    def clear_sessions(self):
        """Clear pending and active sessions, e.g. on disconnect."""
        with self._lock:
            self.pending.clear()
            self.active.clear()
    def close_session(self, peer: str) -> None:
        """Remove the active session and pending handshake for a peer."""
        with self._lock:
            self.active.pop(peer, None)
            self.pending.pop(peer, None)