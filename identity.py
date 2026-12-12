"""Task 1: persistent Ed25519 identity and TOFU. See PROTOCOL.md."""
from pathlib import Path
import base64
import hashlib
import json
import os
import tempfile
from pathlib import Path

# import the cryptographic library to generate and veridy keys.
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
Ed25519PrivateKey,
Ed25519PublicKey,

)

from cryptography.hazmat.primitives import serialization

# Import the username validation function from the shared wire.py file.
from wire import valid_username


# the helper function for safely writing files.
# temporary file are created before replacing the destination file.
# this prevents partially written files if the program is interrupted.
def _atomic_write(path: Path, data: bytes) -> None:
    fd, temp_name = tempfile.mkstemp(dir=path.parent)

    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

        # restricts file permissions to the owner on supported systems.
        # windows uses its own filesystem permission system.
        if os.name != "nt":
            os.chmod(temp_name, 0o600)

        # Replace the destination file with the completed temporary file.
        os.replace(temp_name, path)

    finally:
        # Remove the temp file if it still exists.
        if os.path.exists(temp_name):
            os.unlink(temp_name)


# helper function to ensure a public key is valid in type and length.
# Ed25519 public keys must contain exactly 32 bytes.
def _validate_public_key(public_key: bytes) -> None:
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("Invalid Ed25519 public key")


class Identity:

    # Step 1: Generate or load a user's permanent identity.
    def __init__(self, username: str, directory: Path = Path('keys')):

        # Reject invalid usernames using the shared validation function.
        if not valid_username(username):
            raise ValueError("Invalid username")

        self.username = username
        self.directory = Path(directory)

        #create the key storage directory if it does not exist.
        self.directory.mkdir(parents=True, exist_ok=True)

        #hash the username to create a safe filename.
        #each username has its own identity and known-peer files.
        user_hash = hashlib.sha256(
            username.encode("utf-8")
        ).hexdigest()

        #store the private key and trusted peer keys separately.
        self.key_path = self.directory / f"{user_hash}.key"
        self.peers_path = self.directory / f"{user_hash}.peers.json"

        try:
            #attempt to read an existing private key.
            private_bytes = self.key_path.read_bytes()

        except FileNotFoundError:

            #if no private key exists, generate a new Ed25519 key.
            self.private_key = Ed25519PrivateKey.generate()

            # Convert the private key into raw bytes for local storage.
            # The private key is not encrypted at rest.
            private_bytes = self.private_key.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )

            #save the private key using an atomic write.
            _atomic_write(self.key_path, private_bytes)

        else:

            #load the existing private key instead of generating another.
            #this allows the user to keep the same identity after restarting.
            #corrupt key raises an error instead of being replaced.
            self.private_key = Ed25519PrivateKey.from_private_bytes(
                private_bytes
            )

    # Step 2:retrieve the user's public key.
    def public_bytes(self) -> bytes:

        # Derive the public key from the private key.
        # Return the public key as 32 raw bytes.
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    # Step 3:digitally sign data.
    def sign(self, data: bytes) -> bytes:

        # Use the private key to create a digital signature.
        # Other users can verify this signature using the public key.
        return self.private_key.sign(data)

    # Step 4: Implement Trust on First Use (TOFU).
    def check_peer(self, username: str, public_key: bytes) -> None:

        #this function must only be called after signature verification.

        #validate the peer's username and public key.
        if not valid_username(username):
            raise ValueError("Invalid peer username")

        _validate_public_key(public_key)

        try:
            # Load previously trusted peers from the local JSON file.
            peers = json.loads(
                self.peers_path.read_text(encoding="utf-8")
            )

        except FileNotFoundError:

            #if no trust file exists, start with an empty dictionary.
            peers = {}

        # Make sure the known-peer store contains a dictionary.
        if not isinstance(peers, dict):
            raise ValueError("Invalid known-peer store")

        #validate existing records before trusting or modifying them.
        for name, stored_key in peers.items():

            if not valid_username(name) or not isinstance(stored_key, str):
                raise ValueError("Invalid known-peer record")

            _validate_public_key(
                base64.b64decode(stored_key, validate=True)
            )

        #convert the raw public key into Base64 for JSON storage.
        #base64 is an encoding method, not encryption.
        encoded_key = base64.b64encode(public_key).decode("ascii")

        #check whether this peer has already been trusted.
        if username in peers:

            #reject the connection if the peer's public key has changed.
            #this helps detect possible impersonation or MITM attacks.
            if peers[username] != encoded_key:
                raise ValueError(
                    f"Identity key changed for {username}"
                )

            #accept the peer if their public key matches the stored key.
            return

        # First contact: store the peer's public key.
        # TOFU assumes the first key is genuine unless verified separately.
        peers[username] = encoded_key

        # Save the updated list of trusted peers.
        _atomic_write(
            self.peers_path,
            json.dumps(peers, indent=4).encode("utf-8"),
        )

    # Step 5:verify a digital signature.
    @staticmethod
    def verify(public_key: bytes, data: bytes, signature: bytes) -> None:

        #check the public key's type and length.
        _validate_public_key(public_key)

        #reconstruct the Ed25519 public key from raw bytes.
        key = Ed25519PublicKey.from_public_bytes(public_key)

        #verify that the signature matches the data and public key.
        #an invalid signature raises an exception.
        key.verify(signature, data)

    # Step 6:generate a public key fingerprint.
    @staticmethod
    def fingerprint(public_key: bytes) -> str:

        # Validate the public key before hashing it.
        _validate_public_key(public_key)

        #generate a SHA-256 hash of public key.
        #return the fingerprint as a 64-character hexadecimal string.
        #users can compare fingerprints through a trusted separate channel.
        return hashlib.sha256(public_key).hexdigest()
