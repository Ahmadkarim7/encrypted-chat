
import pytest
from identity import Identity
from cryptography.exceptions import InvalidSignature

def test_identity_roundtrip(tmp_path):
    a = Identity('alice', tmp_path)
    public = a.public_bytes()
    assert len(public) == 32
    Identity.verify(public, b'hello', a.sign(b'hello'))
    assert Identity('alice', tmp_path).public_bytes() == public
    assert Identity('bob', tmp_path).public_bytes() != public


# test edited and incorrect public keys.
def test_invalid_signature(tmp_path):
    a = Identity("alice", tmp_path)
    b = Identity("bob", tmp_path)
    signature = a.sign(b'hello')

    with pytest.raises(InvalidSignature):
        Identity.verify(a.public_bytes(), b"changed", signature)

    with pytest.raises(InvalidSignature):
        Identity.verify(b.public_bytes(), b"hello", signature)


#test that trusted peer keys persists after reopen.
def test_tofu(tmp_path):
    a = Identity("alice", tmp_path)
    b = Identity("bob", tmp_path)

    a.check_peer("bob", b.public_bytes())
    Identity("alice", tmp_path).check_peer("bob", b.public_bytes())


# test that changed keys are rejected without replacing the original.
def test_changed_key(tmp_path):
    a = Identity('alice', tmp_path)
    b = Identity('bob', tmp_path)
    c = Identity('charlie', tmp_path)

    a.check_peer("bob", b.public_bytes())

    with pytest.raises(ValueError, match="Identity key changed"):
        a.check_peer("bob", c.public_bytes())

    #confirm the original key is still trusted.
    Identity("alice", tmp_path).check_peer("bob", b.public_bytes())


# test fingerprint consistency and invalid input.
def test_fingerprint(tmp_path):
    a = Identity("alice", tmp_path)
    b = Identity("bob", tmp_path)

    fingerprint = Identity.fingerprint(a.public_bytes())

    assert len(fingerprint) == 64
    assert fingerprint == Identity.fingerprint(a.public_bytes())
    assert fingerprint != Identity.fingerprint(b.public_bytes())

    with pytest.raises(ValueError):
        Identity.fingerprint(b'invaild')
