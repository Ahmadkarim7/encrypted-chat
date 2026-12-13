from identity import Identity
from handshake import Handshake

import copy
import pytest

# main test 
def test_handshake_roundtrip(tmp_path):
    a = Handshake(Identity('alice', tmp_path))
    b = Handshake(Identity('bob', tmp_path))

    hello = a.start('bob')
    reply, _ = b.receive(hello)
    finish, _ = a.receive(reply)
    ack, bk = b.receive(finish)
    _, ak = a.receive(ack)

    assert ak.send_key == bk.recv_key
    assert ak.recv_key == bk.send_key
    assert ak.session_id == bk.session_id
    assert ak.send_key != ak.recv_key

# test: tampered signatures 

def test_tampered_hello_signature(tmp_path):
    a = Handshake(Identity("alice", tmp_path))
    b = Handshake(Identity("bob", tmp_path))

    hello = a.start("bob")
    tampered = copy.deepcopy(hello)
    tampered["sig"] = "A" * len(tampered["sig"])

    with pytest.raises(ValueError):
        b.receive(tampered)


def test_tampered_reply_signature(tmp_path):
    a = Handshake(Identity("alice", tmp_path))
    b = Handshake(Identity("bob", tmp_path))

    hello = a.start("bob")
    reply, _ = b.receive(hello)

    tampered = copy.deepcopy(reply)
    tampered["sig"] = "A" * len(tampered["sig"])

    with pytest.raises(ValueError):
        a.receive(tampered)


def test_tampered_finish_signature(tmp_path):
    a = Handshake(Identity("alice", tmp_path))
    b = Handshake(Identity("bob", tmp_path))

    hello = a.start("bob")
    reply, _ = b.receive(hello)
    finish, _ = a.receive(reply)

    tampered = copy.deepcopy(finish)
    tampered["sig"] = "A" * len(tampered["sig"])

    with pytest.raises(ValueError):
        b.receive(tampered)

# test: tampered ephemeral keys 


def test_tampered_ephemeral_key(tmp_path):
    a = Handshake(Identity("alice", tmp_path))
    b = Handshake(Identity("bob", tmp_path))

    hello = a.start("bob")
    tampered = copy.deepcopy(hello)

    # Replace Alice's ephemeral public key with a different public key.
    tampered["eph"] = hello["id"]

    with pytest.raises(ValueError):
        b.receive(tampered)

# test: tampered FINISH confirmation 

def test_tampered_finish_confirmation(tmp_path):
    a = Handshake(Identity("alice", tmp_path))
    b = Handshake(Identity("bob", tmp_path))

    hello = a.start("bob")
    reply, _ = b.receive(hello)
    finish, _ = a.receive(reply)

    tampered = copy.deepcopy(finish)
    tampered["confirm"] = "A" * len(tampered["confirm"])

    with pytest.raises(ValueError):
        b.receive(tampered)

# test: tampered ACK confirmation 


def test_tampered_ack_confirmation(tmp_path):
    a = Handshake(Identity("alice", tmp_path))
    b = Handshake(Identity("bob", tmp_path))

    hello = a.start("bob")
    reply, _ = b.receive(hello)
    finish, _ = a.receive(reply)
    ack, _ = b.receive(finish)

    tampered = copy.deepcopy(ack)
    tampered["confirm"] = "A" * len(tampered["confirm"])

    with pytest.raises(ValueError):
        a.receive(tampered)
