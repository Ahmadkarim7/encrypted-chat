import pytest
from identity import Identity
from handshake import Handshake

@pytest.mark.xfail(raises=NotImplementedError, strict=False, reason='Starter stub; remove marker when implemented')
def test_handshake_roundtrip(tmp_path):
    a = Handshake(Identity('alice', tmp_path), 'alice')
    b = Handshake(Identity('bob', tmp_path), 'bob')
    hello = a.start('bob')
    reply, _ = b.receive('alice', hello)
    finish, _ = a.receive('bob', reply)
    ack, bk = b.receive('alice', finish)
    _, ak = a.receive('bob', ack)
    assert ak.send_key == bk.recv_key
    assert ak.recv_key == bk.send_key
    assert ak.session_id == bk.session_id
    assert ak.send_key != ak.recv_key
