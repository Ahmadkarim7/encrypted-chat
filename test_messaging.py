import pytest
from handshake import SessionKeys
from messaging import SecureChannel
from wire import b64, encode, decode

@pytest.mark.xfail(raises=NotImplementedError, strict=False, reason='Starter stub; remove marker when implemented')
def test_message_roundtrip_and_replay():
    sid = b64(b's'*32)
    a = SecureChannel('alice', SessionKeys('bob', sid, b'a'*32, b'b'*32))
    b = SecureChannel('bob', SessionKeys('alice', sid, b'b'*32, b'a'*32))
    packet = a.encrypt('hello')
    assert b.decrypt(packet) == ('CHAT', 'hello')
    with pytest.raises(ValueError):
        b.decrypt(packet)

def test_wire_roundtrip():
    packet = {'type':'DATA','seq':0,'ct':'abc'}
    assert decode(encode(packet)) == packet
