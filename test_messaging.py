import pytest
from handshake import SessionKeys
from messaging import SecureChannel
from wire import b64, encode, decode


# Test 1: Encryption, decryption and replay protection
def test_message_roundtrip_and_replay():
    sid = b64(b's'*32)

    a = SecureChannel('alice', SessionKeys('bob', sid, b'a'*32, b'b'*32))
    b = SecureChannel('bob', SessionKeys('alice', sid, b'b'*32, b'a'*32))

    packet = a.encrypt('hello')

    assert b.decrypt(packet) == ('CHAT', 'hello')

    with pytest.raises(ValueError):
        b.decrypt(packet)


# Test 2: Wire encoding and decoding
def test_wire_roundtrip():
    packet = {'type': 'DATA', 'seq': 0, 'ct': 'abc'}

    assert decode(encode(packet)) == packet


# Test 3: Communication in both directions
def test_bidirectional_messaging():
    sid = b64(b's'*32)

    a = SecureChannel('alice', SessionKeys('bob', sid, b'a'*32, b'b'*32))
    b = SecureChannel('bob', SessionKeys('alice', sid, b'b'*32, b'a'*32))

    assert b.decrypt(a.encrypt('Hello Bob')) == ('CHAT', 'Hello Bob')
    assert a.decrypt(b.encrypt('Hello Alice')) == ('CHAT', 'Hello Alice')


# Test 4: Detect modified ciphertext
def test_tampered_message():
    sid = b64(b's'*32)

    a = SecureChannel('alice', SessionKeys('bob', sid, b'a'*32, b'b'*32))
    b = SecureChannel('bob', SessionKeys('alice', sid, b'b'*32, b'a'*32))

    packet = a.encrypt('Hello')

    # Simulate an attacker modifying the ciphertext
    packet['ct'] = b64(b'x'*32)

    with pytest.raises(ValueError):
        b.decrypt(packet)


# Test 5: Check sequence number progression
def test_sequence_numbers():
    sid = b64(b's'*32)

    a = SecureChannel('alice', SessionKeys('bob', sid, b'a'*32, b'b'*32))

    assert a.encrypt('First')['seq'] == 0
    assert a.encrypt('Second')['seq'] == 1
    assert a.encrypt('Third')['seq'] == 2


# Test 6: Authenticated session close message
def test_close_message():
    sid = b64(b's'*32)

    a = SecureChannel('alice', SessionKeys('bob', sid, b'a'*32, b'b'*32))
    b = SecureChannel('bob', SessionKeys('alice', sid, b'b'*32, b'a'*32))

    packet = a.encrypt('', kind='CLOSE')

    assert b.decrypt(packet) == ('CLOSE', '')