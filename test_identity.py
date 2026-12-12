import pytest
from identity import Identity

@pytest.mark.xfail(raises=NotImplementedError, strict=False, reason='Starter stub; remove marker when implemented')
def test_identity_roundtrip(tmp_path):
    a = Identity('alice', tmp_path)
    public = a.public_bytes()
    assert len(public) == 32
    Identity.verify(public, b'hello', a.sign(b'hello'))
    assert Identity('alice', tmp_path).public_bytes() == public
    assert Identity('bob', tmp_path).public_bytes() != public
