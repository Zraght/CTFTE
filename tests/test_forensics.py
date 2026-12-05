import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ctfte.forensics.custody import CustodyService
from ctfte.forensics.signing import Signer, verify_signature
from ctfte.utils import sha256_hex
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def test_custody_chain_detects_tampering_and_db_blocks_updates(db_session):
    c = CustodyService(db_session)
    for i in range(3):
        c.record("test_action", "tester", detail={"i": i})
    db_session.commit()
    assert c.verify_chain()["ok"] is True
    with pytest.raises(DBAPIError):
        db_session.execute(text("UPDATE custody_log SET actor='mallory' WHERE seq=1"))
    db_session.rollback()
    with pytest.raises(DBAPIError):
        db_session.execute(text("DELETE FROM custody_log"))
    db_session.rollback()


def test_manifest_signature_roundtrip():
    s = Signer(Ed25519PrivateKey.generate())
    data = b'{"items":[]}'
    sig = s.sign(data)
    assert verify_signature(s.public_key_b64, data, sig)
    assert not verify_signature(s.public_key_b64, data + b" ", sig)


def test_sha256():
    assert sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
