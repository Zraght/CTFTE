"""Ed25519 signing of evidence manifests (asymmetric: verifiable with the public key alone)."""
from __future__ import annotations

import base64
import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ctfte.config import Settings
from ctfte.utils import sha256_hex

ALGORITHM = "Ed25519"


class Signer:
    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._key = private_key
        self.public_key_b64 = base64.b64encode(
            private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode()
        self.key_id = sha256_hex(base64.b64decode(self.public_key_b64))[:16]

    def derive_subkey(self, purpose: bytes, length: int = 32) -> bytes:
        """Domain-separated symmetric key (HKDF-SHA256) derived from the Ed25519 seed. The seed lives in the
        secret manager, not in the database or the data directory, so whoever can only write those cannot
        forge anything signed with a derived key."""
        seed = self._key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=purpose).derive(seed)

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self._key.sign(data)).decode()


def verify_signature(public_key_b64: str, data: bytes, signature_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(base64.b64decode(signature_b64), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def load_signer(settings: Settings) -> Signer:
    """Key from CTFTE_EVIDENCE_SIGNING_KEY_B64 (32-byte seed, base64). Outside production, a key is
    generated once and persisted under the data dir (0600) so local demos work."""
    if settings.evidence_signing_key_b64:
        seed = base64.b64decode(settings.evidence_signing_key_b64.get_secret_value())
        if len(seed) != 32:
            raise ValueError("CTFTE_EVIDENCE_SIGNING_KEY_B64 must decode to exactly 32 bytes")
        return Signer(Ed25519PrivateKey.from_private_bytes(seed))
    if settings.env == "production":
        raise ValueError("signing key is required in production")
    path = Path(settings.data_dir) / "dev_signing_key.b64"
    if path.exists():
        seed = base64.b64decode(path.read_text().strip())
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        seed = os.urandom(32)
        path.write_text(base64.b64encode(seed).decode())
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return Signer(Ed25519PrivateKey.from_private_bytes(seed))
