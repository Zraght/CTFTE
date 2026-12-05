"""Protected storage and loading of ML model artifacts.

Threat model: joblib artifacts are **pickles**; loading one executes whatever code its author put in it.
The goal is therefore that only artifacts produced by this installation are ever deserialised, even if an
attacker can write to the models directory and to the model registry table.

Controls (all must pass before ``AnomalyModel.from_bytes`` is called):

1. confinement  - the registry-supplied file name must be a plain ``*.joblib`` name that resolves inside
                  the models directory, is a regular file and is not a symlink (no path traversal);
2. permissions  - production refuses group/world-writable files or directory, or files owned by another user;
3. single read  - the file is read once; the verified bytes are the bytes deserialised (no TOCTOU);
4. hash         - SHA-256 equals the registry value (detects corruption and naive tampering);
5. authenticity - a detached manifest carries an HMAC-SHA256 over (model id, sha256, format, feature set)
                  keyed with a sub-key derived from the evidence signing seed. The key is NOT stored in the
                  database or data directory, so an attacker who rewrites the artifact, the manifest AND
                  the registry hash still cannot produce a valid HMAC. (A hash in the same place an attacker
                  can write proves nothing: that is why step 4 alone is not accepted.)

Residual risk (documented): anyone holding the signing seed, or able to run code as the service, can still
produce a valid malicious artifact. Pickle remains an inherently unsafe format.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import re
import stat
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from ctfte.config import Settings
from ctfte.detection.ml.anomaly import MODEL_FORMAT_VERSION, AnomalyModel
from ctfte.errors import IntegrityViolation
from ctfte.forensics.signing import Signer

log = logging.getLogger(__name__)
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}\.joblib$")
_PURPOSE = b"ctfte/model-artifact/v1"
MANIFEST_SUFFIX = ".manifest.json"


def _canonical(model_id: str, digest: str, fmt: int, feature_set: str) -> bytes:
    return json.dumps(
        {"model_id": model_id, "sha256": digest, "format": fmt, "feature_set": feature_set, "purpose": _PURPOSE.decode()},
        sort_keys=True, separators=(",", ":"),
    ).encode()


@dataclass
class StoredModel:
    filename: str
    sha256: str


class ModelStore:
    def __init__(self, settings: Settings, signer: Signer) -> None:
        self.settings = settings
        self.dir = Path(settings.data_dir) / "models"
        self._key = signer.derive_subkey(_PURPOSE)

    # ---- writing -----------------------------------------------------------------------------
    def save(self, model: AnomalyModel, model_id: str) -> StoredModel:
        self.dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            self.dir.chmod(0o700)
        filename = f"anomaly_{model_id}.joblib"
        data = model.to_bytes()
        digest = sha256(data).hexdigest()
        manifest = {
            "model_id": model_id, "sha256": digest, "format": MODEL_FORMAT_VERSION, "feature_set": model.feature_set,
            "algorithm": "HMAC-SHA256", "signature": hmac.new(self._key, _canonical(model_id, digest, MODEL_FORMAT_VERSION, model.feature_set), sha256).hexdigest(),
        }
        self._write_private(self.dir / filename, data)
        self._write_private(self.dir / (filename + MANIFEST_SUFFIX), json.dumps(manifest, indent=2).encode())
        return StoredModel(filename, digest)

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    # ---- reading -----------------------------------------------------------------------------
    def _confine(self, filename: str) -> Path:
        if not _NAME.match(filename) or ".." in filename:
            raise IntegrityViolation("registry entry has an unsafe model file name; refusing to load")
        base = self.dir.resolve()
        candidate = self.dir / filename
        if candidate.is_symlink():
            raise IntegrityViolation("model artifact is a symlink; refusing to load")
        resolved = candidate.resolve()
        if resolved.parent != base or not resolved.is_file():
            raise IntegrityViolation("model artifact is outside the models directory or is not a regular file")
        return resolved

    def _check_permissions(self, path: Path) -> None:
        if os.name != "posix":
            return
        problems = []
        for p in (path, path.parent):
            st = p.stat()
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                problems.append(f"{p.name} is group/world-writable")
            if st.st_uid != os.getuid():
                problems.append(f"{p.name} is owned by another user")
        if problems:
            msg = "; ".join(problems)
            if self.settings.env == "production":
                raise IntegrityViolation(f"insecure model storage permissions: {msg}")
            log.warning("model storage permissions are loose (%s); production would refuse to load", msg)

    def load(self, model_id: str, filename: str, registry_sha256: str) -> AnomalyModel:
        path = self._confine(filename)
        self._check_permissions(path)
        data = path.read_bytes()  # single read: what is verified is what is deserialised
        digest = sha256(data).hexdigest()
        if not hmac.compare_digest(digest, registry_sha256):
            raise IntegrityViolation("model artifact hash does not match the registry; refusing to load")
        self._verify_manifest(path, model_id, digest)
        return AnomalyModel.from_bytes(data)

    def _verify_manifest(self, path: Path, model_id: str, digest: str) -> None:
        mpath = path.with_name(path.name + MANIFEST_SUFFIX)
        if not mpath.is_file() or mpath.is_symlink():
            if self.settings.model_signing_allowed_unsigned:
                log.warning("loading UNSIGNED model %s (allowed only outside production; retrain to sign it)", path.name)
                return
            raise IntegrityViolation("model artifact has no signature manifest; refusing to load (retrain the model)")
        try:
            m = json.loads(mpath.read_text(encoding="utf-8"))
            fmt, fset, sig = int(m["format"]), str(m["feature_set"]), str(m["signature"])
            claimed_id, claimed_sha = str(m["model_id"]), str(m["sha256"])
        except (ValueError, KeyError, TypeError) as exc:
            raise IntegrityViolation("model manifest is malformed; refusing to load") from exc
        expected = hmac.new(self._key, _canonical(claimed_id, claimed_sha, fmt, fset), sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise IntegrityViolation("model signature is invalid (wrong key or tampered manifest); refusing to load")
        if claimed_id != model_id or not hmac.compare_digest(claimed_sha, digest):
            raise IntegrityViolation("model manifest does not describe this artifact/registry entry; refusing to load")
