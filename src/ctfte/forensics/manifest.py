"""Signed evidence manifests (Ed25519 over canonical JSON)."""
from __future__ import annotations

import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ctfte import __version__
from ctfte.errors import ConflictError, NotFoundError
from ctfte.forensics.custody import CustodyService
from ctfte.forensics.evidence import EvidenceService
from ctfte.forensics.signing import ALGORITHM, Signer, verify_signature
from ctfte.infrastructure.db.models import ManifestRow
from ctfte.utils import canonical_json, iso, new_id, sha256_hex, utcnow


def manifest_to_dict(m: ManifestRow) -> dict[str, Any]:
    return {
        "manifest_id": m.id, "incident_id": m.incident_id, "version": m.version, "created_at": iso(m.created_at),
        "created_by": m.created_by, "content_sha256": m.content_sha256, "signature_algorithm": m.signature_algorithm,
        "signature_b64": m.signature_b64, "signing_key_id": m.signing_key_id, "public_key_b64": m.public_key_b64,
        "manifest": json.loads(m.content),
    }


class ManifestService:
    def __init__(self, session: Session, signer: Signer, custody: CustodyService, evidence: EvidenceService) -> None:
        self.session, self.signer, self.custody, self.evidence = session, signer, custody, evidence

    def latest(self, incident_id: str) -> ManifestRow | None:
        return self.session.scalars(select(ManifestRow).where(ManifestRow.incident_id == incident_id).order_by(ManifestRow.version.desc()).limit(1)).first()

    def generate(self, incident_id: str, actor: str, role: str | None = None) -> dict[str, Any]:
        inc = self.evidence.incidents.get(incident_id)
        items = self.evidence.items(incident_id)
        if not items:
            raise ConflictError("no evidence preserved for this incident; call evidence/preserve first")
        version = (self.session.scalar(select(func.max(ManifestRow.version)).where(ManifestRow.incident_id == incident_id)) or 0) + 1
        now = utcnow()
        body = {
            "manifest_version": 1, "incident_id": incident_id, "incident_revision": inc.revision, "generated_at": iso(now),
            "generated_by": actor, "generator": f"ctfte/{__version__}", "hash_algorithm": "SHA-256",
            "signature_algorithm": ALGORITHM, "signing_key_id": self.signer.key_id,
            "timestamp_source": "server UTC clock (no external trusted timestamp authority)",
            "items": [
                {
                    "evidence_id": i.id, "kind": i.kind, "source_ref": i.source_ref, "sha256": i.sha256, "size_bytes": i.size_bytes,
                    "acquired_at": iso(i.acquired_at), "acquired_by": i.acquired_by, "derived_from": i.derived_from, "transformation": i.transformation,
                }
                for i in items
            ],
            "items_root_sha256": sha256_hex("".join(sorted(i.sha256 for i in items))),
        }
        content = canonical_json(body)
        row = ManifestRow(
            id="mf_" + new_id()[:20], incident_id=incident_id, version=version, content=content, content_sha256=sha256_hex(content),
            signature_b64=self.signer.sign(content.encode("utf-8")), signature_algorithm=ALGORITHM, signing_key_id=self.signer.key_id,
            public_key_b64=self.signer.public_key_b64, created_at=now, created_by=actor,
        )
        self.session.add(row)
        self.session.flush()
        self.custody.record("manifest_generated", actor, role=role, incident_id=incident_id, detail={"manifest_id": row.id, "version": version, "content_sha256": row.content_sha256, "items": len(items)})
        self.session.commit()
        return manifest_to_dict(row)

    def get(self, incident_id: str, version: int | None, actor: str, role: str | None) -> dict[str, Any]:
        row = self.latest(incident_id) if version is None else self.session.scalars(
            select(ManifestRow).where(ManifestRow.incident_id == incident_id, ManifestRow.version == version)
        ).first()
        if row is None:
            raise NotFoundError("manifest not found")
        self.custody.record("manifest_accessed", actor, role=role, incident_id=incident_id, detail={"manifest_id": row.id, "version": row.version})
        self.session.commit()
        return manifest_to_dict(row)

    def verify_manifest(self, row: ManifestRow) -> dict[str, Any]:
        problems: list[str] = []
        if sha256_hex(row.content) != row.content_sha256:
            problems.append("manifest_content_hash_mismatch")
        if not verify_signature(row.public_key_b64, row.content.encode("utf-8"), row.signature_b64):
            problems.append("invalid_signature")
        current = {i.id: i for i in self.evidence.items(row.incident_id)}
        body = json.loads(row.content)
        for it in body["items"]:
            live = current.get(it["evidence_id"])
            if live is None:
                problems.append(f"evidence_missing:{it['evidence_id']}")
            elif live.sha256 != it["sha256"]:
                problems.append(f"evidence_hash_differs:{it['evidence_id']}")
        newer = sorted(set(current) - {it["evidence_id"] for it in body["items"]})
        return {
            "manifest_id": row.id, "version": row.version, "ok": not problems, "problems": problems,
            "signed_by_current_key": row.signing_key_id == self.signer.key_id, "items_added_after_manifest": len(newer),
        }

    def verify_all(self, incident_id: str, actor: str, role: str | None = None) -> dict[str, Any]:
        """Evidence hashes + custody chain + latest manifest signature/contents."""
        result = self.evidence.verify(incident_id, actor, role)
        row = self.latest(incident_id)
        result["manifest"] = self.verify_manifest(row) if row else {"ok": False, "problems": ["no_manifest"]}
        result["ok"] = bool(result["ok"] and result["manifest"]["ok"])
        return result
