"""Hash-chained chain-of-custody log (tamper-evident, append-only)."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ctfte.constants import GENESIS_HASH
from ctfte.errors import ConflictError
from ctfte.infrastructure.db.models import CustodyLogRow
from ctfte.utils import canonical_json, iso, sha256_hex, utcnow


def _entry_material(prev_hash, timestamp, action, actor, role, incident_id, evidence_id, detail) -> str:
    return canonical_json(
        {
            "prev_hash": prev_hash, "timestamp": iso(timestamp), "action": action, "actor": actor, "role": role,
            "incident_id": incident_id, "evidence_id": evidence_id, "detail": detail,
        }
    )


class CustodyService:
    def __init__(self, session: Session) -> None:
        self.session = session

    def _last_hash(self) -> str:
        last = self.session.scalars(select(CustodyLogRow.entry_hash).order_by(CustodyLogRow.seq.desc()).limit(1)).first()
        return last or GENESIS_HASH

    def record(
        self, action: str, actor: str, *, role: str | None = None, incident_id: str | None = None,
        evidence_id: str | None = None, detail: dict[str, Any] | None = None,
    ) -> CustodyLogRow:
        """Append an entry. The caller owns the transaction (commit)."""
        detail_text = canonical_json(detail or {})
        for _ in range(5):
            prev = self._last_hash()
            ts = utcnow()
            material = _entry_material(prev, ts, action, actor, role, incident_id, evidence_id, detail_text)
            row = CustodyLogRow(
                timestamp=ts, action=action, actor=actor, role=role, incident_id=incident_id,
                evidence_id=evidence_id, detail=detail_text, prev_hash=prev, entry_hash=sha256_hex(material),
            )
            try:
                with self.session.begin_nested():
                    self.session.add(row)
                    self.session.flush()
                return row
            except IntegrityError:  # concurrent writer took the same prev_hash: retry on the new tip
                continue
        raise ConflictError("could not append custody entry (concurrent writers)")

    def verify_chain(self) -> dict[str, Any]:
        prev = GENESIS_HASH
        count = 0
        for row in self.session.scalars(select(CustodyLogRow).order_by(CustodyLogRow.seq)):
            material = _entry_material(
                row.prev_hash, row.timestamp, row.action, row.actor, row.role, row.incident_id, row.evidence_id, row.detail
            )
            if row.prev_hash != prev or sha256_hex(material) != row.entry_hash:
                return {"ok": False, "entries": count, "first_invalid_seq": row.seq}
            prev = row.entry_hash
            count += 1
        return {"ok": True, "entries": count, "first_invalid_seq": None, "head_hash": prev}

    def for_incident(self, incident_id: str, limit: int = 500) -> list[dict[str, Any]]:
        rows = self.session.scalars(
            select(CustodyLogRow).where(CustodyLogRow.incident_id == incident_id).order_by(CustodyLogRow.seq).limit(limit)
        )
        return [
            {
                "seq": r.seq, "timestamp": iso(r.timestamp), "action": r.action, "actor": r.actor, "role": r.role,
                "evidence_id": r.evidence_id, "detail": r.detail, "prev_hash": r.prev_hash, "entry_hash": r.entry_hash,
            }
            for r in rows
        ]
