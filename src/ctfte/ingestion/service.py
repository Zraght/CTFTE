"""Ingestion service: validation, idempotency, late-event handling and atomic persistence."""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ctfte.config import Settings
from ctfte.constants import MAX_RAW_EVENT_BYTES
from ctfte.domain.events import NormalizedEvent
from ctfte.errors import PayloadTooLarge, ValidationFailure
from ctfte.forensics.custody import CustodyService
from ctfte.infrastructure.db.models import EventRow, RawEventRow
from ctfte.infrastructure.db.repositories import EventRepository
from ctfte.ingestion.normalizer import normalize_event
from ctfte.ingestion.schemas import SCHEMAS
from ctfte.security.metrics import Metrics
from ctfte.utils import canonical_json, new_id, sha256_hex, utcnow

_SOURCE_NAME = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")


@dataclass
class IngestResult:
    batch_id: str
    received: int
    accepted: int = 0
    duplicates: int = 0
    late: int = 0
    out_of_order: int = 0
    rejected: list[dict[str, Any]] = field(default_factory=list)
    users: set[str] = field(default_factory=set)
    min_ts: datetime | None = None
    max_ts: datetime | None = None
    late_event_uids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id, "received": self.received, "accepted": self.accepted,
            "duplicates": self.duplicates, "late": self.late, "out_of_order": self.out_of_order,
            "rejected_count": len(self.rejected), "rejected": self.rejected[:50],
            "time_range": [self.min_ts.isoformat() if self.min_ts else None, self.max_ts.isoformat() if self.max_ts else None],
        }


class IngestService:
    def __init__(
        self, session: Session, settings: Settings, custody: CustodyService,
        metrics: Metrics | None = None, clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.session, self.settings, self.custody = session, settings, custody
        self.metrics, self.clock = metrics, clock
        self.events = EventRepository(session)

    # ------------------------------------------------------------------------------------
    def ingest(
        self, source_type: str, source_name: str, payloads: list[Any], *, actor: str = "system", role: str | None = None,
    ) -> IngestResult:
        if source_type not in SCHEMAS:
            raise ValidationFailure(f"unsupported source_type '{source_type}'", details=sorted(SCHEMAS))
        if not _SOURCE_NAME.match(source_name or ""):
            raise ValidationFailure("source_name must match [A-Za-z0-9._-]{1,128}")
        if len(payloads) > self.settings.max_batch_events:
            raise PayloadTooLarge(f"batch exceeds {self.settings.max_batch_events} events")

        now = self.clock()
        result = IngestResult(batch_id=new_id(), received=len(payloads))
        max_future = now + timedelta(seconds=self.settings.max_future_skew_s)

        # 1) validate + normalise (untrusted input) ---------------------------------------
        candidates: list[tuple[NormalizedEvent, str]] = []
        seen: set[str] = set()
        for idx, payload in enumerate(payloads):
            try:
                if not isinstance(payload, dict):
                    raise ValueError("event must be a JSON object")
                raw_json = canonical_json(payload)
                if len(raw_json.encode("utf-8")) > MAX_RAW_EVENT_BYTES:
                    raise ValueError(f"event exceeds {MAX_RAW_EVENT_BYTES} bytes")
                event = normalize_event(source_type, source_name, payload, now)
                if event.timestamp > max_future:
                    raise ValueError("timestamp is in the future beyond the allowed clock skew")
            except ValidationError as exc:
                errs = [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()][:5]
                result.rejected.append({"index": idx, "errors": errs})
                continue
            except (ValueError, TypeError) as exc:
                result.rejected.append({"index": idx, "errors": [str(exc)[:300]]})
                continue
            if event.dedup_key in seen:
                result.duplicates += 1
                continue
            seen.add(event.dedup_key)
            candidates.append((event, raw_json))

        # 2) idempotency against stored events ---------------------------------------------
        existing = self.events.existing_keys([e.dedup_key for e, _ in candidates])
        fresh = [(e, j) for e, j in candidates if e.dedup_key not in existing]
        result.duplicates += len(candidates) - len(fresh)

        # 3) late / out-of-order classification relative to the source watermark -----------
        watermark = self.events.max_timestamp(source_name)
        threshold = self.settings.late_event_threshold_s
        classified: list[tuple[NormalizedEvent, str]] = []
        for event, raw_json in fresh:
            if watermark is not None and event.timestamp < watermark:
                lateness = int((watermark - event.timestamp).total_seconds())
                result.out_of_order += 1
                if lateness > threshold:
                    event = dataclasses.replace(event, is_late=True, lateness_seconds=lateness)
                    result.late += 1
                    result.late_event_uids.append(event.event_uid)
            watermark = event.timestamp if watermark is None else max(watermark, event.timestamp)
            classified.append((event, raw_json))

        # 4) atomic persistence ------------------------------------------------------------
        accepted = self._persist(classified, source_type, source_name, result.batch_id, now)
        result.accepted = accepted
        stored = [e for e, _ in classified]
        if stored:
            result.users = {e.user_name for e in stored}
            result.min_ts = min(e.timestamp for e in stored)
            result.max_ts = max(e.timestamp for e in stored)

        batch_sha = sha256_hex("".join(sorted(sha256_hex(j) for _, j in classified)))
        self.custody.record(
            "ingest_batch", actor, role=role,
            detail={
                "batch_id": result.batch_id, "source_type": source_type, "source_name": source_name,
                "received": result.received, "accepted": accepted, "duplicates": result.duplicates,
                "rejected": len(result.rejected), "late": result.late, "batch_sha256": batch_sha,
            },
        )
        self.session.commit()
        if self.metrics:
            self.metrics.inc("ingest_events_accepted", accepted)
            self.metrics.inc("ingest_events_rejected", len(result.rejected))
            self.metrics.inc("ingest_events_duplicate", result.duplicates)
            self.metrics.inc("ingest_events_late", result.late)
        return result

    # ------------------------------------------------------------------------------------
    @staticmethod
    def _rows(event: NormalizedEvent, raw_json: str, batch_id: str, now: datetime) -> tuple[RawEventRow, EventRow]:
        raw_id = new_id()
        raw = RawEventRow(
            id=raw_id, dedup_key=event.dedup_key, source_type=event.source_type, source_name=event.source_name,
            batch_id=batch_id, received_at=now, raw_json=raw_json, raw_sha256=sha256_hex(raw_json),
        )
        return raw, EventRow.from_event(event, raw_id)

    def _persist(self, items: list[tuple[NormalizedEvent, str]], source_type: str, source_name: str, batch_id: str, now: datetime) -> int:
        if not items:
            return 0
        try:
            with self.session.begin_nested():
                for event, raw_json in items:
                    raw, row = self._rows(event, raw_json, batch_id, now)
                    self.session.add(raw)
                    self.session.add(row)
                self.session.flush()
            return len(items)
        except IntegrityError:
            # A concurrent request inserted some of the same events: fall back to per-event savepoints.
            inserted = 0
            for event, raw_json in items:
                try:
                    with self.session.begin_nested():
                        raw, row = self._rows(event, raw_json, batch_id, now)
                        self.session.add(raw)
                        self.session.flush()
                        self.session.add(row)
                        self.session.flush()
                    inserted += 1
                except IntegrityError:
                    continue
            return inserted
