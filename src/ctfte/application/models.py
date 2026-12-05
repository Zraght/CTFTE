"""ML model lifecycle: train, register (with SHA-256), load with integrity verification."""
from __future__ import annotations

import logging
import threading
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ctfte.application.model_store import ModelStore
from ctfte.config import Settings
from ctfte.detection.ml.anomaly import AnomalyModel
from ctfte.detection.pipeline import train_from_frame
from ctfte.domain.context import EntityContext
from ctfte.errors import ConflictError, IntegrityViolation, NotFoundError, ValidationFailure
from ctfte.forensics.signing import Signer
from ctfte.infrastructure.db.models import ModelRegistryRow
from ctfte.infrastructure.db.repositories import EventRepository
from ctfte.utils import iso, new_id

log = logging.getLogger(__name__)
_CACHE: dict[str, AnomalyModel] = {}
_LOCK = threading.Lock()


def model_row_to_dict(r: ModelRegistryRow) -> dict[str, Any]:
    return {
        "model_id": r.id, "name": r.name, "sha256": r.sha256, "trained_at": iso(r.trained_at), "trained_by": r.trained_by,
        "n_samples": r.n_samples, "feature_names": r.feature_names, "params": r.params, "active": r.active,
    }


class ModelService:
    def __init__(self, session: Session, settings: Settings, context: EntityContext, signer: Signer) -> None:
        self.session, self.settings, self.context = session, settings, context
        self.store = ModelStore(settings, signer)

    def active_row(self) -> ModelRegistryRow | None:
        return self.session.scalars(select(ModelRegistryRow).where(ModelRegistryRow.active.is_(True)).order_by(ModelRegistryRow.trained_at.desc()).limit(1)).first()

    def load_active(self) -> AnomalyModel | None:
        row = self.active_row()
        if row is None:
            return None
        with _LOCK:
            if row.id not in _CACHE:
                try:
                    _CACHE[row.id] = self.store.load(row.id, row.path, row.sha256)
                except IntegrityViolation:
                    log.error("active ML model %s failed integrity/authenticity verification; refusing to load it", row.id)
                    raise
            return _CACHE[row.id]

    def train(self, *, since=None, until=None, actor: str = "system") -> dict[str, Any]:
        """Train on stored events (assumed predominantly benign). Documented risk: baseline poisoning."""
        df = EventRepository(self.session).fetch_frame(since, until)
        if df.empty:
            raise ConflictError("no events available for training")
        cfg = self.settings.detection
        n_buckets = len(df.groupby(["user_name", df["timestamp"].dt.floor(f"{cfg.bucket_minutes}min")]))
        if n_buckets < cfg.ml_min_train_buckets:
            raise ValidationFailure(f"not enough baseline data: {n_buckets} behaviour buckets, need >= {cfg.ml_min_train_buckets}")
        model = train_from_frame(df, self.context, cfg)
        mid = new_id()
        stored = self.store.save(model, mid)
        filename, digest = stored.filename, stored.sha256
        self.session.execute(update(ModelRegistryRow).values(active=False))
        row = ModelRegistryRow(
            id=mid, name="isolation_forest", path=filename, sha256=digest, trained_at=model.trained_at, trained_by=actor,
            n_samples=model.n_samples, feature_names=model.feature_names, params=model.params, active=True,
        )
        self.session.add(row)
        self.session.commit()
        with _LOCK:
            _CACHE[mid] = model
        return model_row_to_dict(row)

    def get_active_dict(self) -> dict[str, Any]:
        row = self.active_row()
        if row is None:
            raise NotFoundError("no active anomaly model; train one first")
        return model_row_to_dict(row)
