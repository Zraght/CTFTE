"""Analysis orchestration: events -> detections -> alerts -> incidents (all idempotent)."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ctfte.application.models import ModelService
from ctfte.config import Settings
from ctfte.detection.pipeline import run_detection
from ctfte.domain.context import EntityContext
from ctfte.incidents.correlation import correlate
from ctfte.incidents.service import IncidentService
from ctfte.infrastructure.db.repositories import DetectionRepository, EventRepository
from ctfte.security.metrics import Metrics

_RUN_LOCK = threading.Lock()  # one analysis at a time per process


@dataclass
class AnalysisSummary:
    events_analyzed: int = 0
    rule_detections: int = 0
    ml_signals: int = 0
    alerts: int = 0
    incidents_created: int = 0
    incidents_updated: int = 0
    incidents_merged: int = 0
    model_used: bool = False
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


class AnalysisService:
    def __init__(self, session: Session, settings: Settings, context: EntityContext, models: ModelService,
                 incidents: IncidentService, metrics: Metrics | None = None) -> None:
        self.session, self.settings, self.context = session, settings, context
        self.models, self.incidents, self.metrics = models, incidents, metrics
        self.events = EventRepository(session)
        self.detections = DetectionRepository(session)

    def run(self, since: datetime | None = None, until: datetime | None = None, *, actor: str = "system", late_uids: set[str] | None = None) -> AnalysisSummary:
        """Re-runnable: detections are upserted by stable identity and incidents are updated, never duplicated."""
        cfg = self.settings.detection
        started = time.monotonic()
        with _RUN_LOCK:
            lookback_since = since - timedelta(days=cfg.lookback_days) if since else None
            df = self.events.fetch_frame(lookback_since, until)
            summary = AnalysisSummary(events_analyzed=len(df))
            if df.empty:
                return summary
            model = self.models.load_active()
            result = run_detection(df, self.context, cfg, model)
            summary.model_used = model is not None
            summary.rule_detections, summary.ml_signals = len(result.rule_detections), len(result.ml_signals)
            for det in result.all_detections:
                self.detections.upsert(det)
            self.session.flush()
            alerts = result.alerts
            summary.alerts = len(alerts)
            late = set(late_uids) if late_uids is not None else set()
            clusters = correlate(alerts, self.context, cfg.correlation_gap_s)
            counts = self.incidents.apply_clusters(clusters, late, actor)
            summary.incidents_created, summary.incidents_updated, summary.incidents_merged = counts["created"], counts["updated"], counts["merged"]
            self.session.commit()
        summary.duration_ms = int((time.monotonic() - started) * 1000)
        if self.metrics:
            self.metrics.inc("analysis_runs")
            self.metrics.set("analysis_last_duration_ms", summary.duration_ms)
            self.metrics.set("analysis_last_alerts", summary.alerts)
        return summary
