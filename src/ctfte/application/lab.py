"""Lab orchestration: seed synthetic telemetry through the real ingestion path and evaluate detectors in memory."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

import pandas as pd

from ctfte.config import Settings
from ctfte.domain.context import EntityContext
from ctfte.ingestion.service import IngestService
from ctfte.synthetic.generator import LabDataset, RawRecord
from ctfte.utils import iso, utcnow


def _frame(records: list[RawRecord]) -> pd.DataFrame:  # kept for backward compatibility (tests import it)
    from ctfte.application.experiment import records_to_frame

    return records_to_frame(records)


def run_lab_evaluation(settings: Settings, seed: int = 42, context: EntityContext | None = None, *, extended: bool = False) -> dict[str, Any]:
    """Pure in-memory experiment: train on the benign baseline, test on the evaluation period (single seed)."""
    from ctfte.application.experiment import run_seed

    run = run_seed(seed, settings.detection, extended=extended, context=context)
    report = run.report
    report.update(
        seed=seed, generated_at=iso(utcnow()),
        model={"algorithm": "IsolationForest", "baseline_buckets": run.model.n_samples, "feature_set": run.model.feature_set,
               "n_features": len(run.model.feature_names)},
    )
    return report


def send_records(ingest: IngestService, records: list[RawRecord], *, batch_size: int = 2000, actor: str = "lab-seeder") -> dict[str, Any]:
    """Send lab telemetry through the normal ingestion pipeline (no shortcuts)."""
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in records:
        groups[(r.source_type, r.source_name)].append(r.payload)
    tot: dict[str, Any] = {"accepted": 0, "duplicates": 0, "rejected": 0, "late": 0, "late_event_uids": []}
    for (st, name), payloads in groups.items():
        for i in range(0, len(payloads), batch_size):
            res = ingest.ingest(st, name, payloads[i : i + batch_size], actor=actor)
            tot["accepted"] += res.accepted
            tot["duplicates"] += res.duplicates
            tot["rejected"] += len(res.rejected)
            tot["late"] += res.late
            tot["late_event_uids"].extend(res.late_event_uids)
    return tot


def seed_lab(svc: Any, dataset: LabDataset, *, train_model: bool, deliver_late: bool, actor: str) -> dict[str, Any]:
    """Baseline -> train model on baseline only -> evaluation period -> analyse -> (optionally) late events -> analyse."""
    from datetime import timedelta

    out: dict[str, Any] = {}
    out["baseline"] = _strip(send_records(svc.ingest, dataset.baseline, actor=actor))
    if train_model:
        out["model"] = svc.models.train(until=dataset.eval_start - timedelta(seconds=1), actor=actor)
    main_eval = [r for r in dataset.evaluation if r.payload.get("eventID", r.payload.get("event_id")) not in dataset.late_native_ids]
    out["evaluation_period"] = _strip(send_records(svc.ingest, main_eval, actor=actor))
    out["analysis_initial"] = svc.analysis.run(actor=actor).to_dict()
    if deliver_late:
        late = send_records(svc.ingest, dataset.records_late(), actor=actor)
        out["late_delivery"] = _strip(late)
        out["analysis_after_late"] = svc.analysis.run(actor=actor, late_uids=set(late["late_event_uids"])).to_dict()
    return out


def _strip(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if k != "late_event_uids"}
