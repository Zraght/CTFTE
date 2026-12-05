"""Experimental protocol: which seeds play which role, and how one seed is run end to end.

Every seed is an independent synthetic world (its own benign baseline = training data, and its own
evaluation period with attacks). Roles are assigned at the *seed* level, so no telemetry, label or
random draw is ever shared between selection, calibration and final testing:

* ``VALIDATION_SEEDS``  - choose ML hyper-parameters / feature set (never used for reported test numbers);
* ``CALIBRATION_SEEDS`` - fit the Threat Confidence calibrator (never used to select the model or to test);
* ``TEST_SEEDS``        - the headline benchmark (seed 42 = the original baseline experiment);
* ``ROBUSTNESS_SEEDS``  - additional held-out worlds, reported as a spread, never used for any decision.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.detection.evaluation import evaluate_pipeline
from ctfte.detection.ml.anomaly import AnomalyModel
from ctfte.detection.pipeline import PipelineResult, run_detection, train_from_frame
from ctfte.domain.context import EntityContext
from ctfte.infrastructure.db.repositories import events_to_frame
from ctfte.ingestion.normalizer import normalize_event
from ctfte.synthetic.generator import LabDataset, RawRecord, generate_lab_dataset

VALIDATION_SEEDS: tuple[int, ...] = (101, 102, 103)
CALIBRATION_SEEDS: tuple[int, ...] = (201, 202, 203, 204)
TEST_SEEDS: tuple[int, ...] = (42,)
ROBUSTNESS_SEEDS: tuple[int, ...] = (301, 302, 303)

_ROLES = {"validation": VALIDATION_SEEDS, "calibration": CALIBRATION_SEEDS, "test": TEST_SEEDS, "robustness": ROBUSTNESS_SEEDS}


def assert_roles_disjoint() -> None:
    seen: dict[int, str] = {}
    for role, seeds in _ROLES.items():
        for s in seeds:
            if s in seen:
                raise AssertionError(f"seed {s} is used for both '{seen[s]}' and '{role}': data leakage between roles")
            seen[s] = role


def records_to_frame(records: list[RawRecord]) -> pd.DataFrame:
    events = [normalize_event(r.source_type, r.source_name, r.payload, r.ts) for r in records]
    return events_to_frame([e.to_record() for e in events])


@dataclass
class SeedRun:
    seed: int
    dataset: LabDataset
    frame: pd.DataFrame
    model: AnomalyModel
    result: PipelineResult
    report: dict[str, Any]


def run_seed(
    seed: int, cfg: DetectionConfig, *, extended: bool = False, feature_set: str | None = None,
    context: EntityContext | None = None, n_estimators: int | None = None, max_samples: int | None = None,
) -> SeedRun:
    """Train on the seed's benign baseline ONLY, then detect and evaluate on the full timeline."""
    ds = generate_lab_dataset(seed, extended=extended)
    ctx = context or ds.context
    model = train_from_frame(
        records_to_frame(ds.baseline), ctx, cfg, seed=seed, feature_set=feature_set, n_estimators=n_estimators, max_samples=max_samples,
    )
    df = records_to_frame(ds.all_records())
    result = run_detection(df, ctx, cfg, model)
    report = evaluate_pipeline(df, ds.truth, result, ds.eval_start, cfg, model_available=True)
    return SeedRun(seed, ds, df, model, result, report)


assert_roles_disjoint()
