"""Command-line interface: serve, init-db, API keys, lab generation/evaluation and an end-to-end demo."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ctfte.config import Settings, get_settings
from ctfte.constants import Role


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("ctfte.api.app:create_app", factory=True, host=args.host, port=args.port, reload=args.reload)
    return 0


def _cmd_init_db(_: argparse.Namespace) -> int:
    from ctfte.infrastructure.db.session import create_db_engine, init_database

    init_database(create_db_engine(get_settings()))
    print("database initialised (tables + append-only triggers)")
    return 0


def _cmd_create_key(args: argparse.Namespace) -> int:
    from ctfte.infrastructure.db.session import create_db_engine, init_database, make_session_factory
    from ctfte.security.auth import create_api_key

    settings = get_settings()
    engine = create_db_engine(settings)
    init_database(engine)
    with make_session_factory(engine)() as session:
        row, plaintext = create_api_key(session, settings, name=args.name, role=Role(args.role), created_by="cli")
    print(f"id={row.id} role={row.role}\napi_key={plaintext}\n(store it now; it cannot be retrieved again)")
    return 0


def _cmd_lab_generate(args: argparse.Namespace) -> int:
    from ctfte.synthetic.generator import build_lab_context, generate_lab_dataset

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ds = generate_lab_dataset(args.seed)
    for name, recs in (("baseline", ds.baseline), ("evaluation", ds.evaluation)):
        for st in ("identity_auth", "cloud_api"):
            payloads = [r.payload for r in recs if r.source_type == st]
            (out / f"{name}_{st}.json").write_text(json.dumps(payloads, indent=1), encoding="utf-8")
    truth = [{"instance_id": t.instance_id, "scenario_id": t.scenario_id, "techniques": t.techniques, "start": t.start.isoformat(),
              "end": t.end.isoformat(), "users": t.users, "ips": t.ips, "event_ids": [e[1] for e in t.events]} for t in ds.truth]
    (out / "ground_truth.json").write_text(json.dumps(truth, indent=1), encoding="utf-8")
    (out / "lab_context.json").write_text(build_lab_context().model_dump_json(indent=2), encoding="utf-8")
    print(f"wrote lab dataset (seed={args.seed}) to {out}: {len(ds.baseline)} baseline + {len(ds.evaluation)} evaluation events")
    return 0


def _cmd_lab_evaluate(args: argparse.Namespace) -> int:
    from ctfte.application.lab import run_lab_evaluation
    from ctfte.detection.evaluation import render_markdown

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if args.quick:
        report = run_lab_evaluation(get_settings(), args.seed)
        md = render_markdown(report)
    else:
        from ctfte.application.experiment_report import render_experiment_markdown, run_full_experiment

        report = run_full_experiment(get_settings(), out)
        md = render_experiment_markdown(report)
    (out / "evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / "evaluation.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


def _cmd_db_upgrade(args: argparse.Namespace) -> int:
    from ctfte.infrastructure.db import migrate
    from ctfte.infrastructure.db.session import create_db_engine

    engine = create_db_engine(get_settings())
    migrate.upgrade(engine, args.revision)
    print(f"database upgraded to '{args.revision}'")
    return 0


def _cmd_db_stamp(args: argparse.Namespace) -> int:
    from ctfte.infrastructure.db import migrate
    from ctfte.infrastructure.db.session import create_db_engine

    migrate.stamp(create_db_engine(get_settings()), args.revision)
    print(f"database marked as being at revision '{args.revision}' (no schema change was made)")
    return 0


def _cmd_db_current(_: argparse.Namespace) -> int:
    from ctfte.infrastructure.db import migrate
    from ctfte.infrastructure.db.session import create_db_engine

    migrate.current(create_db_engine(get_settings()))
    return 0


def _cmd_lab_select_model(args: argparse.Namespace) -> int:
    from ctfte.application.model_selection import select_feature_set

    report = select_feature_set(get_settings().detection)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "model_selection.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"validation seeds: {report['validation_seeds']}  rule: {report['rule']}")
    print("| feature set | n_features | instance recall (mean±std) | unit recall | benign-unit FPR | admissible |\n|---|---|---|---|---|---|")
    for k, v in report["candidates"].items():
        ir, ur, fp = v["instance_recall"], v["unit_recall"], v["false_positive_rate"]
        print(f"| {k} | {v['n_features']} | {ir['mean']}±{ir['std']} | {ur['mean']} | {fp['mean']} | {v['admissible']} |")
    print(f"selected: {report['selected']}")
    return 0


def _cmd_lab_demo(args: argparse.Namespace) -> int:
    """End-to-end: ingest -> train -> detect -> incidents -> late events -> evidence -> manifest -> report -> playbook."""
    from ctfte.application.container import Services
    from ctfte.application.lab import run_lab_evaluation, seed_lab
    from ctfte.detection.evaluation import render_markdown
    from ctfte.forensics.signing import load_signer
    from ctfte.incidents.service import incident_to_dict
    from ctfte.incidents.timeline import build_timeline
    from ctfte.infrastructure.db.session import create_db_engine, init_database, make_session_factory
    from ctfte.security.metrics import Metrics
    from ctfte.synthetic.generator import build_lab_context, generate_lab_dataset

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    db = out / "demo.db"
    db.unlink(missing_ok=True)
    settings = Settings(_env_file=None, env="development", database_url=f"sqlite:///{db.as_posix()}", data_dir=out / "data")
    engine = create_db_engine(settings)
    init_database(engine)
    with make_session_factory(engine)() as session:
        svc = Services(session, settings, build_lab_context(), load_signer(settings), Metrics())
        summary = seed_lab(svc, generate_lab_dataset(args.seed), train_model=True, deliver_late=True, actor="lab-demo")
        print(json.dumps(summary, indent=2, default=str))
        _, incidents = svc.incidents.list(status=None, min_risk=None, limit=50, offset=0)
        print("\nIncidents (by risk):")
        for inc in incidents:
            print(f"  {inc.id}  {inc.priority}  risk={inc.risk_score:<5} {inc.severity:<8} rev={inc.revision}  {inc.title[:80]}")
        if not incidents:
            print("no incidents produced")
            return 1
        top = max(incidents, key=lambda i: (len(i.techniques), i.risk_score))
        iid = top.id
        print(f"\nRevision history of {iid}:")
        for r in svc.incidents.revisions(iid):
            print(f"  rev {r['revision']}: {r['reason']}")
        svc.evidence.preserve(iid, "lab-demo", "analyst")
        manifest = svc.manifests.generate(iid, "lab-demo", "analyst")
        verification = svc.manifests.verify_all(iid, "lab-demo", "analyst")
        content, _ = svc.reports.generate(iid, "md", "lab-demo", "analyst")
        run = svc.playbooks.create_or_get(iid, "advisory", "lab-demo")
        inc_row = svc.incidents.get(iid)
        (out / "incident.json").write_text(json.dumps(incident_to_dict(inc_row), indent=2), encoding="utf-8")
        (out / "timeline.json").write_text(json.dumps(build_timeline(svc.events, inc_row, svc.incidents.detections_of(inc_row)), indent=2), encoding="utf-8")
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        (out / "report.md").write_text(content, encoding="utf-8")
        (out / "playbook_advisory.json").write_text(json.dumps([{k: s[k] for k in ("step_id", "title", "risk", "requires_approval")} for s in run.steps], indent=2), encoding="utf-8")
        print(f"\nIntegrity verification ok={verification['ok']} custody_chain_ok={verification['custody_chain']['ok']}")
    report = run_lab_evaluation(settings, args.seed)
    (out / "evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / "evaluation.md").write_text(render_markdown(report), encoding="utf-8")
    print(f"\nArtifacts written to {out}/ (incident.json, timeline.json, manifest.json, report.md, evaluation.md ...)")
    return 0


def _cmd_verify_custody(_: argparse.Namespace) -> int:
    from ctfte.forensics.custody import CustodyService
    from ctfte.infrastructure.db.session import create_db_engine, make_session_factory

    with make_session_factory(create_db_engine(get_settings()))() as s:
        res = CustodyService(s).verify_chain()
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 2


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ctfte", description="Cloud Threat Detection, Forensics & Triage Engine")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the API with uvicorn")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--reload", action="store_true")
    s.set_defaults(fn=_cmd_serve)
    sub.add_parser("init-db", help="create tables and append-only triggers").set_defaults(fn=_cmd_init_db)
    u = sub.add_parser("db-upgrade", help="apply Alembic migrations (default: head)")
    u.add_argument("--revision", default="head")
    u.set_defaults(fn=_cmd_db_upgrade)
    st = sub.add_parser("db-stamp", help="mark an existing database (created before Alembic) as being at a revision")
    st.add_argument("--revision", default="0001")
    st.set_defaults(fn=_cmd_db_stamp)
    sub.add_parser("db-current", help="show the current Alembic revision").set_defaults(fn=_cmd_db_current)
    k = sub.add_parser("create-api-key", help="create an API key")
    k.add_argument("--name", required=True)
    k.add_argument("--role", choices=[r.value for r in Role], required=True)
    k.set_defaults(fn=_cmd_create_key)
    g = sub.add_parser("lab-generate", help="write the synthetic dataset and ground truth as JSON files")
    g.add_argument("--out", default="out/lab")
    g.add_argument("--seed", type=int, default=42)
    g.set_defaults(fn=_cmd_lab_generate)
    e = sub.add_parser("lab-evaluate", help="rules vs ML vs hybrid experiment (in memory)")
    e.add_argument("--out", default="reports")
    e.add_argument("--seed", type=int, default=42, help="seed for --quick (the full experiment uses the documented seed roles)")
    e.add_argument("--quick", action="store_true", help="single-seed evaluation only (no ablation/robustness/calibration)")
    e.set_defaults(fn=_cmd_lab_evaluate)
    m = sub.add_parser("lab-select-model", help="select the ML feature set on VALIDATION seeds only (writes model_selection.json)")
    m.add_argument("--out", default="reports")
    m.set_defaults(fn=_cmd_lab_select_model)
    d = sub.add_parser("lab-demo", help="end-to-end demonstration with a throwaway SQLite database")
    d.add_argument("--out", default="out/demo")
    d.add_argument("--seed", type=int, default=42)
    d.set_defaults(fn=_cmd_lab_demo)
    sub.add_parser("verify-custody", help="verify the custody hash chain").set_defaults(fn=_cmd_verify_custody)
    args = p.parse_args(argv)
    return int(args.fn(args))


if __name__ == "__main__":
    sys.exit(main())
