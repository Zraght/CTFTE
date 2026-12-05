"""Incident report generation (Markdown / JSON). Requires verified evidence integrity."""
from __future__ import annotations

import re
from typing import Any

from ctfte import __version__
from ctfte.errors import ConflictError, IntegrityViolation
from ctfte.forensics.custody import CustodyService
from ctfte.forensics.manifest import ManifestService
from ctfte.incidents.service import IncidentService, incident_to_dict
from ctfte.incidents.timeline import build_timeline
from ctfte.infrastructure.db.repositories import EventRepository, detection_row_to_dict
from ctfte.response.playbooks import recommend_steps
from ctfte.utils import canonical_json, iso, sha256_hex, utcnow

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>#|!])")


def md(text: Any, limit: int = 200) -> str:
    """Escape untrusted text for Markdown tables/paragraphs (telemetry is attacker-controlled)."""
    s = str(text if text is not None else "").replace("\r", " ").replace("\n", " ")[:limit]
    return _MD_SPECIAL.sub(r"\\\1", s)


class ReportService:
    def __init__(self, incidents: IncidentService, manifests: ManifestService, custody: CustodyService, events: EventRepository) -> None:
        self.incidents, self.manifests, self.custody, self.events = incidents, manifests, custody, events

    def generate(self, incident_id: str, fmt: str, actor: str, role: str | None = None) -> tuple[str, str]:
        """Return (content, media_type). Refuses to report if evidence is missing or fails verification."""
        inc = self.incidents.get(incident_id)
        verification = self.manifests.verify_all(incident_id, actor, role)
        if not verification["ok"]:
            if verification["items_checked"] == 0 or verification["manifest"].get("problems") == ["no_manifest"]:
                raise ConflictError("preserve evidence and generate a manifest before requesting a report", details=verification)
            raise IntegrityViolation("evidence integrity verification failed; report refused", details=verification)
        dets = self.incidents.detections_of(inc)
        timeline = build_timeline(self.events, inc, dets, limit=300)
        manifest_row = self.manifests.latest(incident_id)
        data: dict[str, Any] = {
            "report": {"generated_at": iso(utcnow()), "generated_by": actor, "generator": f"ctfte/{__version__}"},
            "incident": incident_to_dict(inc),
            "detections": [detection_row_to_dict(d) for d in dets],
            "timeline": timeline,
            "evidence": {
                "manifest_id": manifest_row.id, "manifest_version": manifest_row.version, "manifest_sha256": manifest_row.content_sha256,
                "signing_key_id": manifest_row.signing_key_id, "integrity_verification": verification,
            },
            "custody_recent": self.custody.for_incident(incident_id)[-25:],
            "recommended_response_advisory": [
                {k: s[k] for k in ("step_id", "title", "description", "category", "risk", "requires_approval")}
                for s in recommend_steps([t["id"] for t in inc.techniques])
            ],
            "limitations": [
                "Hashes show integrity since acquisition, not authenticity of the original source.",
                "Timestamps come from the server clock; no external trusted timestamp authority is used.",
                "Scores are heuristic triage aids, not probabilities.",
            ],
        }
        content = canonical_json(data) if fmt == "json" else _markdown(data)
        self.custody.record("report_generated", actor, role=role, incident_id=incident_id, detail={"format": fmt, "report_sha256": sha256_hex(content), "manifest_id": manifest_row.id})
        self.incidents.session.commit()
        return content, ("application/json" if fmt == "json" else "text/markdown")


def _markdown(d: dict[str, Any]) -> str:
    inc = d["incident"]
    L: list[str] = [
        f"# Incident Report {md(inc['id'])}", "", f"**{md(inc['title'], 400)}**", "",
        f"- Severity: **{md(inc['severity'])}**  |  Priority: **{md(inc['priority'])}**  |  Status: {md(inc['status'])}  |  Revision: {inc['revision']}",
        f"- Risk Score: **{inc['risk_score']}**  |  Threat Confidence: {inc['threat_confidence']}  |  Anomaly Score: {inc['anomaly_score']}",
        f"- Window (UTC): {md(inc['start_time'])} -> {md(inc['end_time'])}",
        f"- Users: {md(', '.join(inc['users']), 400)}  |  IPs: {md(', '.join(inc['ips']), 400)}",
        "", "## Summary", "", md(inc["summary"], 2000), "", "## MITRE ATT&CK mapping (implemented techniques only)", "",
        "| Technique | Name | Tactics |", "|---|---|---|",
    ]
    L += [f"| {md(t['id'])} | {md(t['name'])} | {md(', '.join(t['tactics']))} |" for t in inc["techniques"]] or ["| - | - | - |"]
    L += ["", "## Signals", "", "| Detection | Source | Severity | Risk | Confidence | Alert |", "|---|---|---|---|---|---|"]
    for x in d["detections"]:
        L.append(f"| {md(x['name'], 120)} | {md(x['source'])} | {md(x['severity'])} | {x['risk_score']} | {x['threat_confidence']} | {x['is_alert']} |")
    L += ["", "### Explanations", ""]
    for x in d["detections"]:
        fusion = x["explanation"].get("fusion", {})
        L.append(f"- **{md(x['name'], 120)}**: {md(fusion.get('summary') or x['description'], 400)}")
        for f in (x["explanation"].get("shap", {}) or {}).get("top_features", [])[:3]:
            L.append(f"  - {md(f['feature'])}: value {f['value']} (baseline median {f['baseline_median']}), contribution {f['contribution']}")
    L += ["", "## Timeline (UTC)", "", "| Time | Type | Detail | User | Source IP |", "|---|---|---|---|---|"]
    for e in d["timeline"]["entries"]:
        if e["type"] == "event":
            detail = f"{e['action']} ({e['outcome']})" + (" LATE" if e["is_late"] else "") + ("" if e["in_evidence"] else " [context]")
            L.append(f"| {md(e['timestamp'])} | event | {md(detail)} | {md(e['user'])} | {md(e['source_ip'])} |")
        else:
            L.append(f"| {md(e['timestamp'])} | **detection** | {md(e['name'], 120)} {md(e.get('technique_id') or '')} | | |")
    if d["timeline"]["truncated"]:
        L.append(f"\n_Timeline truncated: showing 300 of {d['timeline']['total_entries']} entries._")
    ev = d["evidence"]
    L += [
        "", "## Evidence & integrity", "",
        f"- Manifest `{md(ev['manifest_id'])}` v{ev['manifest_version']}, SHA-256 `{ev['manifest_sha256']}`, Ed25519 key `{md(ev['signing_key_id'])}`",
        f"- Items verified: {ev['integrity_verification']['items_checked']}; custody chain valid: {ev['integrity_verification']['custody_chain']['ok']}; manifest valid: {ev['integrity_verification']['manifest']['ok']}",
        "", "## Chain of custody (most recent entries)", "", "| Seq | Time | Action | Actor |", "|---|---|---|---|",
    ]
    L += [f"| {c['seq']} | {md(c['timestamp'])} | {md(c['action'])} | {md(c['actor'])} |" for c in d["custody_recent"]]
    L += ["", "## Recommended response (ADVISORY - nothing is executed by CTFTE)", ""]
    L += [f"- [{md(s['category'])}/{md(s['risk'])}{', needs approval' if s['requires_approval'] else ''}] **{md(s['title'])}** - {md(s['description'], 400)}" for s in d["recommended_response_advisory"]]
    L += ["", "## Limitations", ""] + [f"- {md(x, 400)}" for x in d["limitations"]]
    L += ["", f"_Generated {md(d['report']['generated_at'])} by {md(d['report']['generated_by'])} ({md(d['report']['generator'])})._", ""]
    return "\n".join(L)
