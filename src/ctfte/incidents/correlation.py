"""Incident correlation: link alerts that share an identity or (untrusted) IP within a time gap."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ctfte.constants import MITRE_CATALOG, Severity, bump_severity, max_severity
from ctfte.detection.scoring import priority_for
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection, noisy_or
from ctfte.utils import iso


@dataclass
class Cluster:
    detections: list[Detection]

    @property
    def start(self) -> datetime:
        return min(d.first_seen for d in self.detections)

    @property
    def end(self) -> datetime:
        return max(d.last_seen for d in self.detections)

    @property
    def users(self) -> list[str]:
        return sorted({u for d in self.detections for u in d.users})

    @property
    def ips(self) -> list[str]:
        return sorted({i for d in self.detections for i in d.ips})

    @property
    def services(self) -> list[str]:
        return sorted({s for d in self.detections for s in d.services})

    @property
    def detection_ids(self) -> list[str]:
        return sorted(d.detection_key for d in self.detections)

    def technique_ids(self) -> list[str]:
        seen: list[str] = []
        for d in sorted(self.detections, key=lambda x: x.first_seen):
            if d.technique_id and d.technique_id not in seen:
                seen.append(d.technique_id)
        return seen


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.p = list(range(n))

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def correlate(alerts: list[Detection], ctx: EntityContext, gap_s: int) -> list[Cluster]:
    """Entity-chaining: per entity (user / untrusted IP) alerts are chained while the gap between them
    stays <= gap_s; chains that share any alert are merged transitively (union-find)."""
    if not alerts:
        return []
    gap = timedelta(seconds=gap_s)
    by_entity: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, d in enumerate(alerts):
        for u in d.users:
            by_entity[("user", u)].append(i)
        for ip in d.ips:
            if not ctx.is_trusted_ip(ip):  # shared corporate egress must not glue unrelated users together
                by_entity[("ip", ip)].append(i)
    uf = _UnionFind(len(alerts))
    for idxs in by_entity.values():
        idxs.sort(key=lambda i: alerts[i].first_seen)
        cur_end = alerts[idxs[0]].last_seen
        anchor = idxs[0]
        for i in idxs[1:]:
            if alerts[i].first_seen - cur_end <= gap:
                uf.union(anchor, i)
                cur_end = max(cur_end, alerts[i].last_seen)
            else:
                anchor = i
                cur_end = alerts[i].last_seen
    groups: dict[int, list[Detection]] = defaultdict(list)
    for i, d in enumerate(alerts):
        groups[uf.find(i)].append(d)
    return sorted((Cluster(sorted(g, key=lambda d: (d.first_seen, d.detection_key))) for g in groups.values()), key=lambda c: c.start)


def summarize(cluster: Cluster, prior_incidents: int = 0) -> dict[str, Any]:
    """Incident-level scores: risk = max alert risk + 5/extra technique (+3 for repeat entities), capped at 100."""
    dets = cluster.detections
    techniques = cluster.technique_ids()
    risk = min(100.0, max(d.risk_score for d in dets) + 5.0 * max(len(techniques) - 1, 0) + (3.0 if prior_incidents else 0.0))
    severity: Severity = max_severity([d.severity for d in dets])
    if len(techniques) >= 3:
        severity = bump_severity(severity)
    anomalies = [d.anomaly_score for d in dets if d.anomaly_score is not None]
    top = max(dets, key=lambda d: d.risk_score)
    subject = cluster.users[0] if cluster.users else (cluster.ips[0] if cluster.ips else "unknown entity")
    if len(techniques) >= 2:
        title = f"Multi-stage activity on {subject}: " + " -> ".join(techniques)
    else:
        title = f"{top.name}"
    steps = "; ".join(
        f"{i}. {d.name}" + (f" [{d.technique_id}]" if d.technique_id else "")
        for i, d in enumerate(sorted(dets, key=lambda x: x.first_seen)[:12], 1)
    )
    summary = (
        f"{len(dets)} correlated signal(s) between {iso(cluster.start)} and {iso(cluster.end)} involving users "
        f"{', '.join(cluster.users) or 'n/a'} and IPs {', '.join(cluster.ips) or 'n/a'}. Sequence: {steps}."
    )
    return {
        "title": title[:500], "severity": str(severity), "risk_score": round(risk, 1), "priority": priority_for(risk),
        "threat_confidence": round(min(noisy_or([d.threat_confidence for d in dets]), 0.99), 4),
        "anomaly_score": max(anomalies) if anomalies else None,
        "techniques": [{"id": t, "name": MITRE_CATALOG[t]["name"], "tactics": MITRE_CATALOG[t]["tactics"]} for t in techniques],
        "summary": summary,
    }
