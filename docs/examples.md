# Illustrative examples

> **These samples were written by hand to show structure. They were NOT produced by running the system.** Hashes, ids and numbers are placeholders. Generate real artifacts with `ctfte lab-demo --out out/demo` (`incident.json`, `timeline.json`, `manifest.json`, `report.md`, `evaluation.md`).

## Incident (shape)

```json
{
  "id": "INC-XXXXXXXXXX",
  "title": "Multi-stage activity on ivan.eng: T1110 -> T1078 -> T1087 -> T1098 -> T1567",
  "status": "open", "severity": "critical", "priority": "P1",
  "risk_score": 100.0, "threat_confidence": 0.99, "anomaly_score": 1.0,
  "techniques": [{"id": "T1110", "name": "Brute Force", "tactics": ["Credential Access"]}],
  "users": ["ivan.eng"], "ips": ["203.0.113.77"],
  "detection_ids": ["<sha256>", "..."],
  "revision": 2
}
```

## Revision history after a late event (shape)

```json
[
  {"revision": 1, "reason": "initial_correlation", "actor": "system", "changes": {"detections_added": ["<id>"]}},
  {"revision": 2, "reason": "late_event_reprocessing", "actor": "lab-seeder",
   "changes": {"detections_added": ["<id>"], "risk_before": 88.0, "risk_after": 100.0}}
]
```

## Rule explanation (shape)

```json
{"type": "rule", "rule_id": "R-T1110-001", "technique": "T1110",
 "conditions_met": {"window_seconds": 600, "threshold_failures": 10, "observed_failures": 30, "distinct_accounts": 1},
 "fusion": {"rule_confidence": 0.6, "ml_corroboration_strength": 0.6, "anomaly_score": 1.0, "summary": "rule R-T1110-001 fired ...; risk .. -> ALERT"}}
```

## ML explanation (shape)

```json
{"type": "ml", "model": "IsolationForest", "anomaly_score": 1.0,
 "shap": {"method": "shap_tree_explainer",
          "top_features": [{"feature": "n_auth_fail", "value": 30.0, "baseline_median": 0.0, "contribution": -0.21}]}}
```

## Evidence manifest (shape)

```json
{
  "manifest_id": "mf_...", "version": 1, "content_sha256": "<sha256>",
  "signature_algorithm": "Ed25519", "signing_key_id": "<16 hex>", "public_key_b64": "<base64>", "signature_b64": "<base64>",
  "manifest": {
    "incident_id": "INC-XXXXXXXXXX", "hash_algorithm": "SHA-256",
    "items": [
      {"evidence_id": "ev_...", "kind": "raw_event", "source_ref": "<raw id>", "sha256": "<sha256>", "derived_from": null, "transformation": null},
      {"evidence_id": "ev_...", "kind": "normalized_event", "source_ref": "evt_...", "sha256": "<sha256>",
       "derived_from": "<raw evidence id>", "transformation": "normalize:identity_auth@ctfte-event-1.0"}
    ],
    "items_root_sha256": "<sha256>",
    "timestamp_source": "server UTC clock (no external trusted timestamp authority)"
  }
}
```

## Verifying a manifest outside CTFTE (Python)

```python
import base64, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
doc = json.load(open("manifest.json"))
# the signed bytes are the canonical JSON of doc["manifest"]
canonical = json.dumps(doc["manifest"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
Ed25519PublicKey.from_public_bytes(base64.b64decode(doc["public_key_b64"])).verify(base64.b64decode(doc["signature_b64"]), canonical)
```

(`ensure_ascii=False` matches CTFTE's canonicalisation; `verify` raises `InvalidSignature` on mismatch. Trust the public key only via a channel independent of the manifest itself.)

## Service-account profile outcomes (REAL output)

Unlike the samples above, this one was produced by running the engine (seed 42, extended scenarios; the file is
[`results/service_profile_examples.json`](results/service_profile_examples.json)). A legitimate `svc-inventory` run is
traced, damped and not alerted; the same pipeline raises an alert for the compromised `svc-etl` credentials and says why.

```json
{"legitimate_svc_inventory_run": {"rule": "R-T1087-001", "threat_confidence": 0.21, "risk_score": 20.3, "is_alert": false,
   "suppressed_reason": "service_profile_conformant",
   "service_profile": {"conformant": true, "deviations": [], "effect": "counter_evidence",
                       "rule_confidence_before_profile": 0.6, "rule_confidence_after_profile": 0.21}},
 "compromised_svc_etl": {"rule": "R-T1567-001", "severity": "critical", "threat_confidence": 0.97, "risk_score": 89.2, "is_alert": true,
   "service_profile": {"conformant": false, "deviations": ["origin", "schedule", "volume"], "effect": "deviation_evidence"}}}
```
