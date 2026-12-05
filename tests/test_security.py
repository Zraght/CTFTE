"""Security hardening: secrets, API protection, rate limiting, model artifacts, evidence integrity, migrations."""
import asyncio
import base64
import json
import logging
import os
import stat
import threading

import pytest
from conftest import ADMIN_KEY, ROOT
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import DBAPIError

from ctfte.api.app import create_app
from ctfte.application.experiment import records_to_frame
from ctfte.application.model_store import MANIFEST_SUFFIX, ModelStore
from ctfte.config import Settings
from ctfte.detection.pipeline import train_from_frame
from ctfte.errors import IntegrityViolation
from ctfte.forensics.signing import Signer
from ctfte.logging_config import RedactingFilter, redact, register_secrets
from ctfte.security.body_limit import BodySizeLimitMiddleware
from ctfte.security.client_ip import parse_networks, resolve_client_ip
from ctfte.security.rate_limit import InMemorySlidingWindowBackend, RateLimiter
from ctfte.security.secrets_policy import KNOWN_EXAMPLE_SECRETS, secret_problems, signing_key_problems
from ctfte.synthetic.generator import generate_lab_dataset

GOOD = "Xk3v9Qw2LmP7sRt5Yb8Nc1Zd4Fh6Jg0A"  # 32 chars, mixed
GOOD_SEED = base64.b64encode(bytes(range(7, 39))).decode()
PROD = dict(_env_file=None, env="production", database_url="postgresql+psycopg://u:p@localhost/db")


# ---- secrets ----------------------------------------------------------------------------------
def test_production_rejects_default_and_example_credentials():
    for bad in KNOWN_EXAMPLE_SECRETS:
        with pytest.raises(ValueError, match="known example"):
            Settings(**PROD, api_key_pepper=bad, evidence_signing_key_b64=GOOD_SEED)
    with pytest.raises(ValueError, match="known example"):
        Settings(**PROD, api_key_pepper=GOOD, bootstrap_admin_key="dev-bootstrap-admin-key-change-me-0123456789", evidence_signing_key_b64=GOOD_SEED)


def test_production_requires_strong_random_secrets():
    with pytest.raises(ValueError, match="CTFTE_API_KEY_PEPPER is required"):
        Settings(**PROD, evidence_signing_key_b64=GOOD_SEED)
    with pytest.raises(ValueError, match="at least 32"):
        Settings(**PROD, api_key_pepper="short", evidence_signing_key_b64=GOOD_SEED)
    with pytest.raises(ValueError, match="randomness"):
        Settings(**PROD, api_key_pepper="a" * 40, evidence_signing_key_b64=GOOD_SEED)
    with pytest.raises(ValueError, match="placeholder"):
        Settings(**PROD, api_key_pepper="Xk3v9Qw2LmP7sRt5Yb8Nc1Zd4Fh6Jg0A-password", evidence_signing_key_b64=GOOD_SEED)
    with pytest.raises(ValueError, match="degenerate"):
        Settings(**PROD, api_key_pepper=GOOD, evidence_signing_key_b64=base64.b64encode(b"\x01" * 32).decode())
    with pytest.raises(ValueError, match="PostgreSQL"):
        Settings(_env_file=None, env="production", api_key_pepper=GOOD, evidence_signing_key_b64=GOOD_SEED)
    with pytest.raises(ValueError, match="disabled"):
        Settings(**PROD, api_key_pepper=GOOD, evidence_signing_key_b64=GOOD_SEED, rate_limit_per_minute=0)
    assert Settings(**PROD, api_key_pepper=GOOD, bootstrap_admin_key=GOOD[::-1] + "Q9", evidence_signing_key_b64=GOOD_SEED).env == "production"


def test_error_messages_never_contain_the_secret():
    secret = "dev-bootstrap-admin-key-change-me-0123456789"
    assert secret not in " ".join(secret_problems("X", secret))
    with pytest.raises(ValueError) as e:
        Settings(**PROD, api_key_pepper="weakweakweakweakweakweakweakweak1", evidence_signing_key_b64=GOOD_SEED)
    assert "weakweak" not in str(e.value)


def test_development_refuses_the_published_example_key_and_has_no_constant_pepper(tmp_path):
    with pytest.raises(ValueError, match="known example"):
        Settings(_env_file=None, env="development", data_dir=tmp_path, bootstrap_admin_key="dev-bootstrap-admin-key-change-me-0123456789")
    a = Settings(_env_file=None, env="development", data_dir=tmp_path / "a").pepper
    b = Settings(_env_file=None, env="development", data_dir=tmp_path / "b").pepper
    assert a != b and len(a) >= 48  # per-installation random, not a constant shared by every checkout
    assert Settings(_env_file=None, env="development", data_dir=tmp_path / "a").pepper == a  # stable across restarts
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "a" / "dev_pepper").stat().st_mode) == 0o600


def test_example_env_file_contains_no_usable_secret():
    text_ = (ROOT / ".env.example").read_text()
    active = {ln.split("=", 1)[0]: ln.split("=", 1)[1].split("#")[0].strip() for ln in text_.splitlines() if ln and not ln.startswith("#") and "=" in ln}
    for key in ("CTFTE_API_KEY_PEPPER", "CTFTE_BOOTSTRAP_ADMIN_KEY", "CTFTE_EVIDENCE_SIGNING_KEY_B64", "CTFTE_DB_PASSWORD"):
        assert not active.get(key)
    assert not (ROOT / ".env").exists()
    assert not any(v in text_ for v in KNOWN_EXAMPLE_SECRETS if len(v) > 12)


def test_secrets_are_redacted_from_logs(caplog):
    register_secrets(["super-secret-pepper-value-123456"])
    assert "super-secret" not in redact("pepper=super-secret-pepper-value-123456")
    assert "ctfte_" not in redact("auth ok key=ctfte_" + "A" * 40)
    assert "hunter2" not in redact("postgresql+psycopg://ctfte:hunter2@db/ctfte")
    rec = logging.LogRecord("x", logging.ERROR, __file__, 1, "boom %s", ("super-secret-pepper-value-123456",), None)
    RedactingFilter().filter(rec)
    assert "super-secret" not in rec.getMessage()
    assert signing_key_problems("K", "###") and not signing_key_problems("K", GOOD_SEED)


# ---- API protection ---------------------------------------------------------------------------
def _client(tmp_path, **kw):
    s = Settings(_env_file=None, env="test", database_url="sqlite://", data_dir=tmp_path, bootstrap_admin_key=ADMIN_KEY,
                 context_file=ROOT / "config" / "lab_context.json", **{"rate_limit_per_minute": 0, **kw})
    return TestClient(create_app(s), raise_server_exceptions=False)


def test_body_limit_by_content_length_and_streaming_without_it(tmp_path):
    with _client(tmp_path, max_body_bytes=2048) as c:
        h = {"X-API-Key": ADMIN_KEY, "Content-Type": "application/json"}
        big = json.dumps({"source_type": "cloud_api", "source_name": "x", "events": [{"a": "b" * 5000}]})
        r = c.post("/v1/ingest/events", content=big, headers=h)
        assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
        # chunked transfer: no Content-Length at all, so only counting the bytes can stop it
        r2 = c.post("/v1/ingest/events", content=(chunk for chunk in [big[:1500].encode(), big[1500:].encode()]), headers=h)
        assert r2.status_code == 413
        assert c.get("/health/live").status_code == 200  # server still healthy


def test_body_limit_middleware_counts_real_bytes_even_if_content_length_lies():
    seen = []

    async def app(scope, receive, send):
        while True:
            msg = await receive()
            seen.append(len(msg.get("body", b"")))
            if not msg.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    out = []

    async def run():
        chunks = [{"type": "http.request", "body": b"x" * 600, "more_body": True} for _ in range(3)] + [{"type": "http.request", "body": b"", "more_body": False}]
        it = iter(chunks)

        async def receive():
            return next(it)

        async def send(m):
            out.append(m)

        scope = {"type": "http", "headers": [(b"content-length", b"10")]}  # lies: claims 10 bytes
        await BodySizeLimitMiddleware(app, 1000)(scope, receive, send)

    asyncio.run(run())
    assert out[0]["status"] == 413 and sum(seen) < 1800


def test_malformed_and_invalid_requests_do_not_leak_internals(tmp_path):
    with _client(tmp_path) as c:
        h = {"X-API-Key": ADMIN_KEY, "Content-Type": "application/json"}
        r = c.post("/v1/ingest/events", content=b"{not json", headers=h)
        assert r.status_code == 422 and "Traceback" not in r.text and "ctfte/" not in r.text
        r = c.post("/v1/ingest/events", json={"source_type": "nope", "source_name": "../../x", "events": []}, headers=h)
        assert r.status_code == 422 and "input" not in json.dumps(r.json())
        assert c.post("/v1/ingest/events", json={"source_type": "cloud_api", "source_name": "x", "events": [1, 2]}, headers=h).status_code == 422
        r = c.get("/v1/events?limit=100000", headers=h)
        assert r.status_code == 422
        assert c.get("/does/not/exist", headers=h).json()["error"]["code"] == "http_error"
        assert "x-request-id" in {k.lower() for k in r.headers}


def test_batch_size_limit(tmp_path):
    with _client(tmp_path, max_batch_events=3) as c:
        ev = [{"event_id": f"e{i}", "event_time": "2025-03-03T10:00:00Z", "user": "bob.dev", "result": "success"} for i in range(4)]
        r = c.post("/v1/ingest/events", json={"source_type": "identity_auth", "source_name": "idp", "events": ev}, headers={"X-API-Key": ADMIN_KEY})
        assert r.status_code == 413


def test_authn_authz_and_least_privilege(tmp_path):
    with _client(tmp_path) as c:
        admin = {"X-API-Key": ADMIN_KEY}
        mk = lambda role: {"X-API-Key": c.post("/v1/admin/api-keys", json={"name": f"k-{role}", "role": role}, headers=admin).json()["api_key"]}  # noqa: E731
        viewer, analyst = mk("viewer"), mk("analyst")
        assert c.get("/v1/incidents").status_code == 401
        assert c.post("/v1/ingest/events", json={}, headers=viewer).status_code == 403
        assert c.post("/v1/ml/train", headers=viewer).status_code == 403
        assert c.post("/v1/ml/train", headers=analyst).status_code == 403
        assert c.get("/v1/admin/audit", headers=analyst).status_code == 403
        assert c.post("/v1/admin/api-keys", json={"name": "x-1", "role": "admin"}, headers=analyst).status_code == 403
        denied = [a for a in c.get("/v1/admin/audit", headers=admin).json()["items"] if a["action"] == "authz.denied"]
        assert len(denied) >= 4 and all("api_key" not in json.dumps(a) for a in denied)


def test_failed_authentication_is_throttled_per_ip_even_when_rotating_keys(tmp_path):
    with _client(tmp_path, auth_failure_limit_per_minute=5) as c:
        codes = [c.get("/v1/incidents", headers={"X-API-Key": f"guess-{i}-" + "x" * 30}).status_code for i in range(12)]
        assert codes[:5] == [401] * 5 and set(codes[5:]) == {429}
        r = c.get("/v1/incidents", headers={"X-API-Key": ADMIN_KEY})
        assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1  # the budget is per IP, a valid key cannot bypass the lockout


def test_rate_limit_headers_and_429(tmp_path):
    with _client(tmp_path, rate_limit_per_minute=3) as c:
        codes = [c.get("/v1/incidents", headers={"X-API-Key": ADMIN_KEY}) for _ in range(5)]
        assert [r.status_code for r in codes] == [200, 200, 200, 429, 429]
        assert int(codes[3].headers["Retry-After"]) >= 1 and codes[0].headers["RateLimit-Limit"] == "3"
        assert c.get("/health/live").status_code == 200  # health probes are exempt


# ---- rate limiter unit behaviour ----------------------------------------------------------------
class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_sliding_window_and_accurate_retry_after():
    clk = FakeClock()
    rl = RateLimiter(3, backend=InMemorySlidingWindowBackend(clock=clk))
    assert [rl.check("a").allowed for _ in range(3)] == [True] * 3
    d = rl.check("a")
    assert not d.allowed and d.retry_after_s == 60
    clk.t += 45
    assert rl.check("a").retry_after_s == 15
    clk.t += 16
    assert rl.check("a").allowed
    assert rl.check("other").allowed  # independent identities


def test_limiter_memory_is_bounded_under_identity_flood():
    be = InMemorySlidingWindowBackend(max_keys=100)
    rl = RateLimiter(5, backend=be)
    for i in range(10_000):
        rl.check(f"attacker-{i}")
    assert len(be) <= 100


def test_limiter_is_exact_under_concurrency():
    rl = RateLimiter(50)
    allowed = []
    lock = threading.Lock()

    def worker():
        for _ in range(10):
            ok = rl.allow("shared")
            with lock:
                allowed.append(ok)

    ts = [threading.Thread(target=worker) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sum(allowed) == 50 and len(allowed) == 200


def test_forwarded_for_only_trusted_from_configured_proxies():
    trusted = parse_networks(["10.0.0.0/8"])
    assert resolve_client_ip("203.0.113.9", "1.2.3.4", trusted) == "203.0.113.9"  # untrusted peer cannot spoof
    assert resolve_client_ip("10.0.0.5", "1.2.3.4, 10.0.0.9", trusted) == "1.2.3.4"
    assert resolve_client_ip("10.0.0.5", "6.6.6.6, 1.2.3.4", trusted) == "1.2.3.4"  # left entries are attacker-controlled
    assert resolve_client_ip("10.0.0.5", "garbage", trusted) == "10.0.0.5"
    assert resolve_client_ip("10.0.0.5", "1.2.3.4", []) == "10.0.0.5"


# ---- ML artifact security -----------------------------------------------------------------------
@pytest.fixture
def store_env(tmp_path):
    ds = generate_lab_dataset(101)
    model = train_from_frame(records_to_frame(ds.baseline), ds.context, Settings(_env_file=None).detection)
    s = Settings(_env_file=None, env="test", data_dir=tmp_path)
    signer = Signer(Ed25519PrivateKey.generate())
    return s, signer, ModelStore(s, signer), model


def test_signed_model_roundtrip(store_env):
    s, signer, store, model = store_env
    st = store.save(model, "m1")
    loaded = store.load("m1", st.filename, st.sha256)
    assert loaded.feature_names == model.feature_names and loaded.reference.n_events == model.reference.n_events


def test_tampered_artifact_is_refused(store_env):
    s, _, store, model = store_env
    st = store.save(model, "m1")
    (store.dir / st.filename).write_bytes((store.dir / st.filename).read_bytes() + b"\x00")
    with pytest.raises(IntegrityViolation, match="hash"):
        store.load("m1", st.filename, st.sha256)


def test_attacker_who_rewrites_artifact_manifest_and_registry_hash_still_fails(store_env):
    """A hash stored where the attacker can write proves nothing: authenticity needs a key the attacker lacks."""
    import hashlib

    s, _, store, model = store_env
    st = store.save(model, "m1")
    evil = b"malicious pickle would be here"
    (store.dir / st.filename).write_bytes(evil)
    new_sha = hashlib.sha256(evil).hexdigest()  # attacker updates the registry hash too...
    m = json.loads((store.dir / (st.filename + MANIFEST_SUFFIX)).read_text())
    m["sha256"] = new_sha  # ...and the manifest
    (store.dir / (st.filename + MANIFEST_SUFFIX)).write_text(json.dumps(m))
    with pytest.raises(IntegrityViolation, match="signature"):
        store.load("m1", st.filename, new_sha)


def test_artifact_signed_by_another_installation_is_refused(store_env, tmp_path):
    s, _, store, model = store_env
    st = store.save(model, "m1")
    other = ModelStore(s, Signer(Ed25519PrivateKey.generate()))
    with pytest.raises(IntegrityViolation, match="signature"):
        other.load("m1", st.filename, st.sha256)


def test_manifest_cannot_be_replayed_for_another_registry_entry(store_env):
    s, _, store, model = store_env
    a = store.save(model, "m1")
    b = store.save(model, "m2")
    (store.dir / (b.filename + MANIFEST_SUFFIX)).write_text((store.dir / (a.filename + MANIFEST_SUFFIX)).read_text())
    with pytest.raises(IntegrityViolation):
        store.load("m2", b.filename, b.sha256)


def test_unsigned_models_refused_unless_explicitly_allowed_outside_production(store_env):
    s, signer, store, model = store_env
    st = store.save(model, "m1")
    (store.dir / (st.filename + MANIFEST_SUFFIX)).unlink()
    with pytest.raises(IntegrityViolation, match="no signature"):
        store.load("m1", st.filename, st.sha256)
    relaxed = ModelStore(Settings(_env_file=None, env="development", data_dir=s.data_dir, allow_unsigned_models=True), signer)
    assert relaxed.load("m1", st.filename, st.sha256).feature_set == model.feature_set
    prod_like = Settings(**PROD, api_key_pepper=GOOD, evidence_signing_key_b64=GOOD_SEED, allow_unsigned_models=True, data_dir=s.data_dir)
    assert prod_like.model_signing_allowed_unsigned is False  # the escape hatch does not exist in production


@pytest.mark.parametrize("name", ["../../etc/passwd", "..\\evil.joblib", "/abs/evil.joblib", "a/b.joblib", "evil.pkl", "x" * 300 + ".joblib", ""])
def test_registry_paths_cannot_escape_the_models_directory(store_env, name):
    _, _, store, model = store_env
    store.save(model, "m1")
    with pytest.raises(IntegrityViolation):
        store.load("m1", name, "0" * 64)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions/symlinks")
def test_symlinked_and_world_writable_artifacts_are_refused(store_env, tmp_path):
    s, signer, store, model = store_env
    st = store.save(model, "m1")
    target = store.dir / st.filename
    link = store.dir / "link.joblib"
    link.symlink_to(target)
    with pytest.raises(IntegrityViolation, match="symlink"):
        store.load("m1", "link.joblib", st.sha256)
    target.chmod(0o666)
    prod = Settings(**PROD, api_key_pepper=GOOD, evidence_signing_key_b64=GOOD_SEED, data_dir=s.data_dir)
    with pytest.raises(IntegrityViolation, match="permissions"):
        ModelStore(prod, signer).load("m1", st.filename, st.sha256)


def test_pickle_risk_is_documented():
    doc = (ROOT / "docs" / "security.md").read_text().lower()
    assert "pickle" in doc and "residual risk" in doc


# ---- evidence integrity -------------------------------------------------------------------------
def test_evidence_and_audit_tables_are_append_only(db_session):
    from ctfte.security.audit import AuditService

    AuditService(db_session).record(actor="a", action="x.y", outcome="ok")
    db_session.execute(text("INSERT INTO raw_events (id,dedup_key,source_type,source_name,batch_id,received_at,raw_json,raw_sha256) "
                            "VALUES ('r1','d1','cloud_api','s','b','2025-01-01 00:00:00','{}','00')"))
    db_session.commit()
    for stmt in ("UPDATE audit_log SET actor='mallory'", "DELETE FROM audit_log", "UPDATE raw_events SET raw_json='forged'", "DELETE FROM raw_events"):
        with pytest.raises(DBAPIError):
            db_session.execute(text(stmt))
        db_session.rollback()


def test_manifest_verification_detects_a_modified_manifest(tmp_path):
    from ctfte.forensics.signing import verify_signature

    sgn = Signer(Ed25519PrivateKey.generate())
    manifest = json.dumps({"items": [{"sha256": "aa"}]}, sort_keys=True).encode()
    sig = sgn.sign(manifest)
    assert verify_signature(sgn.public_key_b64, manifest, sig)
    assert not verify_signature(sgn.public_key_b64, manifest.replace(b"aa", b"bb"), sig)
    assert not verify_signature(Signer(Ed25519PrivateKey.generate()).public_key_b64, manifest, sig)


# ---- database migrations -------------------------------------------------------------------------
def test_alembic_initial_migration_matches_the_orm_schema_and_triggers(tmp_path):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from ctfte.infrastructure.db import migrate
    from ctfte.infrastructure.db.base import Base

    eng = create_engine(f"sqlite:///{tmp_path}/m.db")
    migrate.upgrade(eng)
    with eng.connect() as c:
        assert compare_metadata(MigrationContext.configure(c), Base.metadata) == []
        triggers = {r[0] for r in c.exec_driver_sql("select name from sqlite_master where type='trigger'")}
        assert {"audit_log_no_update", "custody_log_no_delete", "raw_events_no_update"} <= triggers
        c.exec_driver_sql("INSERT INTO audit_log (timestamp, actor, action, outcome, detail) VALUES ('2025-01-01','a','x','ok','{}')")
        c.commit()
        with pytest.raises(DBAPIError):
            c.exec_driver_sql("DELETE FROM audit_log")


def test_alembic_stamp_adopts_an_existing_install_without_touching_data(tmp_path):
    from ctfte.infrastructure.db import migrate
    from ctfte.infrastructure.db.session import init_database

    eng = create_engine(f"sqlite:///{tmp_path}/old.db")
    init_database(eng)  # how installations were created before Alembic existed
    with eng.begin() as c:
        c.exec_driver_sql("INSERT INTO api_keys (id,name,role,key_hash,key_prefix,active,created_at,created_by) VALUES ('1','legacy','admin','h','p',1,'2025-01-01','sys')")
    migrate.stamp(eng)
    migrate.upgrade(eng)  # already at head: no-op, no error, no data loss
    with eng.connect() as c:
        assert c.exec_driver_sql("select name from api_keys").scalar() == "legacy"
        assert c.exec_driver_sql("select version_num from alembic_version").scalar() == "0001"
    assert "ml_models" in inspect(eng).get_table_names()


def test_alembic_downgrade_removes_everything(tmp_path):
    from alembic import command

    from ctfte.infrastructure.db import migrate

    eng = create_engine(f"sqlite:///{tmp_path}/d.db")
    migrate.upgrade(eng)
    command.downgrade(migrate.alembic_config(eng), "base")
    assert set(inspect(eng).get_table_names()) <= {"alembic_version"}
