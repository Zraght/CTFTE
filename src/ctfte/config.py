"""Centralised, validated configuration (12-factor: environment + optional Docker secrets files)."""
from __future__ import annotations

import ipaddress
import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

from ctfte.security.secrets_policy import secret_problems, signing_key_problems

_SECRETS_DIR = Path("/run/secrets")


class DetectionConfig(BaseModel):
    """Detection, scoring and correlation tunables. Defaults are documented in docs/scoring.md."""

    bucket_minutes: int = 15
    lookback_days: int = 7
    # T1110
    brute_force_window_s: int = 600
    brute_force_min_failures: int = 10
    spray_min_distinct_users: int = 5
    # T1078
    success_after_failures_min: int = 5
    success_after_failures_window_s: int = 900
    new_login_min_history: int = 5
    new_login_points_threshold: int = 3
    business_hours_start: int = 7  # UTC, inclusive
    business_hours_end: int = 19  # UTC, exclusive
    # T1087
    discovery_window_s: int = 600
    discovery_min_calls: int = 8
    discovery_min_distinct_actions: int = 3
    # T1567 (volume heuristic)
    exfil_window_s: int = 900
    exfil_min_bytes: int = 500 * 1024 * 1024
    exfil_min_objects: int = 20
    # ML / hybrid
    ml_min_train_buckets: int = 100
    ml_feature_set: str = "compact"  # selected on validation seeds only (docs/ml-methodology.md)
    ml_seed: int = 42
    ml_n_estimators: int = 200
    ml_max_samples: int = 256
    ml_alert_threshold: float = 0.99
    ml_corroboration_weight: float = 0.6
    baseline_consistent_below: float = 0.5
    baseline_consistent_factor: float = 0.6
    hybrid_risk_threshold: float = 45.0
    # service-account profiles (docs/service-profiles.md)
    profile_counter_evidence_factor: float = 0.35  # confidence multiplier when every checked dimension conforms
    profile_conformant_risk_factor: float = 0.6  # risk multiplier (same magnitude as baseline_consistent_factor)
    profile_deviation_evidence: float = 0.25  # noisy-OR evidence added per deviating dimension (capped at 0.9)
    # ML may override a declared profile only when it is MORE anomalous than every training bucket (percentile 1.0).
    # Chosen from validation seeds: at 0.99 about 2% of legitimate recurring service runs were re-alerted (a recurring
    # nightly job is >1% of the training mass, so the 99th percentile cuts through it); see docs/service-profiles.md.
    profile_ml_override_anomaly: float = 1.0
    profile_severity_bump_deviations: int = 2  # deviating dimensions needed to raise severity one level
    # correlation
    correlation_gap_s: int = 3600


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CTFTE_",
        env_nested_delimiter="__",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        secrets_dir=str(_SECRETS_DIR) if _SECRETS_DIR.is_dir() else None,
    )

    env: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    log_json: bool = False

    database_url: str | None = None
    db_host: str = "localhost"
    db_port: int = 5432
    db_name: str = "ctfte"
    db_user: str = "ctfte"
    db_password: SecretStr | None = None

    data_dir: Path = Path("./data")
    context_file: Path | None = None

    api_key_pepper: SecretStr | None = None
    bootstrap_admin_key: SecretStr | None = None
    evidence_signing_key_b64: SecretStr | None = None

    max_body_bytes: int = Field(default=5_000_000, ge=1_024, le=100_000_000)
    max_batch_events: int = Field(default=5_000, ge=1, le=100_000)
    rate_limit_per_minute: int = Field(default=600, ge=0)  # 0 disables (not recommended)
    auth_failure_limit_per_minute: int = Field(default=20, ge=0)  # failed authentications per client IP
    rate_limit_max_tracked_keys: int = Field(default=50_000, ge=1_000)  # bounds limiter memory
    trusted_proxies: list[str] = Field(default_factory=list)  # CIDRs of reverse proxies allowed to set X-Forwarded-For
    enable_docs: bool = True
    allow_unsigned_models: bool = False  # development convenience only; ignored (forced off) in production

    late_event_threshold_s: int = 300
    max_future_skew_s: int = 300

    detection: DetectionConfig = DetectionConfig()

    # ---- derived -------------------------------------------------------------------------
    @property
    def is_sqlite(self) -> bool:
        if self.database_url:
            return self.database_url.startswith("sqlite")
        return self.db_password is None

    @property
    def sqlalchemy_url(self) -> str | URL:
        if self.database_url:
            return self.database_url
        if self.db_password is not None:
            return URL.create(
                "postgresql+psycopg",
                username=self.db_user,
                password=self.db_password.get_secret_value(),
                host=self.db_host,
                port=self.db_port,
                database=self.db_name,
            )
        return f"sqlite:///{(self.data_dir / 'ctfte.db').as_posix()}"

    @property
    def pepper(self) -> bytes:
        if self.api_key_pepper:
            return self.api_key_pepper.get_secret_value().encode()
        return self._dev_secret("dev_pepper").encode()

    def _dev_secret(self, name: str) -> str:
        """Per-installation random secret persisted under the data dir (0600). Never used in production
        (production requires explicit secrets), never a constant shared by every checkout."""
        path = Path(self.data_dir) / name
        if path.exists():
            return path.read_text().strip()
        path.parent.mkdir(parents=True, exist_ok=True)
        value = secrets.token_urlsafe(48)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(value)
        return value

    def secret_values(self) -> list[str]:
        """Every configured secret value, for log redaction."""
        vals = [self.api_key_pepper, self.bootstrap_admin_key, self.evidence_signing_key_b64, self.db_password]
        return [v.get_secret_value() for v in vals if v is not None]

    @property
    def model_signing_allowed_unsigned(self) -> bool:
        return self.allow_unsigned_models and self.env != "production"

    @property
    def docs_enabled(self) -> bool:
        return self.enable_docs and self.env != "production"

    @model_validator(mode="after")
    def _secret_guards(self) -> Settings:
        problems: list[str] = []
        strict = self.env == "production"
        named = {
            "CTFTE_API_KEY_PEPPER": self.api_key_pepper, "CTFTE_BOOTSTRAP_ADMIN_KEY": self.bootstrap_admin_key,
            "CTFTE_DB_PASSWORD": self.db_password,
        }
        if self.env != "test":
            for name, secret in named.items():
                if secret is not None and secret.get_secret_value():
                    problems += secret_problems(name, secret.get_secret_value(), strict=strict)
        if strict:
            if not self.api_key_pepper:
                problems.append("CTFTE_API_KEY_PEPPER is required")
            if not self.evidence_signing_key_b64:
                problems.append("CTFTE_EVIDENCE_SIGNING_KEY_B64 is required")
            else:
                problems += signing_key_problems("CTFTE_EVIDENCE_SIGNING_KEY_B64", self.evidence_signing_key_b64.get_secret_value())
            if self.is_sqlite:
                problems.append("a PostgreSQL database is required (SQLite is development-only)")
            if self.rate_limit_per_minute == 0:
                problems.append("CTFTE_RATE_LIMIT_PER_MINUTE=0 (rate limiting disabled) is not allowed in production")
        for cidr in self.trusted_proxies:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                problems.append(f"CTFTE_TRUSTED_PROXIES contains an invalid CIDR '{cidr}'")
        if problems:
            # Messages never contain secret values.
            raise ValueError(("insecure production configuration: " if strict else "invalid configuration: ") + "; ".join(problems))
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
