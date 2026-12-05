from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ctfte.api.app import create_app
from ctfte.config import Settings
from ctfte.infrastructure.db.session import create_db_engine, init_database, make_session_factory

ADMIN_KEY = "test-admin-key-0123456789abcdef0123"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        _env_file=None, env="test", database_url="sqlite://", data_dir=tmp_path, bootstrap_admin_key=ADMIN_KEY,
        rate_limit_per_minute=0, context_file=ROOT / "config" / "lab_context.json",
    )


@pytest.fixture
def db_session(settings):
    engine = create_db_engine(settings)
    init_database(engine)
    with make_session_factory(engine)() as session:
        yield session


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as c:
        yield c


@pytest.fixture
def admin(client):
    return {"X-API-Key": ADMIN_KEY}
