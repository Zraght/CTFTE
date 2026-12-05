"""Alembic environment: URL comes from CTFTE settings (never from alembic.ini); target = application metadata."""
from __future__ import annotations

from alembic import context
from sqlalchemy import engine_from_config, pool

from ctfte.config import get_settings
from ctfte.infrastructure.db import models  # noqa: F401  (registers tables on Base.metadata)
from ctfte.infrastructure.db.base import Base

config = context.config
target_metadata = Base.metadata


def _url():
    # An explicit URL set programmatically (tests, `ctfte db-upgrade`) wins over the environment.
    return config.attributes.get("sqlalchemy_url") or get_settings().sqlalchemy_url


def run_migrations_offline() -> None:
    context.configure(url=str(_url().render_as_string(hide_password=False) if hasattr(_url(), "render_as_string") else _url()),
                      target_metadata=target_metadata, literal_binds=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = config.attributes.get("connection")
    if connectable is None:
        section = config.get_section(config.config_ini_section) or {}
        connectable = engine_from_config(section, prefix="sqlalchemy.", poolclass=pool.NullPool, url=_url())
        with connectable.connect() as connection:
            _run(connection)
        return
    _run(connectable)


def _run(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
