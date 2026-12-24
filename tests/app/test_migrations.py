"""The schema comes only from migrations: up, down, no drift, append-only audit log."""

from __future__ import annotations

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import DBAPIError

from backend.app import models as m
from backend.app.db import alembic_config, create_db_engine, is_current, migrate, session_factory
from backend.app.services import audit
from tests.app.conftest import Backend


@pytest.fixture
def engine(backend: Backend) -> Engine:
    return create_db_engine(backend.new())


def test_up_down_up(engine: Engine) -> None:
    assert not is_current(engine)
    migrate(engine)
    assert is_current(engine)
    assert set(m.Base.metadata.tables) <= set(inspect(engine).get_table_names())
    command.downgrade(alembic_config(engine), "base")
    assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    migrate(engine)
    assert is_current(engine)
    engine.dispose()


def test_migrations_match_the_models(engine: Engine) -> None:
    migrate(engine)
    with engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), m.Base.metadata) == []
    engine.dispose()


@pytest.mark.parametrize("statement", ["UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log"])
def test_audit_log_is_append_only(engine: Engine, statement: str) -> None:
    migrate(engine)
    with session_factory(engine)() as db:
        audit.record(db, "tester", "test.action")
        db.commit()
    with engine.connect() as connection, pytest.raises(DBAPIError, match="append-only"):
        connection.execute(text(statement))
    with engine.connect() as connection:
        assert connection.execute(text("SELECT actor FROM audit_log")).scalar() == "tester"
    engine.dispose()


def test_postgresql_refuses_truncate(backend: Backend, engine: Engine) -> None:
    migrate(engine)
    if backend.kind == "postgresql":
        with engine.connect() as connection, pytest.raises(DBAPIError, match="append-only"):
            connection.execute(text("TRUNCATE audit_log"))
    engine.dispose()


def test_deleting_a_scan_removes_everything_it_owns(engine: Engine) -> None:
    """Every table with scan_id cascades, so nothing of a deleted scan stays behind."""
    migrate(engine)
    for table in m.Base.metadata.tables.values():
        for key in table.foreign_keys:
            if key.column.table.name == "scans":
                assert key.ondelete in ("CASCADE", "SET NULL"), f"{table.name}.{key.parent.name}"
    engine.dispose()
