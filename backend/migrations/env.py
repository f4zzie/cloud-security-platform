"""Alembic environment. The application passes its engine; the command line uses the settings."""

from __future__ import annotations

from alembic import context

from backend.app.config import get_settings
from backend.app.db import create_db_engine
from backend.app.models import Base

engine = context.config.attributes.get("engine") or create_db_engine(get_settings().database_url)

with engine.connect() as connection:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        render_as_batch=connection.dialect.name == "sqlite",
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()
