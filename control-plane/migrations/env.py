"""Alembic environment. The database URL comes from OPLIA_DATABASE_URL, never from alembic.ini."""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

import oplia_ctl.aiops.models
import oplia_ctl.assessment.models
import oplia_ctl.databases.models
import oplia_ctl.dr.models
import oplia_ctl.finops.models
import oplia_ctl.identity.models
import oplia_ctl.integration_settings
import oplia_ctl.inventory.models
import oplia_ctl.migration.models
import oplia_ctl.network.models
import oplia_ctl.replication.models
import oplia_ctl.safety.models  # noqa: F401
from oplia_ctl.db import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

url = os.environ.get("OPLIA_DATABASE_URL")
if not url:
    raise RuntimeError("OPLIA_DATABASE_URL must be set to run migrations")
config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True,
                      dialect_opts={"paramstyle": "named"}, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(config.get_section(config.config_ini_section, {}),
                                     prefix="sqlalchemy.", poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
