import asyncio
from logging.config import fileConfig
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config
from alembic import context

# ── Import your Base and ALL models so Alembic can see the tables ──
from app.database import Base
from app.models.user import User          # noqa: F401
from app.models.role import Role          # noqa: F401
from app.models.permission import Permission  # noqa: F401
from app.models.token import RefreshToken     # noqa: F401
from app.models.audit_log import AuditLog     # noqa: F401

# ── Load settings to get the real DB URL ──
from app.config import get_settings
settings = get_settings()

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Tell Alembic to compare against your models
target_metadata = Base.metadata

# Override the URL from .env
config.set_main_option("sqlalchemy.url", settings.DATABASE_URL)


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()