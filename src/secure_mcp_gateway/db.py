"""Database access and the one-shot migration that creates roles, tables and grants."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from importlib import resources
from typing import Any
from urllib.parse import quote

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from . import secrets

log = logging.getLogger(__name__)

Row = dict[str, Any]
Conn = psycopg.AsyncConnection[Row]
Pool = AsyncConnectionPool[Conn]

# role -> environment variable with its password
ROLES = {
    "gateway_app": "GATEWAY_DB_PASSWORD",
    "console_app": "CONSOLE_DB_PASSWORD",
    "crm_app": "CRM_DB_PASSWORD",
    "calendar_app": "CALENDAR_DB_PASSWORD",
    "erp_app": "ERP_DB_PASSWORD",
    "tasks_app": "TASKS_DB_PASSWORD",
}


def dsn(role: str) -> str:
    password = secrets.require(ROLES[role])
    host = os.environ.get("DB_HOST", "127.0.0.1")
    port = os.environ.get("DB_PORT", "5432")
    name = os.environ.get("DB_NAME", "gateway")
    return f"postgresql://{role}:{quote(password, safe='')}@{host}:{port}/{name}"


def make_pool(role: str, *, max_size: int = 10) -> Pool:
    return AsyncConnectionPool(
        dsn(role),
        min_size=1,
        max_size=max_size,
        open=False,
        # A connection that died with a database restart is replaced, not handed out.
        check=AsyncConnectionPool.check_connection,
        # How long a call waits for a connection when the database is down.
        timeout=5,
        connection_class=psycopg.AsyncConnection[Row],
        kwargs={"row_factory": dict_row, "application_name": role},
    )


class HealthCheck:
    """Is the database there? Asked at most once a second: /healthz needs no token."""

    def __init__(self, pool: Pool) -> None:
        self._pool = pool
        self._lock = asyncio.Lock()
        self._checked_at = float("-inf")
        self._ok = False

    async def ok(self) -> bool:
        async with self._lock:
            if time.monotonic() - self._checked_at >= 1:
                try:
                    async with asyncio.timeout(2), self._pool.connection(timeout=2) as conn:
                        await conn.execute("SELECT 1")
                    self._ok = True
                except Exception as error:
                    log.warning("database check failed: %s", type(error).__name__)
                    self._ok = False
                self._checked_at = time.monotonic()
            return self._ok


def migrate(admin_dsn: str) -> None:
    """Create or update everything. Runs as the database owner, never as a service role."""
    with psycopg.connect(admin_dsn) as conn:
        for role, env in ROLES.items():
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
            verb = sql.SQL("ALTER") if exists else sql.SQL("CREATE")
            conn.execute(
                sql.SQL("{} ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD {}").format(
                    verb, sql.Identifier(role), sql.Literal(secrets.require(env))
                )
            )
        conn.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        conn.execute(_sql_file("secure_mcp_gateway"))
        conn.execute(_sql_file("business_systems"))


def _sql_file(package: str) -> bytes:
    return resources.files(package).joinpath("schema.sql").read_bytes()
