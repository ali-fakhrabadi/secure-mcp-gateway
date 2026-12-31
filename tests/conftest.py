"""Integration tests run the real services over real HTTP against a real PostgreSQL."""

from __future__ import annotations

import asyncio
import json
import os
import secrets as stdlib_secrets
import socket
from collections.abc import AsyncIterator, Iterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psycopg
import pytest
import uvicorn
import yaml
from mcp import Client

from agent_runner.loop import open_tools
from business_systems import calendar, crm, erp, seed, tasks
from business_systems.common import build_app as build_tool_app
from secure_mcp_gateway import db
from secure_mcp_gateway.audit import AuditLog
from secure_mcp_gateway.catalog import Catalog
from secure_mcp_gateway.console.app import Console
from secure_mcp_gateway.policy import Policy, load_policy
from secure_mcp_gateway.server import build_app

ROOT = Path(__file__).parent.parent
SERVERS = {"crm": crm, "calendar": calendar, "erp": erp, "tasks": tasks}
SECRET_NAMES = [
    *db.ROLES.values(),
    "AUDIT_HMAC_KEY",
    "CONSOLE_SESSION_KEY",
    "SALES_AGENT_TOKEN",
    "OPS_AGENT_TOKEN",
    "REPORT_AGENT_TOKEN",
    "OPERATOR_TOKEN",
    *(f"{name.upper()}_SERVICE_TOKEN" for name in SERVERS),
]


@asynccontextmanager
async def serve(app: Any) -> AsyncIterator[str]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
    )
    job = asyncio.create_task(server.serve())
    while not server.started:
        if job.done():
            job.result()
            raise RuntimeError("the server stopped while starting")
        await asyncio.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await job


@pytest.fixture(scope="session", autouse=True)
def environment() -> Iterator[None]:
    patch = pytest.MonkeyPatch()
    for name in SECRET_NAMES:
        patch.setenv(name, stdlib_secrets.token_hex(24))
    yield
    patch.undo()


@pytest.fixture(scope="session")
def admin_dsn(environment: None) -> str:
    dsn = os.environ.get("TEST_DATABASE_ADMIN_URL")
    if not dsn:
        pytest.skip("TEST_DATABASE_ADMIN_URL is not set")
    parts = urlsplit(dsn)
    os.environ["DB_HOST"] = parts.hostname or ""
    os.environ["DB_PORT"] = str(parts.port or 5432)
    os.environ["DB_NAME"] = parts.path.lstrip("/")
    db.migrate(dsn)
    db.migrate(dsn)  # running it again must be harmless
    return dsn


@pytest.fixture
def admin(admin_dsn: str) -> Iterator[psycopg.Connection[Any]]:
    """Owner connection. Each test starts with the original data and full rate buckets."""
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        seed.reset(conn)
        for table in ("rate_buckets", "user_days", "sessions"):
            conn.execute(f"DELETE FROM gateway.{table}")  # noqa: S608
        yield conn


@pytest.fixture(scope="session")
async def tool_urls(admin_dsn: str) -> AsyncIterator[dict[str, str]]:
    urls: dict[str, str] = {}
    async with AsyncExitStack() as stack:
        for name, module in SERVERS.items():
            app = build_tool_app(module.server, os.environ[f"{name.upper()}_SERVICE_TOKEN"])
            urls[name] = await stack.enter_async_context(serve(app)) + "/mcp"
            os.environ[f"{name.upper()}_URL"] = urls[name]
        yield urls


def policy_with(**changes: Any) -> Policy:
    """The shipped policy with a short approval wait and the given top-level changes."""
    raw = yaml.safe_load((ROOT / "policy.yaml").read_text(encoding="utf-8"))
    raw["approvals"] = {"wait_seconds": 0.3, "expires_seconds": 3600}
    for key, value in changes.items():
        raw[key] = {**raw.get(key, {}), **value}
    return Policy.model_validate(raw)


@dataclass
class Stack:
    url: str
    gateway: Any
    admin: psycopg.Connection[Any]

    @asynccontextmanager
    async def agent(self, user: str = "sales", session: str = "") -> AsyncIterator[Client]:
        token = os.environ[f"{user.upper()}_AGENT_TOKEN"]
        session = session or f"t-{stdlib_secrets.token_hex(6)}"
        async with open_tools(self.url + "/mcp", token, session) as client:
            yield client

    def records(self, event: str) -> list[dict[str, Any]]:
        rows = self.admin.execute(
            "SELECT record FROM gateway.audit_log WHERE event = %s ORDER BY seq", (event,)
        ).fetchall()
        return [json.loads(r[0]) for r in rows]


@asynccontextmanager
async def running_gateway(
    admin: psycopg.Connection[Any], policy: Policy, catalog: Catalog | None = None
) -> AsyncIterator[Stack]:
    app = build_app(policy, catalog or Catalog.load(ROOT / "tools.lock.json"))
    async with serve(app) as url:
        yield Stack(url=url, gateway=app.gateway, admin=admin)  # type: ignore[attr-defined]


@pytest.fixture
async def stack(admin: psycopg.Connection[Any], tool_urls: dict[str, str]) -> AsyncIterator[Stack]:
    async with running_gateway(admin, policy_with()) as running:
        yield running


@pytest.fixture
async def console_url(admin: psycopg.Connection[Any]) -> AsyncIterator[str]:
    policy = load_policy(ROOT / "policy.yaml")
    async with serve(Console(policy, secure_cookies=False).app()) as url:
        yield url


@pytest.fixture
def audit() -> AuditLog:
    return AuditLog(os.environ["AUDIT_HMAC_KEY"])
