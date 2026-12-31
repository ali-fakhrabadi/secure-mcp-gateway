"""Shared plumbing of the four demo tool servers."""

from __future__ import annotations

import hmac
import os
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import date
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from secure_mcp_gateway import secrets
from secure_mcp_gateway.db import Conn, Pool, Row, make_pool

READ = ToolAnnotations(read_only_hint=True)
WRITE = ToolAnnotations(read_only_hint=False)

__all__ = ["READ", "WRITE", "Store", "ToolError", "build_app", "make_server", "run", "today"]


def today() -> date:
    """The demo runs on a fixed business date, so results can be repeated."""
    return date.fromisoformat(os.environ.get("BUSINESS_DATE", "2026-03-10"))


def plain(row: Mapping[str, Any]) -> Row:
    """Database types to JSON types."""
    out: Row = {}
    for key, value in row.items():
        if hasattr(value, "isoformat"):
            out[key] = value.isoformat()
        elif isinstance(value, int | str | bool | list) or value is None:
            out[key] = value
        else:
            out[key] = float(value)
    return out


class Store:
    """Database access of one tool server. The pool opens with the server's lifespan."""

    def __init__(self, role: str) -> None:
        self._role = role
        self._pool: Pool | None = None

    @asynccontextmanager
    async def open(self) -> AsyncIterator[None]:
        async with make_pool(self._role, max_size=5) as pool:
            self._pool = pool
            try:
                yield
            finally:
                self._pool = None

    @asynccontextmanager
    async def write(self) -> AsyncIterator[Conn]:
        if self._pool is None:
            raise RuntimeError("the store is not open")
        async with self._pool.connection() as conn:
            yield conn

    async def read(self, query: str, params: Any = ()) -> list[Row]:
        """A tool marked read-only runs in a read-only transaction, so it really is."""
        async with self.write() as conn:
            await conn.execute("SET TRANSACTION READ ONLY")
            cursor = await conn.execute(query, params)  # type: ignore[call-overload]
            return [plain(row) for row in await cursor.fetchall()]


class ServiceAuth:
    """Only the gateway holds the service token."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self._app, self._expected = app, f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"] != "/healthz":
            given = Request(scope).headers.get("authorization", "").encode()
            if not hmac.compare_digest(given, self._expected):
                await JSONResponse({"error": "invalid_token"}, 401)(scope, receive, send)
                return
        await self._app(scope, receive, send)


def make_server(name: str, store: Store) -> MCPServer[Any]:
    @asynccontextmanager
    async def lifespan(_: MCPServer[Any]) -> AsyncIterator[None]:
        async with store.open():
            yield

    server: MCPServer[Any] = MCPServer(name, lifespan=lifespan, log_level="WARNING")

    @server.custom_route("/healthz", methods=["GET"])  # type: ignore[untyped-decorator]
    async def healthz(_: Request) -> Response:
        return JSONResponse({"status": "ok"})

    return server


def build_app(server: MCPServer[Any], token: str, hosts: list[str] | None = None) -> ASGIApp:
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=hosts or ["127.0.0.1:*", "localhost:*"],
            allowed_origins=[],
        ),
    )
    return ServiceAuth(app, token)


def run(server: MCPServer[Any]) -> None:
    secrets.configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    hosts = [h for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h]
    uvicorn.run(
        build_app(server, secrets.require("SERVICE_TOKEN"), hosts),
        host=os.environ.get("BIND_HOST", "127.0.0.1"),
        port=int(os.environ.get("BIND_PORT", "9000")),
        log_config=None,
        access_log=False,
    )
