"""Connections from the gateway to the tool servers. Agents never get these addresses or tokens."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import Any

import httpx2
import mcp_types as types
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from . import secrets
from .jsonutil import storable
from .policy import Server

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class BackendResult:
    ok: bool
    data: Any
    # No answer came back. A write may have been carried out all the same.
    unknown: bool = False


def result_data(result: types.CallToolResult, tool: str = "") -> Any:
    if isinstance(result.structured_content, dict):
        return storable(result.structured_content)
    text = "\n".join(b.text for b in result.content if isinstance(b, types.TextContent))
    if result.is_error:
        # The MCP library puts the tool's name in front of the tool's own message. The
        # instruction filter looks for tool names, so it would remove every error message.
        prefix = f"Error executing tool {tool}"
        text = "the tool failed" if text == prefix else text.removeprefix(f"{prefix}: ")
    text = storable(text)
    try:
        return storable(json.loads(text))
    except ValueError:
        return {"text": text}


@asynccontextmanager
async def connect(url: str, token: str, *, timeout_seconds: float = 15) -> AsyncIterator[Client]:
    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {token}"}, timeout=timeout_seconds
    ) as http:
        transport = streamable_http_client(url, http_client=http, keep_open_on_network_error=True)
        async with Client(
            transport, read_timeout_seconds=timeout_seconds, validate_tool_results=False
        ) as client:
            yield client


class Backends:
    def __init__(self, servers: dict[str, Server]) -> None:
        self._servers = servers
        self._clients: dict[str, Client] = {}
        self._stack = AsyncExitStack()

    async def __aenter__(self) -> Backends:
        await self._stack.__aenter__()
        for name, server in self._servers.items():
            url = os.environ.get(server.url_env, "")
            if not url:
                raise secrets.MissingSecret(f"environment variable {server.url_env} is not set")
            token = secrets.require(server.token_env)
            self._clients[name] = await self._open(name, url, token)
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._stack.__aexit__(None, None, None)

    async def _open(self, name: str, url: str, token: str, attempts: int = 20) -> Client:
        for attempt in range(1, attempts + 1):
            try:
                return await self._stack.enter_async_context(connect(url, token))
            except Exception as error:
                if attempt == attempts:
                    raise
                log.warning("tool server %s not ready (%s), retrying", name, type(error).__name__)
                await asyncio.sleep(1)
        raise AssertionError("unreachable")

    async def list_tools(self, server: str) -> list[types.Tool]:
        result = await self._clients[server].list_tools(cache_mode="refresh")
        return list(result.tools)

    async def call(self, server: str, tool: str, args: dict[str, Any]) -> BackendResult:
        result = await self._clients[server].call_tool(tool, args)
        return BackendResult(ok=not result.is_error, data=result_data(result, tool))
