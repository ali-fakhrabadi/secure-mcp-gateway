"""Pinned tool definitions.

A tool server can change a tool's description or schema at any time, and the description goes
straight into the model's context. The gateway therefore serves the reviewed copy from
`tools.lock.json` and disables any tool whose live definition no longer matches it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import mcp_types as types

from .jsonutil import digest


@dataclass(frozen=True)
class PinnedTool:
    name: str
    server: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool
    fingerprint: str

    @classmethod
    def from_live(cls, server: str, tool: types.Tool) -> PinnedTool:
        # A server that does not state its tool is read-only gets it treated as a write.
        read_only = bool(tool.annotations and tool.annotations.read_only_hint is True)
        description = tool.description or ""
        return cls(
            name=tool.name,
            server=server,
            description=description,
            input_schema=tool.input_schema,
            read_only=read_only,
            fingerprint=_fingerprint(tool.name, server, description, tool.input_schema, read_only),
        )


def _fingerprint(
    name: str, server: str, description: str, schema: dict[str, Any], read_only: bool
) -> str:
    return digest([name, server, description, schema, read_only])


class Catalog:
    def __init__(self, tools: Iterable[PinnedTool]) -> None:
        self.tools: dict[str, PinnedTool] = {t.name: t for t in tools}
        self.disabled: dict[str, str] = {}

    @classmethod
    def load(cls, path: Path | str) -> Catalog:
        tools = []
        for entry in json.loads(Path(path).read_text(encoding="utf-8"))["tools"]:
            tool = PinnedTool(**entry)
            expected = _fingerprint(
                tool.name, tool.server, tool.description, tool.input_schema, tool.read_only
            )
            if tool.fingerprint != expected:
                raise ValueError(f"{path}: fingerprint of {tool.name!r} does not match its entry")
            tools.append(tool)
        return cls(tools)

    def dump(self, path: Path | str) -> None:
        entries = [vars(t) for t in sorted(self.tools.values(), key=lambda t: t.name)]
        text = json.dumps({"tools": entries}, indent=2, ensure_ascii=False) + "\n"
        Path(path).write_text(text, encoding="utf-8", newline="\n")

    def read_only_map(self) -> dict[str, bool]:
        return {name: tool.read_only for name, tool in self.tools.items()}

    def verify(self, server: str, live: Iterable[types.Tool]) -> list[str]:
        """Compare one server's live tools with the pinned ones; returns what was disabled."""
        seen = {tool.name: PinnedTool.from_live(server, tool) for tool in live}
        problems = []
        for name, pinned in self.tools.items():
            if pinned.server != server:
                continue
            if name not in seen:
                self.disabled[name] = "missing on the tool server"
            elif seen[name].fingerprint != pinned.fingerprint:
                self.disabled[name] = "definition changed since it was reviewed"
            else:
                self.disabled.pop(name, None)
                continue
            problems.append(f"{name}: {self.disabled[name]}")
        # Tools the lock file does not know are never served; report them for review.
        problems += [f"{name}: not in the lock file" for name in seen if name not in self.tools]
        return problems

    def get(self, name: str) -> PinnedTool | None:
        return None if name in self.disabled else self.tools.get(name)
