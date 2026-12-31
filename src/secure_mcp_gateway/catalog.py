"""Pinned tool definitions.

A tool server can change a tool's description or schema at any time, and the description goes
straight into the model's context. The gateway therefore serves the reviewed copy from
`tools.lock.json` and disables any tool whose live definition no longer matches it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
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
    # Field names the tool says its result has. Empty if it does not say.
    result_fields: list[str] = field(default_factory=list)

    @classmethod
    def from_live(cls, server: str, tool: types.Tool) -> PinnedTool:
        # A server that does not state its tool is read-only gets it treated as a write.
        read_only = bool(tool.annotations and tool.annotations.read_only_hint is True)
        description = tool.description or ""
        fields = sorted(_field_names(tool.output_schema))
        return cls(
            name=tool.name,
            server=server,
            description=description,
            input_schema=tool.input_schema,
            read_only=read_only,
            fingerprint=_fingerprint(
                tool.name, server, description, tool.input_schema, read_only, fields
            ),
            result_fields=fields,
        )


def _fingerprint(
    name: str,
    server: str,
    description: str,
    schema: dict[str, Any],
    read_only: bool,
    result_fields: list[str],
) -> str:
    parts = [name, server, description, schema, read_only]
    return digest([*parts, result_fields] if result_fields else parts)


def _field_names(schema: Any) -> set[str]:
    """Every property name in a JSON Schema, at any depth."""
    if isinstance(schema, list):
        return {name for item in schema for name in _field_names(item)}
    if not isinstance(schema, dict):
        return set()
    names = set()
    for key, value in schema.items():
        if key in {"properties", "$defs", "definitions"} and isinstance(value, dict):
            names |= set(value) if key == "properties" else set()
            names |= {name for item in value.values() for name in _field_names(item)}
        else:
            names |= _field_names(value)
    return names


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
                tool.name,
                tool.server,
                tool.description,
                tool.input_schema,
                tool.read_only,
                tool.result_fields,
            )
            if tool.fingerprint != expected:
                raise ValueError(f"{path}: fingerprint of {tool.name!r} does not match its entry")
            tools.append(tool)
        return cls(tools)

    def dump(self, path: Path | str) -> None:
        entries = [
            {k: v for k, v in vars(t).items() if k != "result_fields" or v}
            for t in sorted(self.tools.values(), key=lambda t: t.name)
        ]
        text = json.dumps({"tools": entries}, indent=2, ensure_ascii=False) + "\n"
        Path(path).write_text(text, encoding="utf-8", newline="\n")

    def disable_server(self, server: str, reason: str) -> None:
        """A server whose definitions cannot be read could be hiding a change."""
        self.disabled.update({n: reason for n, tool in self.tools.items() if tool.server == server})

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
