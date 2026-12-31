"""The allow-list policy file. Anything the file does not name is refused."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

if TYPE_CHECKING:
    from .catalog import PinnedTool

Effect = Literal["allow", "approve"]


class PolicyError(ValueError):
    """The policy file is unsafe or inconsistent. The gateway refuses to start with it."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ArgRule(_Strict):
    """Limits on one argument, checked after the tool's JSON Schema."""

    email_domains: tuple[str, ...] | None = None
    one_of: tuple[str, ...] | None = None
    pattern: str | None = None
    max_length: Annotated[int, Field(gt=0)] | None = None
    maximum: float | None = None
    minimum: float | None = None

    @model_validator(mode="after")
    def _pattern_compiles(self) -> ArgRule:
        if self.pattern is not None:
            re.compile(self.pattern)
        return self


class ToolRule(_Strict):
    effect: Effect
    args: dict[str, ArgRule] = Field(default_factory=dict)
    redact_fields: tuple[str, ...] = ()


class Limits(_Strict):
    calls_per_minute: Annotated[int, Field(gt=0)] = 60
    burst: Annotated[int, Field(gt=0)] = 20
    calls_per_session: Annotated[int, Field(gt=0)] = 100
    writes_per_session: Annotated[int, Field(ge=0)] = 10
    result_chars_per_session: Annotated[int, Field(gt=0)] = 400_000
    sessions_per_day: Annotated[int, Field(gt=0)] = 200
    # The agent names its sessions, so these hold across all of them.
    calls_per_day: Annotated[int, Field(gt=0)] = 2_000
    writes_per_day: Annotated[int, Field(ge=0)] = 60
    result_chars_per_day: Annotated[int, Field(gt=0)] = 5_000_000


class Role(_Strict):
    tools: dict[str, ToolRule]
    limits: Limits = Limits()


class User(_Strict):
    role: str
    token_env: Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]*$")]


class Operator(_Strict):
    token_env: Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]*$")]


class Server(_Strict):
    url_env: Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]*$")]
    token_env: Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]*$")]
    prefix: Annotated[str, Field(pattern=r"^[a-z]+_$")]


class ApprovalSettings(_Strict):
    wait_seconds: Annotated[float, Field(ge=0, le=120)] = 20
    expires_seconds: Annotated[int, Field(gt=0)] = 3600


class InjectionSettings(_Strict):
    # redact: replace the instruction-like passage. flag: keep it, warn the operator. off: neither.
    mode: Literal["redact", "flag", "off"] = "redact"


class Policy(_Strict):
    version: Literal[1]
    servers: dict[str, Server]
    roles: dict[str, Role]
    users: dict[str, User]
    operators: dict[str, Operator]
    approvals: ApprovalSettings = ApprovalSettings()
    injection: InjectionSettings = InjectionSettings()

    @model_validator(mode="after")
    def _consistent(self) -> Policy:
        for name, user in self.users.items():
            if user.role not in self.roles:
                raise ValueError(f"user {name!r} has unknown role {user.role!r}")
        shared = set(self.users) & set(self.operators)
        if shared:
            raise ValueError(f"agents cannot also be operators: {sorted(shared)}")
        envs = [u.token_env for u in self.users.values()]
        envs += [o.token_env for o in self.operators.values()]
        if len(envs) != len(set(envs)):
            raise ValueError("every user and operator needs a token variable of their own")
        return self

    def rule_for(self, user: str, tool: str) -> ToolRule | None:
        entry = self.users.get(user)
        return None if entry is None else self.roles[entry.role].tools.get(tool)

    def limits_for(self, user: str) -> Limits:
        return self.roles[self.users[user].role].limits

    def check_against(self, tools: Mapping[str, PinnedTool]) -> None:
        """Compare with the pinned catalogue.

        The one rule that cannot be configured away: a tool that can write is never 'allow'.
        A limit on an argument the tool does not have would never apply, so it is an error. The
        same goes for a field to remove, if the tool declares what its result contains.
        """
        problems = []
        for role_name, role in self.roles.items():
            for tool, rule in role.tools.items():
                if tool not in tools:
                    problems.append(f"role {role_name!r}: {tool!r} is not in the pinned catalogue")
                    continue
                known = tools[tool].input_schema.get("properties", {})
                problems += [
                    f"role {role_name!r}: {tool!r} has no argument {name!r}"
                    for name in rule.args
                    if name not in known
                ]
                fields = tools[tool].result_fields
                problems += [
                    f"role {role_name!r}: the result of {tool!r} has no field {name!r}"
                    for name in rule.redact_fields
                    if fields and name not in fields
                ]
                if rule.effect == "allow" and not tools[tool].read_only:
                    problems.append(
                        f"role {role_name!r}: {tool!r} can write, so its effect must be 'approve'"
                    )
        if problems:
            raise PolicyError("; ".join(problems))


def load_policy(path: Path | str) -> Policy:
    raw: Any = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    try:
        return Policy.model_validate(raw)
    except ValueError as error:
        raise PolicyError(str(error)) from error
