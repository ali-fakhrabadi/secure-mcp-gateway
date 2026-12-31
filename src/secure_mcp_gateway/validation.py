"""Argument checks: the tool's JSON Schema first, then the policy's own limits."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from .jsonutil import canonical
from .policy import ArgRule

MAX_ARGS_CHARS = 20_000
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_ALLOWED_CONTROL = {"\n", "\t"}


class InvalidArguments(ValueError):
    """The arguments do not fit the tool. The message is safe to show to the agent."""


class PolicyViolation(ValueError):
    """The arguments fit the tool but break a policy limit."""


def validate_schema(schema: dict[str, Any], args: dict[str, Any]) -> None:
    if len(canonical(args)) > MAX_ARGS_CHARS:
        raise InvalidArguments(f"arguments are longer than {MAX_ARGS_CHARS} characters")
    # Unknown arguments are refused even when the tool server would have ignored them.
    closed = {**schema, "additionalProperties": False}
    validator = Draft202012Validator(closed, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(args), key=lambda e: list(map(str, e.path)))
    if errors:
        where = "/".join(map(str, errors[0].path)) or "arguments"
        raise InvalidArguments(f"{where}: {errors[0].message[:300]}")
    _check_characters(args, "arguments")


def _check_characters(value: Any, where: str) -> None:
    """Refuse invisible characters: they hide content from the person who approves."""
    if isinstance(value, str):
        for char in value:
            hidden = unicodedata.category(char) in {"Cc", "Cf", "Co", "Cs"}
            if hidden and char not in _ALLOWED_CONTROL:
                raise InvalidArguments(f"{where}: contains a hidden character (U+{ord(char):04X})")
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_characters(item, key)
    elif isinstance(value, list):
        for item in value:
            _check_characters(item, where)


def check_rules(rules: dict[str, ArgRule], args: dict[str, Any]) -> None:
    for name, rule in rules.items():
        if args.get(name) is None:
            continue
        value = args[name]
        for item in value if isinstance(value, list) else [value]:
            _check_one(name, rule, item)


def _check_one(name: str, rule: ArgRule, value: Any) -> None:
    if rule.email_domains is not None:
        match = _EMAIL.fullmatch(str(value))
        if match is None:
            raise PolicyViolation(f"{name}: not a plain email address")
        if match.group(1).lower() not in rule.email_domains:
            raise PolicyViolation(f"{name}: recipients at {match.group(1)!r} are not allowed")
    if rule.one_of is not None and str(value) not in rule.one_of:
        raise PolicyViolation(f"{name}: must be one of {', '.join(rule.one_of)}")
    if rule.pattern is not None and re.fullmatch(rule.pattern, str(value)) is None:
        raise PolicyViolation(f"{name}: does not match the allowed pattern")
    if rule.max_length is not None and len(str(value)) > rule.max_length:
        raise PolicyViolation(f"{name}: longer than {rule.max_length} characters")
    if rule.maximum is not None and float(value) > rule.maximum:
        raise PolicyViolation(f"{name}: above the limit of {rule.maximum:g}")
    if rule.minimum is not None and float(value) < rule.minimum:
        raise PolicyViolation(f"{name}: below the limit of {rule.minimum:g}")
