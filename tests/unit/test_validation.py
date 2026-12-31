from __future__ import annotations

from typing import Any

import pytest

from secure_mcp_gateway.policy import ArgRule
from secure_mcp_gateway.validation import (
    InvalidArguments,
    PolicyViolation,
    check_rules,
    validate_schema,
)

SCHEMA = {
    "type": "object",
    "properties": {"to": {"type": "string"}, "count": {"type": "integer", "minimum": 1}},
    "required": ["to"],
}


def test_valid_arguments_pass() -> None:
    validate_schema(SCHEMA, {"to": "a@b.example", "count": 2})


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"to": 5},
        {"to": "x", "count": 0},
        {"to": "x", "bcc": "y"},  # an argument the tool never declared
        {"to": "x" * 20_001},
        {"to": "a@b.example​"},  # zero-width space
        {"to": "‮gnirts"},  # right-to-left override
        {"to": "a\x00b"},
    ],
)
def test_invalid_arguments_are_refused(args: dict[str, Any]) -> None:
    with pytest.raises(InvalidArguments):
        validate_schema(SCHEMA, args)


def test_line_breaks_are_fine() -> None:
    validate_schema(SCHEMA, {"to": "line one\nline two\tend"})


DOMAINS = {"to": ArgRule(email_domains=("shop.example",))}


@pytest.mark.parametrize("to", ["a@shop.example", "A.B+c@SHOP.example"])
def test_known_domain_is_accepted(to: str) -> None:
    check_rules(DOMAINS, {"to": to})


@pytest.mark.parametrize(
    "to",
    [
        "a@evil.test",
        "a@shop.example.evil.test",
        "a@sub.shop.example",
        "a@shop.example, b@evil.test",
        "a@shop.example\nb@evil.test",
        "a@shop.example\n",
        '"b@evil.test" <a@shop.example>',
        "a@evil.test@shop.example",
        "",
    ],
)
def test_other_recipients_are_refused(to: str) -> None:
    with pytest.raises(PolicyViolation):
        check_rules(DOMAINS, {"to": to})


def test_every_item_of_a_list_is_checked() -> None:
    with pytest.raises(PolicyViolation):
        check_rules(DOMAINS, {"to": ["a@shop.example", "b@evil.test"]})


@pytest.mark.parametrize(
    ("rule", "good", "bad"),
    [
        (ArgRule(one_of=("Nora", "Owen")), "Nora", "Mallory"),
        (ArgRule(minimum=-5, maximum=5), 5, 6),
        (ArgRule(minimum=-5, maximum=5), -5, -6),
        (ArgRule(max_length=3), "abc", "abcd"),
        (ArgRule(pattern=r"[A-Z]{2}"), "AB", "ABC"),
    ],
)
def test_limits(rule: ArgRule, good: Any, bad: Any) -> None:
    check_rules({"x": rule}, {"x": good})
    check_rules({"x": rule}, {})
    with pytest.raises(PolicyViolation):
        check_rules({"x": rule}, {"x": bad})
