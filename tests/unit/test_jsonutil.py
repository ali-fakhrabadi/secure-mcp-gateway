from __future__ import annotations

import json
from typing import Any

import mcp_types as types
import pytest

from secure_mcp_gateway.backends import result_data
from secure_mcp_gateway.jsonutil import canonical, storable


@pytest.mark.parametrize(
    "value",
    [{"a": float("nan")}, {"a": [float("inf")]}, {"a": "x\x00y"}, {"a\x00": 1}, {"a": "\ud800"}],
)
def test_what_cannot_be_stored_is_replaced(value: Any) -> None:
    clean = storable(value)
    assert clean != value
    assert "\\u0000" not in canonical(clean)
    canonical(clean).encode("utf-8")


def test_ordinary_values_stay_the_same() -> None:
    value = {"a": [1, 2.5, None, True, "Zoë"], "b": {"c": ""}}
    assert storable(value) == value


def test_very_deep_values_are_cut() -> None:
    value: Any = "x"
    for _ in range(5_000):
        value = [value]
    clean = storable(value)
    assert clean != value[0]
    json.dumps(clean)


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def test_error_text_comes_without_the_prefix_of_the_library() -> None:
    text = "Error executing tool crm_get_lead: no lead L-999"
    assert result_data(_error(text), "crm_get_lead") == {"text": "no lead L-999"}
    text = "Error executing tool crm_get_lead"
    assert "crm_get_lead" not in str(result_data(_error(text), "crm_get_lead"))
