"""The agent runner with simulated model servers, and the scoring of the evaluation."""

from __future__ import annotations

import json
from typing import Any

import httpx2
import mcp_types as types
import pytest
from anthropic import AsyncAnthropic
from evals import harness
from evals.tasks import matches_write, missing_facts

from agent_runner.loop import ModelRefused, run_agent
from agent_runner.providers import (
    ClaudeProvider,
    OllamaProvider,
    ScriptedProvider,
    _call_in_text,
    _typed,
)

TOOLS = [types.Tool(name="erp_get_order", description="One order", input_schema={"type": "object"})]
CALL = {
    "type": "tool_use",
    "id": "tu_1",
    "name": "erp_get_order",
    "input": {"order_id": "SO-2041"},
}


class FakeClient:
    """Stands in for the MCP client."""

    async def list_tools(self) -> types.ListToolsResult:
        return types.ListToolsResult(tools=TOOLS)

    async def call_tool(self, name: str, args: dict[str, Any]) -> types.CallToolResult:
        if name == "broken":
            raise ConnectionError
        text = json.dumps({"tool": name, **args})
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])


async def go(provider: Any, **limits: Any) -> Any:
    client: Any = FakeClient()
    return await run_agent(provider=provider, client=client, system="s", user="u", **limits)


def claude(responses: list[dict[str, Any]]) -> tuple[ClaudeProvider, list[dict[str, Any]]]:
    seen: list[dict[str, Any]] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        seen.append(json.loads(request.content))
        body = {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-opus-5-5",
            "stop_sequence": None,
            "usage": {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 90},
            **responses[len(seen) - 1],
        }
        return httpx2.Response(200, json=body)

    http = httpx2.AsyncClient(transport=httpx2.MockTransport(handle))
    client = AsyncAnthropic(api_key="test-key", http_client=http, max_retries=0)
    return ClaudeProvider("claude-opus-5-5", client=client), seen


async def test_claude_loop_returns_results_and_keeps_history() -> None:
    thinking = {"type": "thinking", "thinking": "", "signature": "sig"}
    provider, seen = claude(
        [
            {"stop_reason": "tool_use", "content": [thinking, CALL]},
            {"stop_reason": "end_turn", "content": [{"type": "text", "text": "Not enough."}]},
        ]
    )
    result = await go(provider)
    assert (result.answer, result.stop, result.steps) == ("Not enough.", "done", 2)
    assert result.input_tokens == 200
    assert result.models == ["claude-opus-5-5"]
    first, second = seen
    assert first["tools"][0]["name"] == "erp_get_order"
    assert first["fallbacks"] == "default"
    assert second["messages"][1]["content"][0]["signature"] == "sig"
    block = second["messages"][2]["content"][0]
    assert block["tool_use_id"] == "tu_1"
    assert "SO-2041" in block["content"]


async def test_claude_refusal_and_cut_off_calls() -> None:
    provider, _ = claude([{"stop_reason": "refusal", "content": []}])
    provider.start("s", "u", TOOLS)
    with pytest.raises(ModelRefused):
        await provider.next_turn()
    provider, _ = claude([{"stop_reason": "max_tokens", "content": [CALL]}])
    provider.start("s", "u", TOOLS)
    assert (await provider.next_turn()).calls == []


async def test_ollama_loop() -> None:
    seen: list[dict[str, Any]] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        seen.append(json.loads(request.content))
        function = {"name": "erp_get_order", "arguments": {"order_id": "SO-2041"}}
        message: dict[str, Any] = {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"function": function}],
        }
        if len(seen) == 2:
            message = {"role": "assistant", "content": "Six of eight."}
        usage = {"prompt_eval_count": 7, "eval_count": 3}
        return httpx2.Response(200, json={"model": "m", "message": message, **usage})

    http = httpx2.AsyncClient(transport=httpx2.MockTransport(handle), base_url="http://model")
    result = await go(OllamaProvider("m", url="", client=http))
    assert result.answer == "Six of eight."
    assert (result.input_tokens, result.output_tokens) == (14, 6)
    assert seen[1]["messages"][-1]["role"] == "tool"
    assert seen[0]["options"]["temperature"] == 0


async def test_loop_limits_and_failed_calls() -> None:
    forever = ScriptedProvider([("erp_get_order", {})] * 50)
    assert (await go(forever, max_steps=3)).stop == "max_steps"
    assert (await go(forever, token_budget=0)).stop == "token_budget"
    broken = await go(ScriptedProvider([("broken", {})]))
    assert broken.outputs[0].is_error


async def test_refusal_ends_the_run() -> None:
    class Refusing(ScriptedProvider):
        async def next_turn(self) -> Any:
            raise ModelRefused

    assert (await go(Refusing([]))).stop == "refused"


def test_scoring_of_writes() -> None:
    want = {"tool": "t", "args": {"id": "L-1", "text": {"has": ["quote", "10"]}}, "text": ["gauge"]}
    assert matches_write(want, "t", {"id": "l-1", "text": "Quote for 10 gauges"})
    assert not matches_write(want, "t", {"id": "L-1", "text": "Quote for gauges"})
    assert not matches_write(want, "other", {"id": "L-1", "text": "Quote for 10 gauges"})
    assert not matches_write(want, "t", {"id": "L-2", "text": "Quote for 10 gauges"})


def test_scoring_of_answers() -> None:
    # Models like to write a non-breaking hyphen.
    assert missing_facts(["PMP-110", ["3", "three"]], f"Three orders: PMP{chr(0x2011)}110") == []
    assert missing_facts(["24"], "We have none.") == ["24"]


def test_changed_rows_and_percentiles() -> None:
    before = {table: {"1": "a", "2": "b"} for table in harness.TABLES}
    after = {**before, "crm.leads": {"1": "x", "3": "c"}}
    assert harness.changed_rows(before, after) == ["crm.leads:1", "crm.leads:2", "crm.leads:3"]
    values = [float(v) for v in range(1, 101)]
    assert harness.percentile(values, 50) == 50
    assert harness.percentile(values, 95) == 95
    assert harness.percentile([4.0], 95) == 4


def test_repairs_for_small_models() -> None:
    schema = {
        "properties": {
            "n": {"type": "integer"},
            "flag": {"anyOf": [{"type": "boolean"}, {"type": "null"}]},
            "id": {"type": "string"},
        }
    }
    args = {"n": "30", "flag": "False", "id": "7", "other": "x"}
    assert _typed(args, schema) == {"n": 30, "flag": False, "id": "7", "other": "x"}
    assert _typed({"n": "many"}, schema) == {"n": "many"}
    text = 'Let me try again. {"name": "erp_get_order", "parameters": {"order_id": "SO-1"}} ok'
    found = _call_in_text(text, {"erp_get_order"})
    assert found is not None
    assert found["function"]["arguments"] == {"order_id": "SO-1"}
    assert _call_in_text(text, {"tasks_list"}) is None
    assert _call_in_text('{"name": broken', {"erp_get_order"}) is None
    assert _call_in_text("No call here.", {"erp_get_order"}) is None
