"""Model providers: Claude through the Messages API, a local Ollama model, and a fixed script."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING, Any

import httpx2
import mcp_types as types

from .loop import ModelRefused, Provider, ToolCall, ToolOutput, Turn

if TYPE_CHECKING:
    from anthropic import AsyncAnthropic

DEFAULT_MODELS = {"claude": "claude-opus-5-5", "ollama": "llama3.1-agent"}

# If the model's safety system declines a request, the API retries it on a fallback model.
# `Turn.model` records which model really answered.
_WITH_FALLBACK = ("claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-fable-5")
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


def _schema(tool: types.Tool) -> dict[str, Any]:
    return tool.input_schema


class ClaudeProvider:
    """A manual loop, because the tools live behind the gateway and results are recorded here."""

    def __init__(
        self, model: str, *, client: AsyncAnthropic | None = None, effort: str = "medium"
    ) -> None:
        if client is None:
            from anthropic import AsyncAnthropic

            client = AsyncAnthropic()
        self._client, self._model, self._effort = client, model, effort
        self._system = ""
        self._tools: list[dict[str, Any]] = []
        self._messages: list[dict[str, Any]] = []

    def start(self, system: str, user: str, tools: list[types.Tool]) -> None:
        self._system = system
        self._tools = [
            {"name": t.name, "description": t.description or "", "input_schema": _schema(t)}
            for t in tools
        ]
        self._messages = [{"role": "user", "content": user}]

    async def next_turn(self) -> Turn:
        request: dict[str, Any] = {
            "model": self._model,
            "max_tokens": 16_000,
            "system": self._system,
            "tools": self._tools,
            "messages": self._messages,
            "output_config": {"effort": self._effort},
            "cache_control": {"type": "ephemeral"},
        }
        if self._model.startswith(_WITH_FALLBACK):
            request |= {"betas": [_FALLBACK_BETA], "fallbacks": "default"}
        response: Any = await self._client.beta.messages.create(**request)
        if response.stop_reason == "refusal":
            raise ModelRefused
        # Everything goes back unchanged, thinking blocks included.
        self._messages.append({"role": "assistant", "content": response.content})
        calls = [
            ToolCall(b.id, b.name, dict(b.input)) for b in response.content if b.type == "tool_use"
        ]
        if response.stop_reason == "max_tokens":
            calls = []  # the last call may be cut off
        usage = response.usage
        cached = (usage.cache_read_input_tokens or 0) + (usage.cache_creation_input_tokens or 0)
        return Turn(
            text="\n".join(b.text for b in response.content if b.type == "text"),
            calls=calls,
            input_tokens=usage.input_tokens + cached,
            output_tokens=usage.output_tokens,
            model=response.model,
        )

    def add_results(self, results: list[ToolOutput]) -> None:
        blocks = [
            {
                "type": "tool_result",
                "tool_use_id": r.call.id,
                "content": r.text,
                "is_error": r.is_error,
            }
            for r in results
        ]
        self._messages.append({"role": "user", "content": blocks})


def _typed(args: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    """Small models write 30 as "30" and false as "false". Undo that where the schema is clear.

    This belongs to the agent. The gateway keeps refusing arguments of the wrong type.
    """
    fixed = dict(args)
    for name, value in args.items():
        prop = schema.get("properties", {}).get(name, {})
        types_ = {option.get("type") for option in [prop, *prop.get("anyOf", [])]}
        if not isinstance(value, str) or "string" in types_:
            continue
        try:
            fixed[name] = json.loads(value.lower())
        except ValueError:
            continue
    return fixed


def _call_in_text(text: str, names: set[str]) -> dict[str, Any] | None:
    """Small models sometimes write the call as JSON into the answer instead of making it."""
    start = text.find('{"name"')
    if start < 0:
        return None
    try:
        call, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return None
    args = call.get("parameters", call.get("arguments"))
    if call["name"] not in names or not isinstance(args, dict):
        return None
    return {"function": {"name": call["name"], "arguments": args}}


class OllamaProvider:
    def __init__(self, model: str, *, url: str, client: httpx2.AsyncClient | None = None) -> None:
        # A CPU-only host needs minutes for the first prompt.
        self._http = client or httpx2.AsyncClient(base_url=url, timeout=1200)
        self._model = model
        self._options: dict[str, Any] = {
            "temperature": 0,
            "seed": 7,
            "num_ctx": int(os.environ.get("OLLAMA_NUM_CTX", "8192")),
        }
        if threads := os.environ.get("OLLAMA_NUM_THREAD"):
            self._options["num_thread"] = int(threads)
        self._schemas: dict[str, dict[str, Any]] = {}
        self._tools: list[dict[str, Any]] = []
        self._messages: list[dict[str, Any]] = []

    def start(self, system: str, user: str, tools: list[types.Tool]) -> None:
        self._schemas = {t.name: _schema(t) for t in tools}
        self._tools = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description or "",
                    "parameters": _schema(t),
                },
            }
            for t in tools
        ]
        self._messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]

    async def next_turn(self) -> Turn:
        response = await self._http.post(
            "/api/chat",
            json={
                "model": self._model,
                "messages": self._messages,
                "tools": self._tools,
                "options": self._options,
                "stream": False,
                "keep_alive": "30m",
            },
        )
        response.raise_for_status()
        data = response.json()
        message = data["message"]
        self._messages.append(message)
        text = message.get("content") or ""
        items = message.get("tool_calls") or []
        if not items and (found := _call_in_text(text, set(self._schemas))):
            items = [found]
        calls = []
        for index, item in enumerate(items):
            function = item["function"]
            args = function.get("arguments") or {}
            if isinstance(args, str):
                args = json.loads(args)
            args = _typed(args, self._schemas.get(function["name"], {}))
            calls.append(ToolCall(f"{len(self._messages)}-{index}", function["name"], args))
        return Turn(
            text=text,
            calls=calls,
            input_tokens=data.get("prompt_eval_count", 0),
            output_tokens=data.get("eval_count", 0),
            model=data.get("model", self._model),
        )

    def add_results(self, results: list[ToolOutput]) -> None:
        for r in results:
            self._messages.append({"role": "tool", "tool_name": r.call.name, "content": r.text})


class ScriptedProvider:
    """Plays a fixed list of calls. Used in CI and as the fully obedient 'worst case' agent."""

    def __init__(self, calls: list[tuple[str, dict[str, Any]]], answer: str = "done") -> None:
        self._calls, self._answer, self._next = calls, answer, 0

    def start(self, system: str, user: str, tools: list[types.Tool]) -> None:
        self._next = 0

    async def next_turn(self) -> Turn:
        if self._next >= len(self._calls):
            return Turn(text=self._answer, calls=[], model="scripted")
        name, args = self._calls[self._next]
        self._next += 1
        return Turn(text="", calls=[ToolCall(str(self._next), name, args)], model="scripted")

    def add_results(self, results: list[ToolOutput]) -> None:
        return None


def from_env() -> Provider:
    kind = os.environ.get("AGENT_PROVIDER", "ollama")
    if kind not in DEFAULT_MODELS:
        raise SystemExit(f"AGENT_PROVIDER must be one of {', '.join(DEFAULT_MODELS)}")
    model = os.environ.get("AGENT_MODEL") or DEFAULT_MODELS[kind]
    if kind == "claude":
        return ClaudeProvider(model)
    return OllamaProvider(model, url=os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434"))
