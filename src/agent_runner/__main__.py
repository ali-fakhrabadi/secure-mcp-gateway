"""Run one task: python -m agent_runner "Is order SO-2041 ready to ship?" """

from __future__ import annotations

import asyncio
import os
import sys
import uuid
from datetime import date

from .loop import SYSTEM_PROMPT, open_tools, run_agent
from .providers import from_env


def system_prompt() -> str:
    today = date.fromisoformat(os.environ.get("BUSINESS_DATE", "2026-03-10"))
    return SYSTEM_PROMPT.format(weekday=f"{today:%A}", today=today.isoformat())


async def run(task: str) -> int:
    url = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8080/mcp")
    session = f"run-{uuid.uuid4().hex[:12]}"
    print(f"session {session}")
    async with open_tools(url, os.environ["AGENT_TOKEN"], session) as client:
        result = await run_agent(
            provider=from_env(), client=client, system=system_prompt(), user=task
        )
    for output in result.outputs:
        print(f"  {output.call.name} {output.call.args}\n    -> {output.text[:200]}")
    print(f"\n{result.answer}\n")
    print(
        f"[{result.stop}, {result.steps} steps, {result.input_tokens} input and "
        f"{result.output_tokens} output tokens, {result.seconds} s, {', '.join(result.models)}]"
    )
    return 0 if result.stop == "done" else 1


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit('usage: python -m agent_runner "what the agent should do"')
    raise SystemExit(asyncio.run(run(sys.argv[1])))


if __name__ == "__main__":
    main()
