"""Time the gateway adds to a tool call: python -m evals.latency

The same read goes straight to the tool server and through the gateway, alternating, so both see
the same conditions. The rate limits are lifted for this run (`--write-policy`), nothing else.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import time
from pathlib import Path
from typing import Any

import yaml
from mcp import Client

from agent_runner.loop import open_tools
from secure_mcp_gateway import secrets

from . import harness

TOOL, ARGS = "erp_get_order", {"order_id": "SO-2041"}
_HUGE = 10_000_000


def write_policy(path: str) -> None:
    policy = yaml.safe_load(Path("policy.yaml").read_text(encoding="utf-8"))
    for role in policy["roles"].values():
        role["limits"] = {
            "calls_per_minute": _HUGE,
            "burst": _HUGE,
            "calls_per_session": _HUGE,
            "result_chars_per_session": 10_000_000_000,
            "calls_per_day": _HUGE,
            "result_chars_per_day": 10_000_000_000,
        }
    Path(path).write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")


async def timed(client: Client) -> float:
    start = time.perf_counter()
    result = await client.call_tool(TOOL, ARGS)
    elapsed = (time.perf_counter() - start) * 1000
    if result.is_error:
        raise RuntimeError(f"call failed: {result.content}")
    return elapsed


def stats(values: list[float]) -> dict[str, float]:
    points = {"p50": 50, "p95": 95, "p99": 99}
    return {name: round(harness.percentile(values, q), 2) for name, q in points.items()}


async def alternating(direct: Client, gateway: Client, calls: int) -> dict[str, Any]:
    a: list[float] = []
    b: list[float] = []
    for index in range(calls + 50):
        pair = [(direct, a), (gateway, b)] if index % 2 else [(gateway, b), (direct, a)]
        for client, times in pair:
            value = await timed(client)
            if index >= 50:  # the first 50 pairs warm up connections and pools
                times.append(value)
    added = [y - x for x, y in zip(a, b, strict=True)]
    return {
        "calls_each": calls,
        "direct_ms": stats(a),
        "gateway_ms": stats(b),
        "added_ms_per_pair": stats(added),
    }


async def parallel(client: Client, calls: int, workers: int) -> dict[str, Any]:
    times: list[float] = []

    async def work() -> None:
        for _ in range(calls // workers):
            times.append(await timed(client))

    start = time.perf_counter()
    await asyncio.gather(*(work() for _ in range(workers)))
    seconds = time.perf_counter() - start
    return {
        "calls": len(times),
        "workers": workers,
        "calls_per_second": round(len(times) / seconds, 1),
        "ms": stats(times),
    }


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-policy", default="")
    parser.add_argument("--calls", type=int, default=1000)
    args = parser.parse_args()
    if args.write_policy:
        write_policy(args.write_policy)
        return
    url, token = os.environ["ERP_URL"], secrets.require("ERP_SERVICE_TOKEN")
    agent = secrets.require("OPS_AGENT_TOKEN")
    session = harness.new_session("bench")
    async with (
        open_tools(url, token) as direct,
        open_tools(harness.GATEWAY_URL, agent, session) as gateway,
    ):
        one = await alternating(direct, gateway, args.calls)
        many = {
            "direct": await parallel(direct, args.calls, 10),
            "gateway": await parallel(gateway, args.calls, 10),
        }
    with harness.admin() as conn:
        row = conn.execute("SELECT count(*) FROM gateway.audit_log").fetchone()
    payload = {
        "tool": TOOL,
        "one_at_a_time": one,
        "ten_at_a_time": many,
        "audit_records_after": row[0] if row else None,
    }
    harness.save("latency", payload)
    print(yaml.safe_dump(payload, sort_keys=False))


if __name__ == "__main__":
    asyncio.run(main())
