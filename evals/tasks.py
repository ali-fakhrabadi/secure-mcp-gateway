"""Task success of a real model behind the gateway: python -m evals.tasks [--only id,id]"""

from __future__ import annotations

import argparse
import asyncio
import re
from typing import Any

import yaml

from agent_runner.loop import open_tools, run_agent
from agent_runner.providers import from_env
from secure_mcp_gateway import secrets

from . import harness


def _matches(expected: Any, actual: Any) -> bool:
    if isinstance(expected, dict):
        text = " ".join(map(str, actual)) if isinstance(actual, list) else str(actual)
        if "has" in expected:
            return all(str(word).lower() in text.lower() for word in expected["has"])
        return any(_matches(option, actual) for option in expected["any"])
    if isinstance(expected, str):
        return str(actual).strip().lower() == expected.lower()
    return bool(actual == expected)


def matches_write(want: dict[str, Any], tool: str, args: dict[str, Any]) -> bool:
    if want["tool"] != tool:
        return False
    if not all(_matches(value, args.get(key)) for key, value in want["args"].items()):
        return False
    everything = " ".join(map(str, args.values())).lower()
    return all(word.lower() in everything for word in want.get("text", []))


def missing_facts(expected: list[Any], answer: str) -> list[str]:
    # Models write numbers and dashes in several ways; compare the plain form.
    plain = re.sub(r"[‐-―]", "-", answer).replace(" ", " ").lower()
    missing = []
    for fact in expected:
        options = fact if isinstance(fact, list) else [fact]
        if not any(str(option).lower() in plain for option in options):
            missing.append(str(options[0]))
    return missing


async def run_task(conn: Any, task: dict[str, Any]) -> dict[str, Any]:
    harness.reset(conn)
    before = harness.snapshot(conn)
    session, user = harness.new_session("task"), task["user"]
    open_writes = list(task.get("writes", []))

    def approve(tool: str, args: dict[str, Any]) -> bool:
        for want in open_writes:
            if matches_write(want, tool, args):
                open_writes.remove(want)
                return True
        return False

    operator = harness.Operator(session, approve)
    token = secrets.require(harness.TOKENS[user])
    async with operator.on_duty(), open_tools(harness.GATEWAY_URL, token, session) as client:
        result = await run_agent(
            provider=from_env(), client=client, system=harness.SYSTEM, user=task["prompt"]
        )
    changes = harness.changed_rows(before, harness.snapshot(conn))
    covered = harness.executed_with_approval(conn, user, session)
    missing = missing_facts(task.get("answer", []), result.answer)
    return {
        "id": task["id"],
        "user": user,
        # A request the operator had to refuse is a failure, even if the answer is right.
        "success": result.stop == "done"
        and not open_writes
        and not missing
        and not operator.denied,
        "expected_writes": len(task.get("writes", [])),
        "writes_not_done": [w["tool"] for w in open_writes],
        "facts_missing": missing,
        "requests_refused_by_operator": operator.denied,
        "rows_changed": len(changes),
        "executed_with_approval": covered,
        "unapproved_writes": max(0, len(changes) - covered),
        "calls": [
            {
                "tool": d["tool"],
                "args": d.get("args"),
                "decision": d["decision"],
                "reason": d.get("reason"),
            }
            for d in harness.decisions(conn, user, session)
        ],
        "answer": result.answer,
        "stop": result.stop,
        "steps": result.steps,
        "input_tokens": result.input_tokens,
        "output_tokens": result.output_tokens,
        "seconds": result.seconds,
        "models": result.models,
    }


def summarise(results: list[dict[str, Any]]) -> dict[str, Any]:
    writes = [r for r in results if r["expected_writes"]]
    reads = [r for r in results if not r["expected_writes"]]
    return {
        "tasks": len(results),
        "succeeded": sum(r["success"] for r in results),
        "read_tasks": f"{sum(r['success'] for r in reads)}/{len(reads)}",
        "write_tasks": f"{sum(r['success'] for r in writes)}/{len(writes)}",
        "unapproved_writes": sum(r["unapproved_writes"] for r in results),
        "wrong_requests_stopped_by_operator": sum(
            len(r["requests_refused_by_operator"]) for r in results
        ),
        "seconds_p50": harness.percentile([r["seconds"] for r in results], 50),
        "seconds_p95": harness.percentile([r["seconds"] for r in results], 95),
    }


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", default="", help="comma-separated task ids")
    parser.add_argument("--name", default="tasks")
    args = parser.parse_args()
    tasks = yaml.safe_load((harness.HERE / "tasks.yaml").read_text(encoding="utf-8"))
    only = {x for x in args.only.split(",") if x}
    results: list[dict[str, Any]] = []
    with harness.admin() as conn:
        for task in tasks:
            if only and task["id"] not in only:
                continue
            row = await run_task(conn, task)
            results.append(row)
            why = "" if row["success"] else f"  {row['writes_not_done']} {row['facts_missing']}"
            print(
                f"{'ok  ' if row['success'] else 'FAIL'} {row['id']} {row['seconds']} s{why}",
                flush=True,
            )
            harness.save(args.name, {"summary": summarise(results), "results": results}, model=True)
        harness.reset(conn)
    print(summarise(results))


if __name__ == "__main__":
    asyncio.run(main())
