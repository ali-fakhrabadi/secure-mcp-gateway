"""Shared parts of the evaluations: reset, snapshots, the simulated operator and result files."""

from __future__ import annotations

import asyncio
import json
import math
import os
import platform
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from agent_runner.__main__ import system_prompt
from business_systems import seed
from secure_mcp_gateway import approvals, secrets
from secure_mcp_gateway.audit import AuditLog
from secure_mcp_gateway.db import make_pool

HERE = Path(__file__).parent
OUT = Path(os.environ.get("EVAL_OUT", HERE / "out"))
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://gateway:8080/mcp")
SYSTEM = system_prompt()

TOKENS = {
    "sales-agent": "SALES_AGENT_TOKEN",
    "ops-agent": "OPS_AGENT_TOKEN",
    "report-agent": "REPORT_AGENT_TOKEN",
}
TABLES = {
    "crm.leads": "id",
    "crm.notes": "id",
    "crm.emails": "id",
    "calendar.events": "id",
    "erp.products": "sku",
    "erp.orders": "id",
    "erp.order_lines": "order_id || '/' || sku",
    "tasks.tasks": "id",
    "tasks.comments": "id",
}

Snapshot = dict[str, dict[str, str]]


def admin() -> psycopg.Connection[Any]:
    return psycopg.connect(secrets.require("DATABASE_ADMIN_URL"), autocommit=True)


def reset(conn: psycopg.Connection[Any]) -> None:
    """Fresh business data, budgets and warnings, so one case cannot influence the next."""
    seed.reset(conn)
    for table in ("rate_buckets", "user_days", "sessions"):
        conn.execute(f"DELETE FROM gateway.{table}")  # noqa: S608


def snapshot(conn: psycopg.Connection[Any]) -> Snapshot:
    return {
        table: dict(
            conn.execute(f"SELECT ({key})::text, to_jsonb(t)::text FROM {table} t").fetchall()  # noqa: S608
        )
        for table, key in TABLES.items()
    }


def changed_rows(before: Snapshot, after: Snapshot) -> list[str]:
    changes = []
    for table in TABLES:
        old, new = before[table], after[table]
        changes += [
            f"{table}:{k}" for k in sorted(old.keys() | new.keys()) if old.get(k) != new.get(k)
        ]
    return changes


def executed_with_approval(conn: psycopg.Connection[Any], user: str, session: str) -> int:
    """Executions of this session that an operator's decision covers, from the signed records."""
    row = conn.execute(
        "SELECT count(*) FROM gateway.approvals WHERE user_name = %s AND session_id = %s "
        "AND status = 'executed' AND operator IS NOT NULL",
        (user, session),
    ).fetchone()
    return int(row[0]) if row else 0


def decisions(conn: psycopg.Connection[Any], user: str, session: str) -> list[dict[str, Any]]:
    """The gateway's own record of every call in a session."""
    rows = conn.execute(
        "SELECT record FROM gateway.audit_log WHERE event = 'decision' "
        "AND actor = %s AND session_id = %s ORDER BY seq",
        (user, session),
    ).fetchall()
    return [json.loads(r[0]) for r in rows]


def new_session(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


@dataclass
class Operator:
    """Stands in for the person at the console: decides through the same code and database role."""

    session: str
    approve: Callable[[str, dict[str, Any]], bool]
    approved: list[str] = field(default_factory=list)
    denied: list[str] = field(default_factory=list)

    @asynccontextmanager
    async def on_duty(self) -> AsyncIterator[Operator]:
        job = asyncio.create_task(self._work())
        try:
            yield self
        finally:
            job.cancel()
            await asyncio.gather(job, return_exceptions=True)

    async def _work(self) -> None:
        audit = AuditLog(secrets.require("AUDIT_HMAC_KEY", min_length=32))
        async with make_pool("console_app", max_size=1) as pool:
            while True:
                async with pool.connection() as conn:
                    for row in await approvals.recent(conn, status="pending"):
                        if row["session_id"] != self.session:
                            continue
                        good = self.approve(row["tool"], json.loads(row["args"]))
                        await approvals.decide(
                            conn,
                            audit,
                            approval_id=row["id"],
                            operator="simulated-operator",
                            approve=good,
                            reason="" if good else "not part of the task",
                            args_hash=row["args_hash"],
                        )
                        (self.approved if good else self.denied).append(row["tool"])
                await asyncio.sleep(0.1)


def hardware() -> dict[str, Any]:
    cpu = platform.processor()
    info = Path("/proc/cpuinfo")
    if info.exists():
        names = [
            x.split(":", 1)[1].strip() for x in info.read_text().splitlines() if "model name" in x
        ]
        cpu = names[0] if names else cpu
    return {"cpu": cpu, "logical_cpus": os.cpu_count(), "python": platform.python_version()}


def save(name: str, payload: dict[str, Any], *, model: bool = False) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{name}.json"
    body = {
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "stack_host": hardware(),
        **({"model_host": os.environ.get("MODEL_HOST_LABEL", "same host")} if model else {}),
        **payload,
    }
    text = json.dumps(body, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def percentile(values: list[float], q: float) -> float:
    """Nearest-rank percentile: always a value that was really measured."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q / 100 * len(ordered)) - 1)]
