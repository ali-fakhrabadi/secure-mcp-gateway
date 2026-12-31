"""Approval requests, decisions and executions (see schema.sql for who may do what)."""

from __future__ import annotations

import json
import uuid
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from .audit import AuditLog
from .db import Conn, Row
from .jsonutil import canonical, digest

# A write call gives up after 15 s. A claim this old without a result has lost its gateway.
ORPHAN_SECONDS = 60


class DecisionRefused(Exception):
    """The database did not accept the decision: already decided, expired or changed."""


async def file_request(
    conn: Conn,
    *,
    call_id: uuid.UUID,
    user: str,
    session: str,
    tool: str,
    args: dict[str, Any],
    risk_notes: list[str],
    expires_seconds: int,
) -> tuple[uuid.UUID, bool]:
    """Store the exact arguments. Repeating an open request returns it instead of filing another."""
    args_hash = digest(args)
    cursor = await conn.execute(
        "SELECT id FROM gateway.approvals WHERE user_name = %s AND session_id = %s AND tool = %s "
        "AND args_hash = %s AND status IN ('pending', 'approved', 'executing') LIMIT 1",
        (user, session, tool, args_hash),
    )
    open_request = await cursor.fetchone()
    if open_request:
        return open_request["id"], False
    approval_id = uuid.uuid4()
    await conn.execute(
        "INSERT INTO gateway.approval_requests "
        "(id, expires_at, call_id, user_name, session_id, tool, args, args_hash, risk_notes) "
        "VALUES (%s, now() + make_interval(secs => %s), %s, %s, %s, %s, %s, %s, %s)",
        (
            approval_id,
            expires_seconds,
            call_id,
            user,
            session,
            tool,
            canonical(args),
            args_hash,
            Jsonb(risk_notes),
        ),
    )
    return approval_id, True


async def same_before(conn: Conn, *, user: str, tool: str, args: dict[str, Any]) -> list[Row]:
    """The same request from this agent, whatever session it used: settled in the last day, or
    with an outcome nobody knows yet. Newest first."""
    cursor = await conn.execute(
        "SELECT id, session_id, status, reason, created_at FROM gateway.approvals "
        "WHERE user_name = %s AND tool = %s AND args_hash = %s AND (status = 'unknown' "
        "OR (status IN ('denied', 'executed', 'failed') "
        "AND created_at > now() - interval '1 day')) ORDER BY created_at DESC LIMIT 20",
        (user, tool, digest(args)),
    )
    return await cursor.fetchall()


async def get(conn: Conn, approval_id: uuid.UUID, *, user: str | None = None) -> Row | None:
    cursor = await conn.execute(
        "SELECT * FROM gateway.approvals WHERE id = %s AND (%s::text IS NULL OR user_name = %s)",
        (approval_id, user, user),
    )
    return await cursor.fetchone()


async def recent(conn: Conn, *, status: str | None = None, limit: int = 100) -> list[Row]:
    cursor = await conn.execute(
        "SELECT * FROM gateway.approvals WHERE (%s::text IS NULL OR status = %s) "
        "ORDER BY created_at DESC LIMIT %s",
        (status, status, limit),
    )
    return await cursor.fetchall()


async def decide(
    conn: Conn,
    audit: AuditLog,
    *,
    approval_id: uuid.UUID,
    operator: str,
    approve: bool,
    reason: str,
    args_hash: str,
) -> None:
    """Record an operator's decision about the arguments whose hash they were shown.

    A refused decision is recorded too, and committed here, because the caller gets an exception.
    """
    decision = "approved" if approve else "denied"
    try:
        async with conn.transaction():
            await conn.execute(
                "INSERT INTO gateway.approval_decisions "
                "(approval_id, operator, decision, reason, args_hash) VALUES (%s, %s, %s, %s, %s)",
                (approval_id, operator, decision, reason[:500], args_hash),
            )
            request = await get(conn, approval_id)
            await audit.append(
                conn,
                "operator_decision",
                actor=operator,
                call_id=str(request["call_id"]) if request else None,
                approval_id=str(approval_id),
                tool=request["tool"] if request else None,
                decision=decision,
                reason=reason[:500],
                args_hash=args_hash,
            )
        return
    except psycopg.errors.UniqueViolation:
        problem = "this request was already decided"
    except psycopg.errors.CheckViolation as error:
        problem = str(error.diag.message_primary)
    await audit.append(
        conn,
        "decision_refused",
        actor=operator,
        approval_id=str(approval_id),
        attempted=decision,
        reason=problem,
    )
    await conn.commit()
    raise DecisionRefused(problem)


async def resolve(
    conn: Conn, audit: AuditLog, *, approval_id: uuid.UUID, operator: str, done: bool, note: str
) -> None:
    """Settle a request whose outcome is unknown, after a person looked at the business system."""
    try:
        async with conn.transaction():
            await conn.execute(
                "INSERT INTO gateway.approval_resolutions (approval_id, operator, done, note) "
                "VALUES (%s, %s, %s, %s)",
                (approval_id, operator, done, note[:500]),
            )
            await audit.append(
                conn,
                "operator_resolution",
                actor=operator,
                approval_id=str(approval_id),
                done=done,
                reason=note[:500],
            )
    except (psycopg.errors.UniqueViolation, psycopg.errors.CheckViolation) as error:
        raise DecisionRefused("the outcome of this request is not open") from error


async def claim_next(conn: Conn) -> Row | None:
    """Claim one approved request. The primary key lets only one worker win.

    Requests of one session run in the order they were approved, one after the other.
    """
    cursor = await conn.execute(
        "SELECT * FROM gateway.approvals a WHERE status = 'approved' AND NOT EXISTS ("
        "SELECT 1 FROM gateway.approvals b WHERE b.status = 'executing' "
        "AND b.user_name = a.user_name AND b.session_id = a.session_id) "
        "ORDER BY decided_at LIMIT 1"
    )
    row = await cursor.fetchone()
    if row is None:
        return None
    try:
        async with conn.transaction():
            await conn.execute(
                "INSERT INTO gateway.approval_executions (approval_id) VALUES (%s)", (row["id"],)
            )
    except (psycopg.errors.UniqueViolation, psycopg.errors.CheckViolation):
        return None
    return row


async def store_result(
    conn: Conn, approval_id: uuid.UUID, *, ok: bool, result: str, unknown: bool = False
) -> bool:
    """False if the request already has a result."""
    cursor = await conn.execute(
        "INSERT INTO gateway.approval_results (approval_id, ok, result, unknown) "
        "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
        (approval_id, ok, result, unknown),
    )
    return cursor.rowcount == 1


async def orphans(conn: Conn) -> list[Row]:
    """Requests that were started by a gateway which then stopped."""
    cursor = await conn.execute(
        "SELECT * FROM gateway.approvals WHERE status = 'executing' "
        "AND claimed_at < now() - make_interval(secs => %s)",
        (ORPHAN_SECONDS,),
    )
    return await cursor.fetchall()


def args_of(row: Row) -> dict[str, Any]:
    """The stored arguments, checked against the hash the operator approved."""
    args: dict[str, Any] = json.loads(row["args"])
    if digest(args) != row["args_hash"]:
        raise ValueError("stored arguments do not match their hash")
    return args
