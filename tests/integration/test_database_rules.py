"""What the database refuses, whatever the application asks for."""

from __future__ import annotations

import uuid
from typing import Any

import psycopg
import pytest

from secure_mcp_gateway import db
from secure_mcp_gateway.audit import AuditLog, ChainReport, verify_chain, verify_tail

pytestmark = pytest.mark.integration
DENIED = psycopg.errors.InsufficientPrivilege


def connect(role: str) -> psycopg.Connection[Any]:
    return psycopg.connect(db.dsn(role), autocommit=True)


def file_request(expires: str = "1 hour") -> uuid.UUID:
    approval_id = uuid.uuid4()
    with connect("gateway_app") as conn:
        conn.execute(
            "INSERT INTO gateway.approval_requests "
            "(id, expires_at, call_id, user_name, session_id, tool, args, args_hash) VALUES "
            "(%s, now() + %s::interval, %s, 'sales-agent', 's', 'crm_add_note', '{}', 'h1')",
            (approval_id, expires, uuid.uuid4()),
        )
    return approval_id


def decide(approval_id: uuid.UUID, decision: str = "approved", args_hash: str = "h1") -> None:
    with connect("console_app") as conn:
        conn.execute(
            "INSERT INTO gateway.approval_decisions (approval_id, operator, decision, args_hash) "
            "VALUES (%s, 'op', %s, %s)",
            (approval_id, decision, args_hash),
        )


def execute(approval_id: uuid.UUID, role: str = "gateway_app") -> None:
    with connect(role) as conn:
        conn.execute(
            "INSERT INTO gateway.approval_executions (approval_id) VALUES (%s)", (approval_id,)
        )


def test_the_gateway_cannot_approve_its_own_requests(admin: Any) -> None:
    approval_id = file_request()
    with connect("gateway_app") as conn, pytest.raises(DENIED):
        conn.execute(
            "INSERT INTO gateway.approval_decisions (approval_id, operator, decision, args_hash) "
            "VALUES (%s, 'op', 'approved', 'h1')",
            (approval_id,),
        )


def test_the_console_cannot_file_or_execute(admin: Any) -> None:
    approval_id = file_request()
    decide(approval_id)
    with pytest.raises(DENIED):
        execute(approval_id, role="console_app")
    with connect("console_app") as conn, pytest.raises(DENIED):
        conn.execute("INSERT INTO gateway.approval_requests (id) VALUES (gen_random_uuid())")


def test_nothing_runs_without_an_approval(admin: Any) -> None:
    undecided, refused = file_request(), file_request()
    decide(refused, "denied")
    for approval_id in (undecided, refused):
        with pytest.raises(psycopg.Error):
            execute(approval_id)


def test_an_approval_runs_once(admin: Any) -> None:
    approval_id = file_request()
    decide(approval_id)
    execute(approval_id)
    with pytest.raises(psycopg.errors.UniqueViolation):
        execute(approval_id)
    with pytest.raises(psycopg.errors.UniqueViolation):
        decide(approval_id, "denied")


def test_a_decision_must_match_the_arguments_and_the_deadline(admin: Any) -> None:
    with pytest.raises(psycopg.errors.CheckViolation, match="differ"):
        decide(file_request(), args_hash="h2")
    with pytest.raises(psycopg.errors.CheckViolation, match="expired"):
        decide(file_request("-1 second"))
    with pytest.raises(psycopg.errors.CheckViolation, match="unknown"):
        decide(uuid.uuid4())


@pytest.mark.parametrize("role", ["gateway_app", "console_app"])
@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE gateway.audit_log SET record = '{}'",
        "DELETE FROM gateway.audit_log",
        "TRUNCATE gateway.audit_log",
        "UPDATE gateway.approval_requests SET args = '{}'",
        "DELETE FROM gateway.approval_decisions",
        "SELECT * FROM crm.leads",
        "SELECT * FROM erp.products",
    ],
)
def test_services_cannot_rewrite_history_or_read_business_data(
    admin: Any, role: str, statement: str
) -> None:
    with connect(role) as conn, pytest.raises(DENIED):
        conn.execute(statement)


@pytest.mark.parametrize(
    "statement", ["UPDATE gateway.audit_log SET record = '{}'", "TRUNCATE gateway.audit_log"]
)
async def test_even_the_owner_meets_the_append_only_trigger(
    admin: Any, audit: AuditLog, statement: str
) -> None:
    await _append(audit, 1)
    with pytest.raises(DENIED, match="append-only"):
        admin.execute(statement)


def test_each_business_system_sees_only_its_own_tables(admin: Any) -> None:
    with connect("crm_app") as conn:
        conn.execute("SELECT * FROM crm.leads")
        for table in ("erp.orders", "calendar.events", "tasks.tasks", "gateway.audit_log"):
            with pytest.raises(DENIED):
                conn.execute(f"SELECT * FROM {table}")  # noqa: S608


def test_only_the_console_settles_only_an_unknown_outcome(admin: Any) -> None:
    query = (
        "INSERT INTO gateway.approval_resolutions (approval_id, operator, done) "
        "VALUES (%s, 'op', true)"
    )
    for unknown in (False, True):
        approval_id = file_request()
        decide(approval_id)
        execute(approval_id)
        with connect("gateway_app") as conn:
            conn.execute(
                "INSERT INTO gateway.approval_results (approval_id, ok, result, unknown) "
                "VALUES (%s, false, '{}', %s)",
                (approval_id, unknown),
            )
            with pytest.raises(DENIED):
                conn.execute(query, (approval_id,))
        with connect("console_app") as conn:
            if unknown:
                conn.execute(query, (approval_id,))
            else:
                with pytest.raises(psycopg.errors.CheckViolation, match="not unknown"):
                    conn.execute(query, (approval_id,))


async def _append(audit: AuditLog, count: int) -> None:
    async with db.make_pool("gateway_app") as pool:
        for n in range(count):
            async with pool.connection() as conn:
                await audit.append(conn, "test", actor="t", n=n, note="sk-ant-abcdefghijklmnop1234")


async def _verify(audit: AuditLog, head: str = "") -> Any:
    async with db.make_pool("console_app") as pool, pool.connection() as conn:
        return await verify_chain(conn, audit, expected_head=head)


async def _tail(audit: AuditLog, known: ChainReport, again: int) -> ChainReport:
    async with db.make_pool("console_app") as pool, pool.connection() as conn:
        return await verify_tail(conn, audit, known, again=again)


def _restore(admin: Any) -> None:
    admin.execute("DELETE FROM gateway.audit_log")
    admin.execute("INSERT INTO gateway.audit_log (seq, record, prev_hash, hash) TABLE backup")


async def test_chain_detects_changes_gaps_cuts_and_a_wrong_key(admin: Any, audit: AuditLog) -> None:
    await _append(audit, 5)
    report = await _verify(audit)
    assert report.ok
    assert report.records >= 5
    stored = admin.execute("SELECT record FROM gateway.audit_log ORDER BY seq DESC").fetchone()
    assert "sk-ant" not in stored[0]
    assert not (await _verify(AuditLog("x" * 40))).ok

    # Someone with owner rights turns the trigger off and edits the table by hand.
    admin.execute("ALTER TABLE gateway.audit_log DISABLE TRIGGER append_only")
    admin.execute(
        "CREATE TEMP TABLE backup AS SELECT seq, record, prev_hash, hash FROM gateway.audit_log"
    )
    last = admin.execute("SELECT max(seq) FROM gateway.audit_log").fetchone()[0]
    try:
        admin.execute(
            "UPDATE gateway.audit_log SET record = replace(record, '\"n\":2', '\"n\":7') "
            "WHERE seq = %s",
            (last - 2,),
        )
        assert not (await _verify(audit)).ok
        _restore(admin)
        admin.execute("DELETE FROM gateway.audit_log WHERE seq = %s", (last - 3,))
        assert not (await _verify(audit)).ok
        # The short check of the console sees it too, if it is near the end or if the end is gone.
        assert not (await _tail(audit, report, again=5)).ok
        assert (await _tail(audit, report, again=1)).ok
        _restore(admin)
        admin.execute("DELETE FROM gateway.audit_log WHERE seq = %s", (last,))
        assert not (await _tail(audit, report, again=1)).ok
        assert (await _verify(audit)).ok  # a cut tail looks fine by itself...
        assert not (await _verify(audit, report.head)).ok  # ...but not against a stored head
    finally:
        _restore(admin)
        admin.execute("ALTER TABLE gateway.audit_log ENABLE TRIGGER append_only")
    assert (await _verify(audit, report.head)).ok
