"""The operator console over HTTP."""

from __future__ import annotations

import json
import os
import re
import uuid
from typing import Any

import httpx2
import pytest
import yaml

from secure_mcp_gateway import approvals, db, secrets
from secure_mcp_gateway.audit import AuditLog, verify_chain
from secure_mcp_gateway.console import app as app_module
from secure_mcp_gateway.console.app import Console
from secure_mcp_gateway.policy import Policy, load_policy
from tests.conftest import ROOT, serve

pytestmark = pytest.mark.integration


async def file_request(args: dict[str, Any], notes: list[str] | None = None) -> str:
    async with db.make_pool("gateway_app") as pool, pool.connection() as conn:
        approval_id, _ = await approvals.file_request(
            conn,
            call_id=uuid.uuid4(),
            user="sales-agent",
            session=uuid.uuid4().hex,
            tool="crm_add_note",
            args=args,
            risk_notes=notes or [],
            expires_seconds=600,
        )
    return str(approval_id)


async def unknown_request(args: dict[str, Any]) -> str:
    """Approved and sent, but the business system never answered."""
    approval_id = uuid.UUID(await file_request(args))
    audit = AuditLog(os.environ["AUDIT_HMAC_KEY"])
    async with db.make_pool("console_app") as pool, pool.connection() as conn:
        row = await approvals.get(conn, approval_id)
        assert row is not None
        await approvals.decide(
            conn,
            audit,
            approval_id=approval_id,
            operator="operator",
            approve=True,
            reason="",
            args_hash=row["args_hash"],
        )
    async with db.make_pool("gateway_app") as pool, pool.connection() as conn:
        await conn.execute(
            "INSERT INTO gateway.approval_executions (approval_id) VALUES (%s)", (approval_id,)
        )
        await approvals.store_result(conn, approval_id, ok=False, result="{}", unknown=True)
    return str(approval_id)


def records(admin: Any, event: str) -> list[dict[str, Any]]:
    rows = admin.execute(
        "SELECT record FROM gateway.audit_log WHERE event = %s ORDER BY seq", (event,)
    ).fetchall()
    return [json.loads(r[0]) for r in rows]


async def sign_in(http: httpx2.AsyncClient) -> None:
    response = await http.post("/login", data={"token": os.environ["OPERATOR_TOKEN"]})
    assert response.status_code == 303


def field(page: str, name: str) -> str:
    match = re.search(rf'name="{name}" value="([^"]*)"', page)
    assert match
    return match.group(1)


def status(admin: Any, approval_id: str) -> str:
    row = admin.execute("SELECT status FROM gateway.approvals WHERE id = %s", (approval_id,))
    return str(row.fetchone()[0])


async def test_pages_need_a_sign_in(console_url: str) -> None:
    async with httpx2.AsyncClient(base_url=console_url) as http:
        for path in ("/", "/audit", f"/requests/{uuid.uuid4()}"):
            response = await http.get(path)
            assert (response.status_code, response.headers["location"]) == (303, "/login")
            assert "default-src 'none'" in response.headers["content-security-policy"]
        for path in ("/healthz", "/style.css", "/login"):
            assert (await http.get(path)).status_code == 200


async def test_agent_tokens_and_forged_cookies_do_not_work(console_url: str) -> None:
    async with httpx2.AsyncClient(base_url=console_url) as http:
        for name in ("SALES_AGENT_TOKEN", "OPS_AGENT_TOKEN"):
            assert (await http.post("/login", data={"token": os.environ[name]})).status_code == 401
        for cookie in ("operator.9999999999.x.bad", "junk", "..."):
            response = await http.get("/", headers={"Cookie": f"console_session={cookie}"})
            assert response.status_code == 303


async def test_wrong_tokens_are_recorded_and_do_not_lock_the_operator_out(
    console_url: str, admin: Any
) -> None:
    before = len(records(admin, "operator_sign_in_failed"))
    async with httpx2.AsyncClient(base_url=console_url) as http:
        codes = [(await http.post("/login", data={"token": "x"})).status_code for _ in range(13)]
        assert codes == [401] * 10 + [429] * 3
        # The flood is counted, not written line by line.
        assert len(records(admin, "operator_sign_in_failed")) == before + 10
        await sign_in(http)
    record = records(admin, "operator_sign_in")[-1]
    assert (record["actor"], record["failed_before"]) == ("operator", 3)


async def test_a_copied_cookie_is_worthless_after_sign_out(console_url: str) -> None:
    async with httpx2.AsyncClient(base_url=console_url) as http:
        await sign_in(http)
        cookie = {"Cookie": f"console_session={http.cookies['console_session']}"}
        csrf = field((await http.get("/")).text, "csrf")
        async with httpx2.AsyncClient(base_url=console_url, headers=cookie) as thief:
            assert (await thief.get("/audit")).status_code == 200
            await http.post("/logout", data={"csrf": csrf})
            assert (await thief.get("/audit")).status_code == 303


async def test_an_operator_name_may_contain_a_dot(admin: Any) -> None:
    raw = yaml.safe_load((ROOT / "policy.yaml").read_text(encoding="utf-8"))
    raw["operators"] = {"nora.k": {"token_env": "OPERATOR_TOKEN"}}
    app = Console(Policy.model_validate(raw), secure_cookies=False).app()
    async with serve(app) as url, httpx2.AsyncClient(base_url=url) as http:
        await sign_in(http)
        page = await http.get("/")
        assert page.status_code == 200
        assert "nora.k" in page.text


async def test_a_short_operator_token_stops_the_start(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPERATOR_TOKEN", "short-token")
    with pytest.raises(secrets.MissingSecret):
        Console(load_policy(ROOT / "policy.yaml"), secure_cookies=False)


async def test_health_follows_the_database(console_url: str, monkeypatch: Any) -> None:
    async def down(self: Any) -> bool:
        return False

    async with httpx2.AsyncClient(base_url=console_url) as http:
        assert (await http.get("/healthz")).status_code == 200
        monkeypatch.setattr(db.HealthCheck, "ok", down)
        assert (await http.get("/healthz")).status_code == 503


async def test_an_unknown_outcome_is_settled_by_the_operator(console_url: str, admin: Any) -> None:
    approval_id = await unknown_request({"text": "sent, no answer"})
    path = f"/requests/{approval_id}/resolve"
    async with httpx2.AsyncClient(base_url=console_url) as http:
        assert (await http.post(path)).headers["location"] == "/login"
        await sign_in(http)
        assert f"/requests/{approval_id}" in (await http.get("/")).text
        page = (await http.get(f"/requests/{approval_id}")).text
        form = {"csrf": field(page, "csrf"), "outcome": "done", "note": "saw it in the CRM"}
        assert (await http.post(path, data={**form, "csrf": "no"})).status_code == 403
        assert (await http.post(path, data={**form, "outcome": "x"})).status_code == 400
        assert (await http.post(path, data=form)).status_code == 303
        assert status(admin, approval_id) == "executed"
        assert (await http.post(path, data=form)).status_code == 409
        assert "saw it in the CRM" in (await http.get(f"/requests/{approval_id}")).text
    assert records(admin, "operator_resolution")[-1]["approval_id"] == approval_id


async def test_audit_page_reads_everything_once_then_only_the_end(
    console_url: str, monkeypatch: Any
) -> None:
    complete: list[int] = []

    async def counted(*args: Any, **kwargs: Any) -> Any:
        complete.append(1)
        return await verify_chain(*args, **kwargs)

    monkeypatch.setattr(app_module, "verify_chain", counted)
    async with httpx2.AsyncClient(base_url=console_url) as http:
        await sign_in(http)
        for _ in range(3):
            assert "Chain verified" in (await http.get("/audit")).text
            await file_request({"text": uuid.uuid4().hex})
    assert len(complete) == 1


async def test_approve_from_the_page(console_url: str, admin: Any) -> None:
    approval_id = await file_request({"text": "<script>alert(1)</script>"}, ["Looks <b>odd</b>"])
    path = f"/requests/{approval_id}/decide"
    async with httpx2.AsyncClient(base_url=console_url) as http:
        await sign_in(http)
        page = (await http.get(f"/requests/{approval_id}")).text
        assert "<script>" not in page
        assert "&lt;script&gt;" in page
        assert "Looks &lt;b&gt;odd&lt;/b&gt;" in page
        form = {
            "csrf": field(page, "csrf"),
            "args_hash": field(page, "args_hash"),
            "decision": "approve",
        }
        assert (await http.post(path, data={**form, "csrf": "no"})).status_code == 403
        assert (await http.post(path, data={**form, "decision": "maybe"})).status_code == 400
        assert (await http.post(path, data={**form, "args_hash": "0" * 64})).status_code == 409
        refused = records(admin, "decision_refused")[-1]
        assert (refused["actor"], refused["approval_id"]) == ("operator", approval_id)
        assert "differ" in refused["reason"]
        assert status(admin, approval_id) == "pending"
        assert (await http.post(path, data=form)).status_code == 303
        assert status(admin, approval_id) == "approved"
        assert (await http.post(path, data=form)).status_code == 409
        assert (await http.get(f"/requests/{uuid.uuid4()}")).status_code == 404


async def test_deny_then_audit_page_and_logout(console_url: str, admin: Any) -> None:
    approval_id = await file_request({"text": "hello"}, ["read odd text"])
    async with httpx2.AsyncClient(base_url=console_url) as http:
        await sign_in(http)
        assert approval_id in (await http.get("/")).text
        page = (await http.get(f"/requests/{approval_id}")).text
        form = {
            "csrf": field(page, "csrf"),
            "args_hash": field(page, "args_hash"),
            "decision": "deny",
            "reason": "not now",
        }
        assert (await http.post(f"/requests/{approval_id}/decide", data=form)).status_code == 303
        assert status(admin, approval_id) == "denied"
        assert "operator_decision" in (await http.get("/audit")).text
        response = await http.post("/logout", data={"csrf": form["csrf"]})
        assert response.headers["location"] == "/login"
