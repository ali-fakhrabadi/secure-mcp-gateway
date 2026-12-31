"""The operator console over HTTP."""

from __future__ import annotations

import os
import re
import uuid
from typing import Any

import httpx2
import pytest

from secure_mcp_gateway import approvals, db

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


async def test_repeated_wrong_tokens_are_slowed_down(console_url: str) -> None:
    async with httpx2.AsyncClient(base_url=console_url) as http:
        codes = [(await http.post("/login", data={"token": "x"})).status_code for _ in range(11)]
    assert codes == [401] * 10 + [429]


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
