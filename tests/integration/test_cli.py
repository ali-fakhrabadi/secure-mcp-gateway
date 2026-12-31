"""The gatewayctl commands."""

from __future__ import annotations

import io
import os
import sys
from typing import Any

import pytest

from secure_mcp_gateway import cli
from tests.conftest import ROOT
from tests.integration.test_console import file_request, status, unknown_request

pytestmark = pytest.mark.integration


async def run(monkeypatch: pytest.MonkeyPatch, *argv: str) -> int:
    monkeypatch.setattr(cli, "POLICY", str(ROOT / "policy.yaml"))
    monkeypatch.setattr(sys, "argv", ["gatewayctl", *argv])
    args = cli._parser().parse_args()
    return int(await args.run(args))


def args_hash(admin: Any, approval_id: str) -> str:
    query = "SELECT args_hash FROM gateway.approval_requests WHERE id = %s"
    return str(admin.execute(query, (approval_id,)).fetchone()[0])


async def test_approve_and_deny(monkeypatch: Any, admin: Any, capsys: Any) -> None:
    first, second = await file_request({"n": 1}, ["odd text"]), await file_request({"n": 2})
    assert await run(monkeypatch, "approvals", "list") == 0
    shown = capsys.readouterr().out
    assert "odd text" in shown
    assert args_hash(admin, first) in shown
    given = ("--hash", args_hash(admin, first))
    assert await run(monkeypatch, "approvals", "approve", first, *given) == 0
    assert await run(monkeypatch, "approvals", "deny", second, "--reason", "no") == 0
    assert (status(admin, first), status(admin, second)) == ("approved", "denied")
    with pytest.raises(SystemExit, match="already decided"):
        await run(monkeypatch, "approvals", "deny", first)


async def test_an_approval_needs_a_confirmation(monkeypatch: Any, admin: Any, capsys: Any) -> None:
    approval_id = await file_request({"n": 5}, ["odd text"])
    for answer in ("", "\n", "no\n"):
        monkeypatch.setattr(sys, "stdin", io.StringIO(answer))
        with pytest.raises(SystemExit, match="no confirmation"):
            await run(monkeypatch, "approvals", "approve", approval_id)
    with pytest.raises(SystemExit, match="no confirmation"):
        await run(monkeypatch, "approvals", "approve", approval_id, "--hash", "0" * 64)
    assert status(admin, approval_id) == "pending"
    monkeypatch.setattr(sys, "stdin", io.StringIO("yes\n"))
    assert await run(monkeypatch, "approvals", "approve", approval_id) == 0
    assert "odd text" in capsys.readouterr().out
    assert status(admin, approval_id) == "approved"


async def test_resolve_an_unknown_outcome(monkeypatch: Any, admin: Any) -> None:
    pending, unknown = await file_request({"n": 6}), await unknown_request({"n": 7})
    with pytest.raises(SystemExit, match="not open"):
        await run(monkeypatch, "approvals", "resolve", pending, "done")
    assert await run(monkeypatch, "approvals", "resolve", unknown, "not-done", "--note", "x") == 0
    assert status(admin, unknown) == "failed"


async def test_an_agent_token_cannot_decide(monkeypatch: Any, admin: Any) -> None:
    approval_id = await file_request({"n": 3})
    agent_token = os.environ["SALES_AGENT_TOKEN"]
    monkeypatch.setattr(cli.secrets, "require", lambda name, **_: agent_token)
    with pytest.raises(SystemExit):
        await run(monkeypatch, "approvals", "approve", approval_id)
    assert status(admin, approval_id) == "pending"


async def test_audit_commands(monkeypatch: Any, admin: Any, capsys: Any) -> None:
    approval_id = await file_request({"n": 4})
    await run(monkeypatch, "approvals", "deny", approval_id)
    assert await run(monkeypatch, "audit", "verify") == 0
    assert await run(monkeypatch, "audit", "tail", "-n", "1") == 0
    assert "operator_decision" in capsys.readouterr().out
    assert await run(monkeypatch, "audit", "verify", "--head", "f" * 64) == 1


async def test_lock_reproduces_the_committed_catalogue(
    monkeypatch: Any, tool_urls: Any, tmp_path: Any
) -> None:
    path = tmp_path / "tools.lock.json"
    monkeypatch.setattr(cli, "LOCK", str(path))
    assert await run(monkeypatch, "tools", "lock") == 0
    committed = (ROOT / "tools.lock.json").read_text(encoding="utf-8")
    assert path.read_text(encoding="utf-8") == committed
    assert await run(monkeypatch, "policy", "check") == 0
