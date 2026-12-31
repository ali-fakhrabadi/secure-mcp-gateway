"""The gatewayctl commands."""

from __future__ import annotations

import os
import sys
from typing import Any

import pytest

from secure_mcp_gateway import cli
from tests.conftest import ROOT
from tests.integration.test_console import file_request, status

pytestmark = pytest.mark.integration


async def run(monkeypatch: pytest.MonkeyPatch, *argv: str) -> int:
    monkeypatch.setattr(cli, "POLICY", str(ROOT / "policy.yaml"))
    monkeypatch.setattr(sys, "argv", ["gatewayctl", *argv])
    args = cli._parser().parse_args()
    return int(await args.run(args))


async def test_approve_and_deny(monkeypatch: Any, admin: Any, capsys: Any) -> None:
    first, second = await file_request({"n": 1}, ["odd text"]), await file_request({"n": 2})
    assert await run(monkeypatch, "approvals", "list") == 0
    assert "odd text" in capsys.readouterr().out
    assert await run(monkeypatch, "approvals", "approve", first) == 0
    assert await run(monkeypatch, "approvals", "deny", second, "--reason", "no") == 0
    assert (status(admin, first), status(admin, second)) == ("approved", "denied")
    with pytest.raises(SystemExit, match="already decided"):
        await run(monkeypatch, "approvals", "deny", first)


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
