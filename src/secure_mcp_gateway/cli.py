"""gatewayctl: the operator's and administrator's command line."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from collections.abc import Callable, Coroutine
from typing import Any

from . import approvals, db, secrets
from .audit import AuditLog, verify_chain
from .backends import Backends
from .catalog import Catalog, PinnedTool
from .policy import load_policy

POLICY = os.environ.get("POLICY_FILE", "policy.yaml")
LOCK = os.environ.get("TOOLS_LOCK_FILE", "tools.lock.json")


def _audit() -> AuditLog:
    return AuditLog(secrets.require("AUDIT_HMAC_KEY", min_length=32))


def _operator() -> str:
    """The command line needs the same operator token as the web console."""
    given = secrets.require("OPERATOR_TOKEN")
    for name, operator in load_policy(POLICY).operators.items():
        if os.environ.get(operator.token_env, "") == given:
            return name
    raise SystemExit("OPERATOR_TOKEN does not belong to an operator")


async def cmd_migrate(_: argparse.Namespace) -> int:
    await asyncio.to_thread(db.migrate, secrets.require("DATABASE_ADMIN_URL"))
    print("database is up to date")
    return 0


async def cmd_policy_check(_: argparse.Namespace) -> int:
    policy = load_policy(POLICY)
    catalog = Catalog.load(LOCK)
    policy.check_against(catalog.tools)
    for name, user in policy.users.items():
        rules = policy.roles[user.role].tools.values()
        held = sum(r.effect == "approve" for r in rules)
        print(f"{name}: role {user.role}, {len(rules)} tools, {held} need approval")
    for role_name, role in policy.roles.items():
        for tool, rule in role.tools.items():
            if rule.redact_fields and not catalog.tools[tool].result_fields:
                fields = ", ".join(rule.redact_fields)
                print(f"warning: {role_name}: {tool} declares no fields, cannot check {fields}")
    print("policy is valid")
    return 0


async def cmd_tools_lock(_: argparse.Namespace) -> int:
    """Read the live definitions and pin them. Review the diff before committing it."""
    policy = load_policy(POLICY)
    tools = []
    async with Backends(policy.servers) as backends:
        for name, server in policy.servers.items():
            for tool in await backends.list_tools(name):
                if not tool.name.startswith(server.prefix):
                    raise SystemExit(f"{name}: tool {tool.name!r} lacks prefix {server.prefix!r}")
                tools.append(PinnedTool.from_live(name, tool))
    if len({t.name for t in tools}) != len(tools):
        raise SystemExit("two servers offer a tool with the same name")
    Catalog(tools).dump(LOCK)
    print(f"pinned {len(tools)} tools in {LOCK}")
    return 0


async def cmd_approvals_list(args: argparse.Namespace) -> int:
    async with db.make_pool("console_app") as pool, pool.connection() as conn:
        rows = await approvals.recent(conn, status=None if args.all else "pending")
    for row in rows:
        print(f"{row['id']}  {row['status']:<9} {row['user_name']}  {row['tool']}")
        print(f"    {row['args']}")
        print(f"    hash {row['args_hash']}")
        for note in row["risk_notes"]:
            print(f"    ! {note}")
    if not rows:
        print("nothing to show")
    return 0


async def _confirmed(row: db.Row, given_hash: str) -> bool:
    """An approval needs somebody who saw the arguments, not just the id of the request."""
    if given_hash:
        return bool(given_hash == row["args_hash"])
    print("Carry out exactly this? Type yes to approve: ", end="", flush=True)
    answer = await asyncio.to_thread(sys.stdin.readline)
    return answer.strip().lower() == "yes"


async def cmd_decide(args: argparse.Namespace) -> int:
    operator = _operator()
    async with db.make_pool("console_app") as pool:
        async with pool.connection() as conn:
            row = await approvals.get(conn, args.id)
        if row is None:
            raise SystemExit("no such request")
        print(f"{row['tool']} for {row['user_name']}, session {row['session_id']}\n{row['args']}")
        for note in row["risk_notes"]:
            print(f"! {note}")
        if args.approve and not await _confirmed(row, args.hash):
            raise SystemExit("not approved: no confirmation of these arguments")
        await _decide(pool, operator, row, args)
    print("approved" if args.approve else "denied")
    return 0


async def _decide(pool: db.Pool, operator: str, row: db.Row, args: argparse.Namespace) -> None:
    async with pool.connection() as conn:
        try:
            await approvals.decide(
                conn,
                _audit(),
                approval_id=args.id,
                operator=operator,
                approve=args.approve,
                reason=args.reason,
                args_hash=row["args_hash"],
            )
        except approvals.DecisionRefused as error:
            raise SystemExit(f"not recorded: {error}") from None


async def cmd_resolve(args: argparse.Namespace) -> int:
    operator = _operator()
    async with db.make_pool("console_app") as pool, pool.connection() as conn:
        try:
            await approvals.resolve(
                conn,
                _audit(),
                approval_id=args.id,
                operator=operator,
                done=args.outcome == "done",
                note=args.note,
            )
        except approvals.DecisionRefused as error:
            raise SystemExit(f"not recorded: {error}") from None
    print(f"recorded: {args.outcome}")
    return 0


async def cmd_audit_verify(args: argparse.Namespace) -> int:
    async with db.make_pool("console_app") as pool, pool.connection() as conn:
        report = await verify_chain(conn, _audit(), expected_head=args.head)
    if report.ok:
        print(f"OK: {report.records} records, head {report.head}")
        return 0
    print(f"BROKEN: {report.problem}")
    return 1


async def cmd_audit_tail(args: argparse.Namespace) -> int:
    async with db.make_pool("console_app") as pool, pool.connection() as conn:
        cursor = await conn.execute(
            "SELECT seq, record FROM gateway.audit_log ORDER BY seq DESC LIMIT %s", (args.n,)
        )
        rows = await cursor.fetchall()
    for row in reversed(rows):
        print(json.dumps({"seq": row["seq"], **json.loads(row["record"])}, ensure_ascii=False))
    return 0


Command = Callable[[argparse.Namespace], Coroutine[Any, Any, int]]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gatewayctl", description=__doc__)
    sub = parser.add_subparsers(required=True)

    def add(parent: Any, name: str, run: Command, text: str) -> argparse.ArgumentParser:
        command: argparse.ArgumentParser = parent.add_parser(name, help=text)
        command.set_defaults(run=run)
        return command

    add(sub, "migrate", cmd_migrate, "create roles, tables and grants")
    policy = sub.add_parser("policy", help="policy file").add_subparsers(required=True)
    add(policy, "check", cmd_policy_check, "validate the policy against the pinned tools")
    tools = sub.add_parser("tools", help="pinned tool definitions").add_subparsers(required=True)
    add(tools, "lock", cmd_tools_lock, "pin the live tool definitions")
    queue = sub.add_parser("approvals", help="approval queue").add_subparsers(required=True)
    add(queue, "list", cmd_approvals_list, "show requests").add_argument(
        "--all", action="store_true", help="include decided requests"
    )
    for name, approve in (("approve", True), ("deny", False)):
        command = add(queue, name, cmd_decide, f"{name} one request")
        command.add_argument("id", type=uuid.UUID)
        command.add_argument("--reason", default="")
        command.set_defaults(approve=approve)
        if approve:
            command.add_argument(
                "--hash", default="", help="hash shown by `approvals list`, instead of the question"
            )
    settle = add(queue, "resolve", cmd_resolve, "say what happened to a request marked unknown")
    settle.add_argument("id", type=uuid.UUID)
    settle.add_argument("outcome", choices=["done", "not-done"])
    settle.add_argument("--note", default="")
    audit = sub.add_parser("audit", help="audit log").add_subparsers(required=True)
    add(audit, "verify", cmd_audit_verify, "recompute the whole chain").add_argument(
        "--head", default="", help="a head hash you stored elsewhere"
    )
    add(audit, "tail", cmd_audit_tail, "print the last records").add_argument(
        "-n", type=int, default=20
    )
    return parser


def main() -> None:
    args = _parser().parse_args()
    secrets.configure_logging(os.environ.get("LOG_LEVEL", "WARNING"))
    # psycopg's async mode does not run on the default Windows event loop.
    factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    raise SystemExit(asyncio.run(args.run(args), loop_factory=factory))


if __name__ == "__main__":
    main()
