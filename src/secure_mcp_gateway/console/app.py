"""Operator console.

Runs as its own process with its own database role. It can record a decision and nothing else:
it has no tool server addresses or tokens, so it cannot carry out a write itself.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets as stdlib_secrets
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import uvicorn
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from .. import approvals, secrets
from ..audit import AuditLog, ChainReport, verify_chain, verify_tail
from ..db import Conn, HealthCheck, make_pool
from ..policy import Policy, load_policy

log = logging.getLogger(__name__)

COOKIE = "console_session"
SESSION_SECONDS = 8 * 3600
_MAX_FAILURES, _FAILURE_WINDOW = 10, 300.0
_FULL_CHECK_SECONDS = 3600.0

_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
)
_env.filters["pretty"] = lambda text: json.dumps(json.loads(text), indent=2, ensure_ascii=False)


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response


class Sessions:
    """Signed cookies: `operator.expiry.nonce.signature`."""

    def __init__(self, key: str) -> None:
        self._key = key.encode()

    def _sign(self, purpose: str, payload: str) -> str:
        return hmac.new(self._key, f"{purpose}:{payload}".encode(), hashlib.sha256).hexdigest()

    def issue(self, operator: str) -> str:
        payload = f"{operator}.{int(time.time()) + SESSION_SECONDS}.{stdlib_secrets.token_hex(8)}"
        return f"{payload}.{self._sign('session', payload)}"

    def operator(self, cookie: str) -> str | None:
        payload, _, signature = cookie.rpartition(".")
        if not payload or not hmac.compare_digest(signature, self._sign("session", payload)):
            return None
        operator, expiry, _nonce = self.parts(payload)
        return operator if int(expiry) > time.time() else None

    @staticmethod
    def parts(payload: str) -> tuple[str, str, str]:
        # From the right: an operator's name may contain a dot.
        operator, expiry, nonce = payload.rsplit(".", 2)
        return operator, expiry, nonce

    def csrf(self, cookie: str) -> str:
        return self._sign("csrf", cookie)


def _page(name: str, status: int = 200, **context: Any) -> HTMLResponse:
    return HTMLResponse(_env.get_template(name).render(**context), status_code=status)


class Console:
    def __init__(self, policy: Policy, *, secure_cookies: bool) -> None:
        # Long enough that guessing is hopeless, because the right token always works, even
        # while somebody else is guessing.
        self._tokens = {
            name: secrets.require(operator.token_env, min_length=24)
            for name, operator in policy.operators.items()
        }
        self._sessions = Sessions(secrets.require("CONSOLE_SESSION_KEY", min_length=32))
        self._audit = AuditLog(secrets.require("AUDIT_HMAC_KEY", min_length=32))
        self._pool = make_pool("console_app", max_size=5)
        self._secure = secure_cookies
        self._health = HealthCheck(self._pool)
        self._failures: list[float] = []
        self._failures_not_logged = 0
        self._chain: ChainReport | None = None
        self._chain_checked = (float("-inf"), "")
        self._chain_lock = asyncio.Lock()

    def app(self) -> Starlette:
        @asynccontextmanager
        async def lifespan(_: Any) -> AsyncIterator[None]:
            async with self._pool:
                yield

        return Starlette(
            routes=[
                Route("/healthz", self.healthz),
                Route("/style.css", self.style),
                Route("/login", self.login, methods=["GET", "POST"]),
                Route("/logout", self.logout, methods=["POST"]),
                Route("/", self.queue),
                Route("/requests/{id:uuid}", self.request_detail),
                Route("/requests/{id:uuid}/decide", self.decide, methods=["POST"]),
                Route("/requests/{id:uuid}/resolve", self.resolve, methods=["POST"]),
                Route("/audit", self.audit_page),
            ],
            middleware=[Middleware(SecurityHeaders)],
            lifespan=lifespan,
        )

    async def _operator(self, request: Request) -> str | None:
        cookie = request.cookies.get(COOKIE, "")
        operator = self._sessions.operator(cookie)
        if operator not in self._tokens:
            return None
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                "SELECT 1 AS found FROM gateway.console_sign_outs WHERE nonce = %s",
                (self._nonce(cookie)[0],),
            )
            return None if await cursor.fetchone() else operator

    def _nonce(self, cookie: str) -> tuple[str, int]:
        _, expiry, nonce = self._sessions.parts(cookie.rpartition(".")[0])
        return nonce, int(expiry)

    def _context(self, request: Request, operator: str) -> dict[str, Any]:
        csrf = self._sessions.csrf(request.cookies[COOKIE])
        return {"operator": operator, "csrf": csrf, "path": request.url.path}

    async def _csrf_ok(self, request: Request) -> bool:
        given = str((await request.form()).get("csrf", ""))
        return hmac.compare_digest(given, self._sessions.csrf(request.cookies.get(COOKIE, "")))

    async def healthz(self, request: Request) -> Response:
        ok = await self._health.ok()
        return JSONResponse({"status": "ok" if ok else "no database"}, 200 if ok else 503)

    async def style(self, request: Request) -> Response:
        css = (Path(__file__).parent / "templates" / "style.css").read_text(encoding="utf-8")
        return Response(css, media_type="text/css")

    async def login(self, request: Request) -> Response:
        if request.method == "GET":
            return _page("login.html")
        given = str((await request.form()).get("token", "")).strip().encode()
        found = None
        for name, token in self._tokens.items():
            if hmac.compare_digest(given, token.encode()):
                found = name
        if found is None:
            return await self._failed_sign_in(request)
        async with self._pool.connection() as conn:
            await self._record(conn, request, "operator_sign_in", actor=found)
        response = RedirectResponse("/", 303)
        response.set_cookie(
            COOKIE,
            self._sessions.issue(found),
            max_age=SESSION_SECONDS,
            httponly=True,
            samesite="strict",
            secure=self._secure,
        )
        return response

    async def _failed_sign_in(self, request: Request) -> Response:
        now = time.monotonic()
        self._failures = [t for t in self._failures if now - t < _FAILURE_WINDOW]
        if len(self._failures) >= _MAX_FAILURES:
            # Counted, not recorded one by one: a stranger must not be able to fill the log.
            self._failures_not_logged += 1
            return _page("login.html", 429, error="Too many failed sign-ins. Try again later.")
        self._failures.append(now)
        log.warning("failed console sign-in")
        async with self._pool.connection() as conn:
            await self._record(conn, request, "operator_sign_in_failed")
        return _page("login.html", 401, error="That token is not valid.")

    async def _record(self, conn: Conn, request: Request, event: str, **fields: Any) -> None:
        missed, self._failures_not_logged = self._failures_not_logged, 0
        await self._audit.append(
            conn,
            event,
            client=request.client.host if request.client else None,
            failed_before=missed or None,
            **fields,
        )

    async def logout(self, request: Request) -> Response:
        response = RedirectResponse("/login", 303)
        operator = await self._operator(request)
        if operator is not None and await self._csrf_ok(request):
            nonce, expiry = self._nonce(request.cookies[COOKIE])
            async with self._pool.connection() as conn:
                await conn.execute("DELETE FROM gateway.console_sign_outs WHERE expires_at < now()")
                # Kept until the cookie would have expired, so a copy of it is worth nothing.
                await conn.execute(
                    "INSERT INTO gateway.console_sign_outs (nonce, expires_at) "
                    "VALUES (%s, to_timestamp(%s)) ON CONFLICT DO NOTHING",
                    (nonce, expiry),
                )
                await self._record(conn, request, "operator_sign_out", actor=operator)
            response.delete_cookie(COOKIE)
        return response

    async def queue(self, request: Request) -> Response:
        operator = await self._operator(request)
        if operator is None:
            return RedirectResponse("/login", 303)
        async with self._pool.connection() as conn:
            pending = await approvals.recent(conn, status="pending")
            unknown = await approvals.recent(conn, status="unknown")
            done = [r for r in await approvals.recent(conn, limit=50) if r["status"] != "pending"]
        context = self._context(request, operator)
        return _page("queue.html", pending=pending, unknown=unknown, done=done, **context)

    async def request_detail(self, request: Request) -> Response:
        operator = await self._operator(request)
        if operator is None:
            return RedirectResponse("/login", 303)
        async with self._pool.connection() as conn:
            row = await approvals.get(conn, request.path_params["id"])
        if row is None:
            return Response("Not found", 404)
        return _page("request.html", r=row, **self._context(request, operator))

    async def decide(self, request: Request) -> Response:
        operator = await self._operator(request)
        if operator is None:
            return RedirectResponse("/login", 303)
        if not await self._csrf_ok(request):
            return Response("Invalid form token", 403)
        form = await request.form()
        decision = str(form.get("decision", ""))
        if decision not in {"approve", "deny"}:
            return Response("Unknown decision", 400)
        approval_id: uuid.UUID = request.path_params["id"]
        async with self._pool.connection() as conn:
            try:
                await approvals.decide(
                    conn,
                    self._audit,
                    approval_id=approval_id,
                    operator=operator,
                    approve=decision == "approve",
                    reason=str(form.get("reason", "")).strip(),
                    # The hash of what was on the operator's screen, not of what is stored now.
                    args_hash=str(form.get("args_hash", "")),
                )
            except approvals.DecisionRefused as error:
                return Response(f"Not recorded: {error}", 409)
        return RedirectResponse("/", 303)

    async def resolve(self, request: Request) -> Response:
        operator = await self._operator(request)
        if operator is None:
            return RedirectResponse("/login", 303)
        if not await self._csrf_ok(request):
            return Response("Invalid form token", 403)
        form = await request.form()
        outcome = str(form.get("outcome", ""))
        if outcome not in {"done", "not_done"}:
            return Response("Unknown outcome", 400)
        async with self._pool.connection() as conn:
            try:
                await approvals.resolve(
                    conn,
                    self._audit,
                    approval_id=request.path_params["id"],
                    operator=operator,
                    done=outcome == "done",
                    note=str(form.get("note", "")).strip(),
                )
            except approvals.DecisionRefused as error:
                return Response(f"Not recorded: {error}", 409)
        return RedirectResponse("/", 303)

    async def _check_chain(self, conn: Conn) -> ChainReport:
        """All of it once an hour, otherwise the new records and the last ones before them."""
        async with self._chain_lock:
            known, (at, _) = self._chain, self._chain_checked
            if known is None or time.monotonic() - at > _FULL_CHECK_SECONDS:
                report = await verify_chain(conn, self._audit)
                if report.ok:
                    self._chain_checked = (time.monotonic(), f"{datetime.now(UTC):%H:%M}")
            else:
                report = await verify_tail(conn, self._audit, known)
            self._chain = report if report.ok else None
            return report

    async def audit_page(self, request: Request) -> Response:
        operator = await self._operator(request)
        if operator is None:
            return RedirectResponse("/login", 303)
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                "SELECT seq, record FROM gateway.audit_log ORDER BY seq DESC LIMIT 200"
            )
            records = [
                {"seq": r["seq"], **json.loads(r["record"])} for r in await cursor.fetchall()
            ]
            report = await self._check_chain(conn)
        context = self._context(request, operator)
        return _page(
            "audit.html",
            records=records,
            report=report,
            full_check=self._chain_checked[1],
            **context,
        )


def main() -> None:
    secrets.configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    policy = load_policy(os.environ.get("POLICY_FILE", "policy.yaml"))
    secure = os.environ.get("CONSOLE_INSECURE_COOKIES", "") != "1"
    uvicorn.run(
        Console(policy, secure_cookies=secure).app(),
        host=os.environ.get("BIND_HOST", "127.0.0.1"),
        port=int(os.environ.get("BIND_PORT", "8081")),
        log_config=None,
        access_log=False,
        server_header=False,
    )


if __name__ == "__main__":
    main()
