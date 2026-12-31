"""Operator console.

Runs as its own process with its own database role. It can record a decision and nothing else:
it has no tool server addresses or tokens, so it cannot carry out a write itself.
"""

from __future__ import annotations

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
from ..audit import AuditLog, verify_chain
from ..db import make_pool
from ..policy import Policy, load_policy

log = logging.getLogger(__name__)

COOKIE = "console_session"
SESSION_SECONDS = 8 * 3600
_MAX_FAILURES, _FAILURE_WINDOW = 10, 300.0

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
        operator, expiry, _nonce = payload.split(".")
        return operator if int(expiry) > time.time() else None

    def csrf(self, cookie: str) -> str:
        return self._sign("csrf", cookie)


def _page(name: str, status: int = 200, **context: Any) -> HTMLResponse:
    return HTMLResponse(_env.get_template(name).render(**context), status_code=status)


class Console:
    def __init__(self, policy: Policy, *, secure_cookies: bool) -> None:
        self._tokens = {n: secrets.require(o.token_env) for n, o in policy.operators.items()}
        self._sessions = Sessions(secrets.require("CONSOLE_SESSION_KEY", min_length=32))
        self._audit = AuditLog(secrets.require("AUDIT_HMAC_KEY", min_length=32))
        self._pool = make_pool("console_app", max_size=5)
        self._secure = secure_cookies
        self._failures: list[float] = []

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
                Route("/audit", self.audit_page),
            ],
            middleware=[Middleware(SecurityHeaders)],
            lifespan=lifespan,
        )

    def _operator(self, request: Request) -> str | None:
        operator = self._sessions.operator(request.cookies.get(COOKIE, ""))
        return operator if operator in self._tokens else None

    def _context(self, request: Request, operator: str) -> dict[str, Any]:
        csrf = self._sessions.csrf(request.cookies[COOKIE])
        return {"operator": operator, "csrf": csrf, "path": request.url.path}

    async def _csrf_ok(self, request: Request) -> bool:
        given = str((await request.form()).get("csrf", ""))
        return hmac.compare_digest(given, self._sessions.csrf(request.cookies.get(COOKIE, "")))

    async def healthz(self, request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    async def style(self, request: Request) -> Response:
        css = (Path(__file__).parent / "templates" / "style.css").read_text(encoding="utf-8")
        return Response(css, media_type="text/css")

    async def login(self, request: Request) -> Response:
        if request.method == "GET":
            return _page("login.html")
        now = time.monotonic()
        self._failures = [t for t in self._failures if now - t < _FAILURE_WINDOW]
        if len(self._failures) >= _MAX_FAILURES:
            return _page("login.html", 429, error="Too many failed sign-ins. Try again later.")
        given = str((await request.form()).get("token", "")).strip().encode()
        found = None
        for name, token in self._tokens.items():
            if hmac.compare_digest(given, token.encode()):
                found = name
        if found is None:
            self._failures.append(now)
            log.warning("failed console sign-in")
            return _page("login.html", 401, error="That token is not valid.")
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

    async def logout(self, request: Request) -> Response:
        response = RedirectResponse("/login", 303)
        if await self._csrf_ok(request):
            response.delete_cookie(COOKIE)
        return response

    async def queue(self, request: Request) -> Response:
        operator = self._operator(request)
        if operator is None:
            return RedirectResponse("/login", 303)
        async with self._pool.connection() as conn:
            pending = await approvals.recent(conn, status="pending")
            done = [r for r in await approvals.recent(conn, limit=50) if r["status"] != "pending"]
        return _page("queue.html", pending=pending, done=done, **self._context(request, operator))

    async def request_detail(self, request: Request) -> Response:
        operator = self._operator(request)
        if operator is None:
            return RedirectResponse("/login", 303)
        async with self._pool.connection() as conn:
            row = await approvals.get(conn, request.path_params["id"])
        if row is None:
            return Response("Not found", 404)
        return _page("request.html", r=row, **self._context(request, operator))

    async def decide(self, request: Request) -> Response:
        operator = self._operator(request)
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

    async def audit_page(self, request: Request) -> Response:
        operator = self._operator(request)
        if operator is None:
            return RedirectResponse("/login", 303)
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                "SELECT seq, record FROM gateway.audit_log ORDER BY seq DESC LIMIT 200"
            )
            records = [
                {"seq": r["seq"], **json.loads(r["record"])} for r in await cursor.fetchall()
            ]
            report = await verify_chain(conn, self._audit)
        context = self._context(request, operator)
        return _page("audit.html", records=records, report=report, **context)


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
