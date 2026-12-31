"""Rate limit per user and budgets per session, kept in the database so a restart resets nothing."""

from __future__ import annotations

from psycopg.types.json import Jsonb

from .db import Conn
from .injection import Finding
from .policy import Limits


class LimitExceeded(Exception):
    """The message is safe to show to the agent."""


async def take_rate_token(conn: Conn, user: str, limits: Limits) -> None:
    per_second = limits.calls_per_minute / 60
    refill = (
        "LEAST(%(burst)s::float8, b.tokens + "
        "extract(epoch FROM clock_timestamp() - b.updated_at)::float8 * %(rate)s::float8)"
    )
    cursor = await conn.execute(
        f"""INSERT INTO gateway.rate_buckets AS b (user_name, tokens)
            VALUES (%(user)s, %(burst)s::float8 - 1)
            ON CONFLICT (user_name) DO UPDATE
               SET tokens = {refill} - 1, updated_at = clock_timestamp()
             WHERE {refill} >= 1
            RETURNING tokens""",  # noqa: S608 - constant fragments, values are parameters
        {"user": user, "burst": limits.burst, "rate": per_second},
    )
    if await cursor.fetchone() is None:
        raise LimitExceeded(f"rate limit of {limits.calls_per_minute} calls per minute reached")


async def count_call(conn: Conn, user: str, session: str, limits: Limits) -> None:
    """Count one call. The rate-bucket row lock already serialises calls of the same user."""
    cursor = await conn.execute(
        "SELECT calls, result_chars FROM gateway.sessions WHERE user_name = %s AND session_id = %s",
        (user, session),
    )
    row = await cursor.fetchone()
    if row is None:
        cursor = await conn.execute(
            "SELECT count(*) AS n FROM gateway.sessions "
            "WHERE user_name = %s AND started_at > now() - interval '1 day'",
            (user,),
        )
        today = await cursor.fetchone()
        if today and today["n"] >= limits.sessions_per_day:
            raise LimitExceeded("too many sessions in the last 24 hours")
        await conn.execute(
            "INSERT INTO gateway.sessions (user_name, session_id, calls) VALUES (%s, %s, 1)",
            (user, session),
        )
        return
    if row["calls"] >= limits.calls_per_session:
        raise LimitExceeded(f"session budget of {limits.calls_per_session} calls is used up")
    if row["result_chars"] >= limits.result_chars_per_session:
        raise LimitExceeded("session budget for result data is used up")
    await conn.execute(
        "UPDATE gateway.sessions SET calls = calls + 1 WHERE user_name = %s AND session_id = %s",
        (user, session),
    )


async def count_write(conn: Conn, user: str, session: str, limits: Limits) -> None:
    cursor = await conn.execute(
        "UPDATE gateway.sessions SET writes = writes + 1 "
        "WHERE user_name = %s AND session_id = %s AND writes < %s RETURNING writes",
        (user, session, limits.writes_per_session),
    )
    if await cursor.fetchone() is None:
        raise LimitExceeded(f"session budget of {limits.writes_per_session} writes is used up")


async def record_result(
    conn: Conn, user: str, session: str, chars: int, findings: list[Finding], tool: str
) -> None:
    flags = [{"tool": tool, **f.as_dict()} for f in findings]
    await conn.execute(
        "UPDATE gateway.sessions SET result_chars = result_chars + %s, flags = flags || %s "
        "WHERE user_name = %s AND session_id = %s",
        (chars, Jsonb(flags), user, session),
    )


async def session_flags(conn: Conn, user: str, session: str) -> list[dict[str, str]]:
    cursor = await conn.execute(
        "SELECT flags FROM gateway.sessions WHERE user_name = %s AND session_id = %s",
        (user, session),
    )
    row = await cursor.fetchone()
    return list(row["flags"]) if row else []
