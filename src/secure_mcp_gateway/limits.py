"""Rate limit per agent, budgets per session and per day.

They are kept in the database, so a restart resets nothing. The agent names its own sessions, so a
session budget alone could be escaped with a new name; the budget per day cannot.
"""

from __future__ import annotations

from typing import Any

from psycopg.types.json import Jsonb

from .db import Conn
from .injection import Finding
from .policy import Limits


class LimitExceeded(Exception):
    """The message is safe to show to the agent."""


class RateLimited(LimitExceeded):
    """`log` is false for most of these: an agent that keeps calling must not fill the audit log."""

    def __init__(self, message: str, *, log: bool, earlier: int) -> None:
        super().__init__(message)
        self.log = log
        self.earlier = earlier


async def take_rate_token(conn: Conn, user: str, limits: Limits) -> int:
    """Returns how many refused calls before this one are not in the audit log yet."""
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
            RETURNING refused""",  # noqa: S608 - constant fragments, values are parameters
        {"user": user, "burst": limits.burst, "rate": per_second},
    )
    row = await cursor.fetchone()
    if row is None:
        log, earlier = await _count_refusal(conn, user)
        message = f"rate limit of {limits.calls_per_minute} calls per minute reached"
        raise RateLimited(message, log=log, earlier=earlier)
    if row["refused"]:
        await conn.execute(
            "UPDATE gateway.rate_buckets SET refused = 0 WHERE user_name = %s", (user,)
        )
    return int(row["refused"])


async def _count_refusal(conn: Conn, user: str) -> tuple[bool, int]:
    """One refusal a minute is logged, with the number of those that were not."""
    cursor = await conn.execute(
        """UPDATE gateway.rate_buckets AS b
              SET refused = CASE WHEN o.due THEN 0 ELSE b.refused + 1 END,
                  refusal_logged_at =
                      CASE WHEN o.due THEN clock_timestamp() ELSE b.refusal_logged_at END
             FROM (SELECT user_name, refused,
                          coalesce(refusal_logged_at < clock_timestamp() - interval '1 minute',
                                   true) AS due
                     FROM gateway.rate_buckets WHERE user_name = %s FOR UPDATE) AS o
            WHERE b.user_name = o.user_name
        RETURNING o.due, o.refused AS earlier""",
        (user,),
    )
    row = await cursor.fetchone()
    return (True, 0) if row is None else (row["due"], row["earlier"])


_TODAY = "(now() AT TIME ZONE 'UTC')::date"


async def _count(conn: Conn, user: str, session: str, limits: Limits) -> None:
    """Add one call to the session and to the day, in one round trip.

    The day is read from the session's result, which fixes the order in which the two rows are
    locked. `record_result` uses the same order; otherwise parallel calls could deadlock.
    """
    cursor = await conn.execute(
        f"""WITH session AS (
                INSERT INTO gateway.sessions AS s (user_name, session_id, calls)
                VALUES (%(user)s, %(session)s, 1)
                ON CONFLICT (user_name, session_id) DO UPDATE SET calls = s.calls + 1
                RETURNING user_name)
            INSERT INTO gateway.user_days AS d (user_name, day, calls)
            SELECT user_name, {_TODAY}, 1 FROM session
            ON CONFLICT (user_name, day) DO UPDATE SET calls = d.calls + 1
             WHERE d.calls < %(calls)s AND d.result_chars < %(chars)s
            RETURNING calls""",  # noqa: S608 - constant fragment, values are parameters
        {
            "user": user,
            "session": session,
            "calls": limits.calls_per_day,
            "chars": limits.result_chars_per_day,
        },
    )
    if await cursor.fetchone() is None:
        raise LimitExceeded("today's budget for calls or result data is used up")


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
    elif row["calls"] >= limits.calls_per_session:
        raise LimitExceeded(f"session budget of {limits.calls_per_session} calls is used up")
    elif row["result_chars"] >= limits.result_chars_per_session:
        raise LimitExceeded("session budget for result data is used up")
    await _count(conn, user, session, limits)


async def count_write(conn: Conn, user: str, session: str, limits: Limits) -> None:
    cursor = await conn.execute(
        "UPDATE gateway.sessions SET writes = writes + 1 "
        "WHERE user_name = %s AND session_id = %s AND writes < %s RETURNING writes",
        (user, session, limits.writes_per_session),
    )
    if await cursor.fetchone() is None:
        raise LimitExceeded(f"session budget of {limits.writes_per_session} writes is used up")
    cursor = await conn.execute(
        f"""INSERT INTO gateway.user_days AS d (user_name, day, writes)
            VALUES (%s, {_TODAY}, 1)
            ON CONFLICT (user_name, day) DO UPDATE SET writes = d.writes + 1
             WHERE d.writes < %s
            RETURNING writes""",  # noqa: S608 - constant fragment, values are parameters
        (user, limits.writes_per_day),
    )
    if await cursor.fetchone() is None:
        raise LimitExceeded(f"today's budget of {limits.writes_per_day} writes is used up")


async def record_result(
    conn: Conn, user: str, session: str, chars: int, findings: list[Finding], tool: str
) -> None:
    flags = [{"tool": tool, **f.as_dict()} for f in findings]
    await conn.execute(
        f"""WITH session AS (
                UPDATE gateway.sessions
                   SET result_chars = result_chars + %(chars)s, flags = flags || %(flags)s,
                       flagged_at = CASE WHEN %(flagged)s THEN now() ELSE flagged_at END
                 WHERE user_name = %(user)s AND session_id = %(session)s
                RETURNING user_name)
            UPDATE gateway.user_days AS d SET result_chars = d.result_chars + %(chars)s
              FROM session WHERE d.user_name = session.user_name AND d.day = {_TODAY}""",  # noqa: S608
        {
            "chars": chars,
            "flags": Jsonb(flags),
            "flagged": bool(flags),
            "user": user,
            "session": session,
        },
    )


async def recent_flags(conn: Conn, user: str, session: str) -> list[dict[str, Any]]:
    """Instruction-like text this agent read in the last 24 hours, this session's first.

    Text read in one session can steer a request filed in another: the agent picks the name.
    """
    cursor = await conn.execute(
        "SELECT session_id = %(session)s AS same_session, flags FROM gateway.sessions "
        "WHERE user_name = %(user)s AND flags <> '[]' "
        "AND (session_id = %(session)s OR flagged_at > now() - interval '1 day') "
        "ORDER BY session_id = %(session)s DESC, flagged_at DESC LIMIT 20",
        {"user": user, "session": session},
    )
    return [
        {**flag, "same_session": row["same_session"]}
        for row in await cursor.fetchall()
        for flag in row["flags"]
    ]
