"""Append-only audit log.

Every record is signed with HMAC-SHA256 over the previous record's signature and its own text.
The database refuses updates and deletes; if someone with owner rights gets around that, the
chain no longer verifies, because the key is not in the database.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import AsyncGenerator
from contextlib import aclosing
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .db import Conn, Row
from .jsonutil import canonical, storable
from .secrets import scrub

GENESIS = "0" * 64
_LOCK = 7_346_001


class AuditLog:
    def __init__(self, key: str) -> None:
        self._key = key.encode("utf-8")

    def sign(self, prev_hash: str, seq: int, record: str) -> str:
        message = f"{prev_hash}\n{seq}\n{record}".encode()
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    async def append(self, conn: Conn, event: str, **fields: Any) -> int:
        """Add one record inside the caller's transaction."""
        body = {k: v for k, v in fields.items() if v is not None}
        at = datetime.now(UTC).isoformat(timespec="milliseconds")
        record = canonical(scrub(storable({"event": event, "at": at, **body})))
        # One writer at a time, so sequence numbers have no gaps and the chain has no forks.
        await conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK,))
        cursor = await conn.execute(
            "SELECT seq, hash FROM gateway.audit_log ORDER BY seq DESC LIMIT 1"
        )
        last = await cursor.fetchone()
        seq = last["seq"] + 1 if last else 1
        prev = last["hash"] if last else GENESIS
        await conn.execute(
            "INSERT INTO gateway.audit_log (seq, record, prev_hash, hash) VALUES (%s, %s, %s, %s)",
            (seq, record, prev, self.sign(prev, seq, record)),
        )
        return seq


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    records: int
    head: str
    problem: str = ""


async def _rows(conn: Conn, first: int) -> AsyncGenerator[Row]:
    async with conn.transaction(), conn.cursor(name="audit_verify") as cursor:
        await cursor.execute(
            "SELECT seq, record, prev_hash, hash FROM gateway.audit_log WHERE seq >= %s "
            "ORDER BY seq",
            (first,),
        )
        async for row in cursor:
            yield row


async def verify_chain(conn: Conn, log: AuditLog, *, expected_head: str = "") -> ChainReport:
    """Recompute the whole chain.

    Records cut off the end leave a shorter but valid chain. To detect that, keep the head hash
    somewhere else and pass it as `expected_head`: it must still appear in the chain.
    """
    return await _walk(conn, log, first=1, expected_head=expected_head)


async def verify_tail(
    conn: Conn, log: AuditLog, checked: ChainReport, *, again: int = 200
) -> ChainReport:
    """Check the last `again` records of an earlier good report and everything after them.

    A change further back is only found by `verify_chain`.
    """
    if not checked.records:
        return await verify_chain(conn, log)
    first = max(1, checked.records - again + 1)
    return await _walk(conn, log, first=first, expected_head=checked.head)


async def _walk(conn: Conn, log: AuditLog, *, first: int, expected_head: str) -> ChainReport:
    prev, count, head_seen = GENESIS, first - 1, not expected_head
    # Closed explicitly, because a broken chain leaves the loop early.
    async with aclosing(_rows(conn, first)) as rows:
        async for row in rows:
            count += 1
            if count == first > 1:
                # Its signature covers this value, so it cannot have been changed either.
                prev = row["prev_hash"]
            if row["seq"] != count:
                return ChainReport(False, count, prev, f"record {count} is missing")
            if row["prev_hash"] != prev:
                return ChainReport(
                    False, count, prev, f"record {count} does not follow the previous"
                )
            if not hmac.compare_digest(row["hash"], log.sign(prev, count, row["record"])):
                return ChainReport(False, count, prev, f"record {count} was changed")
            prev = row["hash"]
            head_seen = head_seen or prev == expected_head
    if not head_seen:
        return ChainReport(False, count, prev, "the expected head is not in the chain")
    return ChainReport(True, count, prev)
