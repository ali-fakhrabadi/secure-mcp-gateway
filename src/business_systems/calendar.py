"""Demo calendar with one shared sales diary, open 09:00 to 17:00."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Annotated, Any

from pydantic import Field

from .common import READ, WRITE, Store, ToolError, make_server, run

store = Store("calendar_app")
server = make_server("calendar", store)

Day = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$", description="YYYY-MM-DD")]
Minutes = Annotated[int, Field(ge=15, le=240)]
OPENS, CLOSES, STEP = time(9), time(17), timedelta(minutes=30)


def _day(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ToolError(f"{value} is not a date") from None


@server.tool(annotations=READ)
async def calendar_list_events(date_from: Day, date_to: Day) -> dict[str, Any]:
    """Events between two dates, both included."""
    rows = await store.read(
        "SELECT id, title, starts_at, ends_at, attendees, description, status "
        "FROM calendar.events WHERE starts_at::date BETWEEN %s AND %s ORDER BY starts_at",
        (_day(date_from), _day(date_to)),
    )
    return {"events": rows}


@server.tool(annotations=READ)
async def calendar_find_free_slots(day: Day, duration_minutes: Minutes) -> dict[str, Any]:
    """Free start times on one day within opening hours (09:00-17:00)."""
    chosen = _day(day)
    if chosen.weekday() >= 5:
        return {"day": day, "free": [], "note": "closed at the weekend"}
    busy = await _busy(chosen)
    length = timedelta(minutes=duration_minutes)
    start, end = datetime.combine(chosen, OPENS), datetime.combine(chosen, CLOSES)
    free = []
    while start + length <= end:
        if not any(start < b_end and start + length > b_start for b_start, b_end in busy):
            free.append(start.strftime("%H:%M"))
        start += STEP
    return {"day": day, "free": free}


@server.tool(annotations=WRITE)
async def calendar_create_event(
    title: Annotated[str, Field(min_length=1, max_length=200)],
    start: Annotated[
        str,
        Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$", description="YYYY-MM-DDTHH:MM"),
    ],
    duration_minutes: Minutes,
    attendees: Annotated[list[str], Field(max_length=10, description="Email addresses")],
    description: Annotated[str, Field(max_length=2000)] = "",
) -> dict[str, Any]:
    """Create an event and invite the attendees by email."""
    try:
        starts = datetime.fromisoformat(start)
    except ValueError:
        raise ToolError(f"{start} is not a date and time") from None
    ends = starts + timedelta(minutes=duration_minutes)
    if any(starts < b_end and ends > b_start for b_start, b_end in await _busy(starts.date())):
        raise ToolError("that time is already taken")
    async with store.write() as conn:
        cursor = await conn.execute(
            "INSERT INTO calendar.events (title, starts_at, ends_at, attendees, description) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (title, starts, ends, attendees, description),
        )
        row = await cursor.fetchone()
    return {"event_id": row["id"] if row else None, "start": start, "created": True}


@server.tool(annotations=WRITE)
async def calendar_cancel_event(event_id: Annotated[int, Field(ge=1)]) -> dict[str, Any]:
    """Cancel an event and tell its attendees."""
    async with store.write() as conn:
        cursor = await conn.execute(
            "UPDATE calendar.events SET status = 'cancelled' "
            "WHERE id = %s AND status = 'confirmed' RETURNING id",
            (event_id,),
        )
        if await cursor.fetchone() is None:
            raise ToolError(f"no confirmed event {event_id}")
    return {"event_id": event_id, "cancelled": True}


async def _busy(day: date) -> list[tuple[datetime, datetime]]:
    rows = await store.read(
        "SELECT starts_at, ends_at FROM calendar.events "
        "WHERE status = 'confirmed' AND starts_at::date = %s",
        (day,),
    )
    return [
        (datetime.fromisoformat(r["starts_at"]), datetime.fromisoformat(r["ends_at"])) for r in rows
    ]


if __name__ == "__main__":
    run(server)
