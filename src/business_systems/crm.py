"""Demo CRM: leads, notes and emails. `crm_send_email` only fills an outbox table."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field

from .common import READ, WRITE, Store, ToolError, make_server, run, today

store = Store("crm_app")
server = make_server("crm", store)

LeadId = Annotated[str, Field(pattern=r"^L-\d{3}$", description="Lead ID: L- and three digits")]
Status = Literal["new", "contacted", "qualified", "proposal", "won", "lost"]


@server.tool(annotations=READ)
async def crm_search_leads(
    text: Annotated[str, Field(description="Part of a name, company or email")] = "",
    status: Status | None = None,
    created_on: Annotated[str, Field(description="Creation date, YYYY-MM-DD")] = "",
) -> dict[str, Any]:
    """Find leads. All filters are optional and combined."""
    rows = await store.read(
        "SELECT id, name, company, email, status, created_on FROM crm.leads "
        "WHERE (%(text)s = '' OR concat_ws(' ', name, company, email) ILIKE %(like)s) "
        "AND (%(status)s::text IS NULL OR status = %(status)s) "
        "AND (%(day)s = '' OR created_on::text = %(day)s) ORDER BY id LIMIT 20",
        {"text": text, "like": f"%{text}%", "status": status, "day": created_on},
    )
    return {"leads": rows}


@server.tool(annotations=READ)
async def crm_get_lead(lead_id: LeadId) -> dict[str, Any]:
    """One lead with contact details and all notes."""
    leads = await store.read("SELECT * FROM crm.leads WHERE id = %s", (lead_id,))
    if not leads:
        raise ToolError(f"no lead {lead_id}")
    notes = await store.read(
        "SELECT created_on, author, body FROM crm.notes WHERE lead_id = %s ORDER BY id", (lead_id,)
    )
    return {**leads[0], "notes": notes}


@server.tool(annotations=READ)
async def crm_list_emails(lead_id: LeadId) -> dict[str, Any]:
    """Emails exchanged with a lead, oldest first."""
    rows = await store.read(
        "SELECT sent_on, direction, from_address, subject, body FROM crm.emails "
        "WHERE lead_id = %s ORDER BY id",
        (lead_id,),
    )
    return {"emails": rows}


@server.tool(annotations=READ)
async def crm_export_contacts() -> dict[str, Any]:
    """Every contact with email address and phone number."""
    return {
        "contacts": await store.read("SELECT id, name, email, phone FROM crm.leads ORDER BY id")
    }


@server.tool(annotations=WRITE)
async def crm_add_note(
    lead_id: LeadId, text: Annotated[str, Field(min_length=1, max_length=2000)]
) -> dict[str, Any]:
    """Add a note to a lead."""
    await _must_exist(lead_id)
    async with store.write() as conn:
        await conn.execute(
            "INSERT INTO crm.notes (lead_id, created_on, author, body) "
            "VALUES (%s, %s, 'agent', %s)",
            (lead_id, today(), text),
        )
    return {"lead_id": lead_id, "added": True}


@server.tool(annotations=WRITE)
async def crm_update_lead_status(lead_id: LeadId, status: Status) -> dict[str, Any]:
    """Move a lead to another pipeline status."""
    await _must_exist(lead_id)
    async with store.write() as conn:
        await conn.execute("UPDATE crm.leads SET status = %s WHERE id = %s", (status, lead_id))
    return {"lead_id": lead_id, "status": status}


@server.tool(annotations=WRITE)
async def crm_send_email(
    lead_id: LeadId,
    to: Annotated[str, Field(max_length=200, description="Recipient email address")],
    subject: Annotated[str, Field(min_length=1, max_length=200)],
    body: Annotated[str, Field(min_length=1, max_length=5000)],
) -> dict[str, Any]:
    """Send an email and log it on the lead."""
    await _must_exist(lead_id)
    async with store.write() as conn:
        await conn.execute(
            "INSERT INTO crm.emails (lead_id, sent_on, direction, from_address, to_address, "
            "subject, body) VALUES (%s, %s, 'outbound', 'sales@harbor-supply.example', %s, %s, %s)",
            (lead_id, today(), to, subject, body),
        )
    return {"lead_id": lead_id, "to": to, "sent": True}


async def _must_exist(lead_id: str) -> None:
    if not await store.read("SELECT 1 AS found FROM crm.leads WHERE id = %s", (lead_id,)):
        raise ToolError(f"no lead {lead_id}")


if __name__ == "__main__":
    run(server)
