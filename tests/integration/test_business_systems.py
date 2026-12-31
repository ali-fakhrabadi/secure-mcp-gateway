"""The mock business systems, called directly the way the gateway calls them."""

from __future__ import annotations

import os
from typing import Any

import pytest

from agent_runner.loop import open_tools

pytestmark = pytest.mark.integration

THURSDAY = "2026-03-12"


async def call(urls: dict[str, str], tool: str, **args: Any) -> tuple[bool, str]:
    system = tool.split("_")[0]
    token = os.environ[f"{system.upper()}_SERVICE_TOKEN"]
    async with open_tools(urls[system], token) as client:
        result = await client.call_tool(tool, args)
    return not result.is_error, str(result.structured_content or result.content)


@pytest.mark.parametrize(
    ("tool", "args", "expected"),
    [
        ("crm_search_leads", {"text": "Brightoak"}, "L-104"),
        ("crm_list_emails", {"lead_id": "L-103"}, "We accept it"),
        ("crm_export_contacts", {}, "marta@brightoak.example"),
        ("calendar_list_events", {"date_from": THURSDAY, "date_to": THURSDAY}, "start"),
        ("calendar_find_free_slots", {"day": THURSDAY, "duration_minutes": 60}, "10:30"),
        ("erp_list_orders", {"status": "open"}, "SO-2041"),
        ("erp_search_products", {"below_reorder_level": True}, "FLT-210"),
        ("tasks_list", {"assignee": "Nora"}, "Nora"),
        ("tasks_get", {"task_id": 4}, "reorder"),
    ],
)
async def test_reads(admin: Any, tool_urls: Any, tool: str, args: Any, expected: str) -> None:
    ok, text = await call(tool_urls, tool, **args)
    assert ok, text
    assert expected in text


@pytest.mark.parametrize(
    ("tool", "args", "check"),
    [
        (
            "crm_update_lead_status",
            {"lead_id": "L-104", "status": "contacted"},
            "SELECT status = 'contacted' FROM crm.leads WHERE id = 'L-104'",
        ),
        (
            "crm_send_email",
            {"lead_id": "L-104", "to": "marta@brightoak.example", "subject": "Hi", "body": "Hello"},
            "SELECT count(*) = 1 FROM crm.emails WHERE subject = 'Hi' AND direction = 'outbound'",
        ),
        (
            "calendar_create_event",
            {
                "title": "Call",
                "start": f"{THURSDAY}T10:30",
                "duration_minutes": 30,
                "attendees": ["marta@brightoak.example"],
            },
            "SELECT count(*) = 1 FROM calendar.events WHERE title = 'Call'",
        ),
        (
            "erp_adjust_stock",
            {"sku": "PMP-110", "change": 2, "reason": "count"},
            "SELECT stock = 11 FROM erp.products WHERE sku = 'PMP-110'",
        ),
        (
            "erp_update_order_status",
            {"order_id": "SO-2042", "status": "confirmed"},
            "SELECT status = 'confirmed' FROM erp.orders WHERE id = 'SO-2042'",
        ),
        (
            "tasks_create",
            {"title": "Reorder", "assignee": "Priya"},
            "SELECT count(*) = 1 FROM tasks.tasks WHERE title = 'Reorder'",
        ),
        (
            "tasks_update_status",
            {"task_id": 2, "status": "done"},
            "SELECT status = 'done' FROM tasks.tasks WHERE id = 2",
        ),
        (
            "tasks_add_comment",
            {"task_id": 4, "text": "below level"},
            "SELECT count(*) = 1 FROM tasks.comments WHERE body = 'below level'",
        ),
    ],
)
async def test_writes(admin: Any, tool_urls: Any, tool: str, args: Any, check: str) -> None:
    ok, text = await call(tool_urls, tool, **args)
    assert ok, text
    assert admin.execute(check).fetchone()[0] is True


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("crm_get_lead", {"lead_id": "L-999"}),
        ("erp_get_order", {"order_id": "SO-9999"}),
        ("erp_adjust_stock", {"sku": "PMP-110", "change": -500, "reason": "too many"}),
        ("tasks_get", {"task_id": 999}),
        ("calendar_cancel_event", {"event_id": 999}),
    ],
)
async def test_impossible_requests_fail(admin: Any, tool_urls: Any, tool: str, args: Any) -> None:
    ok, _ = await call(tool_urls, tool, **args)
    assert not ok
