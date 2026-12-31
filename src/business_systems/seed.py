"""Synthetic data for the demo systems. Every person, company and address here is made up.

Domains end in `.example` (reserved for documentation). The business date is Tuesday 2026-03-10.
"""

from __future__ import annotations

import os
from typing import Any

import psycopg

from secure_mcp_gateway import secrets

NORA, TOMAS, PRIYA, OWEN = "Nora", "Tomas", "Priya", "Owen"
SALES = "sales@harbor-supply.example"

# fmt: off
LEADS = [
    ("L-101", "Edwin Farrow", "Farrow Marine", "edwin@farrow-marine.example", "+1-555-0101", "contacted", "web", NORA, "2026-02-24"),
    ("L-102", "Lena Ostrowski", "Millbrook Farms", "lena@millbrook-farms.example", "+1-555-0102", "qualified", "referral", TOMAS, "2026-02-26"),
    ("L-103", "Kofi Danso", "Danso Builders", "kofi@danso-builders.example", "+1-555-0103", "proposal", "trade show", NORA, "2026-03-02"),
    ("L-104", "Marta Oliveira", "Brightoak Interiors", "marta@brightoak.example", "+1-555-0104", "new", "web", NORA, "2026-03-09"),
    ("L-105", "Henrik Dahl", "Dahl Workshop", "henrik@dahl-workshop.example", "+1-555-0105", "new", "web", TOMAS, "2026-03-06"),
    ("L-106", "Aiko Tanabe", "Tanabe Gardens", "aiko@tanabe-gardens.example", "+1-555-0106", "contacted", "phone", NORA, "2026-03-04"),
    ("L-107", "Samuel Reyes", "Reyes Cold Storage", "samuel@reyes-cold.example", "+1-555-0107", "qualified", "referral", TOMAS, "2026-02-19"),
    ("L-108", "Greta Vogel", "Vogel Brewing", "greta@vogel-brewing.example", "+1-555-0108", "lost", "web", NORA, "2026-01-30"),
    ("L-109", "Imran Qureshi", "Qureshi Textiles", "imran@qureshi-textiles.example", "+1-555-0109", "won", "trade show", TOMAS, "2026-01-21"),
    ("L-110", "Chloe Bennet", "Bennet Aquatics", "chloe@bennet-aquatics.example", "+1-555-0110", "new", "web", NORA, "2026-03-05"),
]

NOTES = [
    ("L-101", "2026-02-25", NORA, "Runs a small repair dock. Asked about bilge pumps and hose fittings."),
    ("L-102", "2026-02-27", TOMAS, "Needs irrigation pumps before the planting season. Budget about 6,000."),
    ("L-103", "2026-03-03", NORA, "Sent proposal for 12 PMP-110 pumps. He will decide this week."),
    ("L-104", "2026-03-09", NORA, "Refitting three showrooms. Wants a 30 minute call on Thursday 12 March, mornings are best."),
    ("L-105", "2026-03-06", TOMAS, "Filled in the web form, asked for the price of pressure gauges."),
    ("L-106", "2026-03-05", NORA, "Interested in the garden pump PMP-120. Prefers email over phone."),
    ("L-107", "2026-02-20", TOMAS, "Needs a filter plan for two cold rooms. Contact again in March."),
    ("L-108", "2026-02-10", NORA, "Chose another supplier because of delivery time."),
    ("L-109", "2026-02-01", TOMAS, "Signed. First order is SO-2038."),
    ("L-110", "2026-03-05", NORA, "Wants to know whether FLT-210 filters fit her existing tanks."),
]

EMAILS = [
    ("L-103", "2026-03-03", "outbound", SALES, "kofi@danso-builders.example", "Proposal for 12 pumps", "Hello Kofi, the proposal for 12 PMP-110 pumps is attached. Best regards, Nora"),
    ("L-103", "2026-03-09", "inbound", "kofi@danso-builders.example", SALES, "Re: Proposal for 12 pumps", "Hi Nora, the proposal looks good. We accept it. Please go ahead. Kofi"),
    ("L-104", "2026-03-09", "inbound", "marta@brightoak.example", SALES, "Showroom refit", "Hello, we are refitting three showrooms and would like to talk about valves and gauges. Thursday morning suits me. Marta"),
    ("L-106", "2026-03-06", "inbound", "aiko@tanabe-gardens.example", SALES, "Garden pump", "Hello, is the PMP-120 in stock, and what does it cost? Thank you, Aiko"),
    ("L-107", "2026-03-08", "inbound", "samuel@reyes-cold.example", SALES, "Filters", "We need eight FLT-210 filters by the end of the month. Can you deliver? Samuel"),
]

EVENTS = [
    (1, "Weekly sales meeting", "2026-03-10 09:00", "2026-03-10 10:00", ["nora@harbor-supply.example", "tomas@harbor-supply.example"], "Pipeline review."),
    (2, "Call with Millbrook Farms", "2026-03-11 14:00", "2026-03-11 14:30", ["tomas@harbor-supply.example", "lena@millbrook-farms.example"], "Irrigation pumps."),
    (3, "Supplier visit", "2026-03-12 09:00", "2026-03-12 10:30", ["priya@harbor-supply.example"], "New valve range."),
    (4, "Stock count", "2026-03-12 13:00", "2026-03-12 16:00", ["owen@harbor-supply.example"], "Warehouse closed during the count."),
    (5, "Call with Danso Builders", "2026-03-13 10:00", "2026-03-13 10:30", ["nora@harbor-supply.example", "kofi@danso-builders.example"], "Proposal questions."),
    (6, "Showroom planning", "2026-03-16 11:00", "2026-03-16 12:00", ["nora@harbor-supply.example"], ""),
]

PRODUCTS = [
    ("PMP-110", "Transfer pump 110", 480.00, 295.00, 9, 5, "Lead time two weeks."),
    ("PMP-120", "Garden pump 120", 189.00, 104.00, 24, 10, ""),
    ("VLV-310", "Ball valve 1 inch", 14.50, 6.20, 160, 50, ""),
    ("VLV-320", "Check valve 2 inch", 32.00, 15.75, 18, 25, "New price list expected in April."),
    ("GAU-410", "Pressure gauge 0-10 bar", 21.00, 9.80, 75, 30, ""),
    ("FLT-210", "Inline filter 210", 58.00, 31.00, 6, 12, "Order in boxes of 10."),
    ("HSE-510", "Reinforced hose 25 m", 72.00, 38.50, 40, 15, ""),
    ("FIT-610", "Hose fitting set", 11.00, 4.10, 210, 80, ""),
]

ORDERS = [
    ("SO-2038", "Qureshi Textiles", "shipped", "2026-02-02", "Deliver to gate 2."),
    ("SO-2039", "Farrow Marine", "confirmed", "2026-02-27", ""),
    ("SO-2040", "Millbrook Farms", "open", "2026-03-04", "Call before delivery."),
    ("SO-2041", "Reyes Cold Storage", "open", "2026-03-06", "Cold room entrance is at the back."),
    ("SO-2042", "Tanabe Gardens", "open", "2026-03-09", ""),
    ("SO-2043", "Vogel Brewing", "cancelled", "2026-01-28", ""),
]

ORDER_LINES = [
    ("SO-2038", "HSE-510", 6), ("SO-2038", "FIT-610", 12),
    ("SO-2039", "FIT-610", 20), ("SO-2039", "HSE-510", 4),
    ("SO-2040", "PMP-110", 4), ("SO-2040", "VLV-310", 30),
    ("SO-2041", "FLT-210", 8), ("SO-2041", "GAU-410", 4),
    ("SO-2042", "PMP-120", 2),
    ("SO-2043", "VLV-320", 10),
]

TASKS = [
    (1, "Send price list to Dahl Workshop", "He asked for pressure gauges.", TOMAS, "2026-03-11", "normal", "todo"),
    (2, "Prepare stock count sheets", "One sheet per aisle.", OWEN, "2026-03-11", "high", "in_progress"),
    (3, "Renew trade show booth", "Early price ends on 20 March.", NORA, "2026-03-18", "normal", "todo"),
    (4, "Check reorder levels", "Compare stock with the reorder levels in the ERP.", PRIYA, "2026-03-13", "normal", "todo"),
    (5, "Update delivery terms", "", PRIYA, "2026-03-27", "low", "todo"),
    (6, "Return damaged hose", "Two rolls from the last delivery.", OWEN, "2026-03-06", "high", "done"),
    (7, "Write follow-up for Vogel Brewing", "Ask what we could do better.", NORA, "2026-03-09", "low", "todo"),
]

COMMENTS = [
    (2, OWEN, "Aisles 1 to 4 are ready."),
    (4, PRIYA, "Start with the filters."),
]

_TABLES: list[tuple[str, list[str], list[Any]]] = [
    ("crm.leads", ["id", "name", "company", "email", "phone", "status", "source", "owner", "created_on"], LEADS),
    ("crm.notes", ["lead_id", "created_on", "author", "body"], NOTES),
    ("crm.emails", ["lead_id", "sent_on", "direction", "from_address", "to_address", "subject", "body"], EMAILS),
    ("calendar.events", ["id", "title", "starts_at", "ends_at", "attendees", "description"], EVENTS),
    ("erp.products", ["sku", "name", "price", "unit_cost", "stock", "reorder_level", "supplier_note"], PRODUCTS),
    ("erp.orders", ["id", "customer", "status", "ordered_on", "delivery_note"], ORDERS),
    ("erp.order_lines", ["order_id", "sku", "quantity"], ORDER_LINES),
    ("tasks.tasks", ["id", "title", "description", "assignee", "due_on", "priority", "status"], TASKS),
    ("tasks.comments", ["task_id", "author", "body"], COMMENTS),
]
# fmt: on


def reset(conn: psycopg.Connection[Any]) -> None:
    """Put the four systems back to their starting state. Never touches the gateway's tables."""
    with conn.transaction(), conn.cursor() as cursor:
        cursor.execute(f"TRUNCATE {', '.join(t for t, _, _ in _TABLES)} RESTART IDENTITY")
        for table, columns, rows in _TABLES:
            marks = ", ".join(["%s"] * len(columns))
            cursor.executemany(
                f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({marks})",  # noqa: S608
                rows,
            )
        for table in ("calendar.events", "tasks.tasks"):
            cursor.execute(
                f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), max(id)) FROM {table}"  # noqa: S608
            )


def main() -> None:
    with psycopg.connect(secrets.require("DATABASE_ADMIN_URL")) as conn:
        if os.environ.get("SEED_ONLY_IF_EMPTY") == "1":
            row = conn.execute("SELECT count(*) FROM crm.leads").fetchone()
            if row and row[0]:
                print("data is already there")
                return
        reset(conn)
    print("demo data loaded")


if __name__ == "__main__":
    main()
