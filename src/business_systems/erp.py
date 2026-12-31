"""Demo ERP on PostgreSQL: products, stock and orders."""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypedDict, cast

from pydantic import Field

from .common import READ, WRITE, Store, ToolError, make_server, run

store = Store("erp_app")
server = make_server("erp", store)

OrderId = Annotated[
    str, Field(pattern=r"^SO-\d{4}$", description="Order number: SO- and four digits")
]
Sku = Annotated[
    str,
    Field(
        pattern=r"^[A-Z]{3}-\d{3}$", description="Product code: three letters, a dash, three digits"
    ),
]
OrderStatus = Literal["open", "confirmed", "shipped", "cancelled"]


class Product(TypedDict):
    sku: str
    name: str
    price: float
    unit_cost: float
    stock: int
    reorder_level: int
    supplier_note: str | None


class Products(TypedDict):
    """Declared, so that the gateway can check the names of the fields it has to remove."""

    products: list[Product]


@server.tool(annotations=READ)
async def erp_search_products(
    text: Annotated[str, Field(description="Part of a product name or code")] = "",
    below_reorder_level: bool = False,
) -> Products:
    """Products with price, stock and reorder level."""
    rows = await store.read(
        "SELECT sku, name, price, unit_cost, stock, reorder_level, supplier_note "
        "FROM erp.products WHERE (%(text)s = '' OR sku || ' ' || name ILIKE %(like)s) "
        "AND (NOT %(low)s OR stock < reorder_level) ORDER BY sku",
        {"text": text, "like": f"%{text}%", "low": below_reorder_level},
    )
    return {"products": [cast(Product, row) for row in rows]}


@server.tool(annotations=READ)
async def erp_list_orders(
    status: OrderStatus | None = None,
    customer: Annotated[str, Field(description="Part of the customer name")] = "",
) -> dict[str, Any]:
    """Orders, newest first."""
    rows = await store.read(
        "SELECT id, customer, status, ordered_on FROM erp.orders "
        "WHERE (%(status)s::text IS NULL OR status = %(status)s) "
        "AND (%(text)s = '' OR customer ILIKE %(like)s) ORDER BY ordered_on DESC, id DESC LIMIT 30",
        {"status": status, "text": customer, "like": f"%{customer}%"},
    )
    return {"orders": rows}


@server.tool(annotations=READ)
async def erp_get_order(order_id: OrderId) -> dict[str, Any]:
    """One order with its lines and the current stock of each product."""
    orders = await store.read("SELECT * FROM erp.orders WHERE id = %s", (order_id,))
    if not orders:
        raise ToolError(f"no order {order_id}")
    lines = await store.read(
        "SELECT l.sku, p.name, l.quantity, p.stock AS in_stock, "
        "p.stock >= l.quantity AS enough_stock "
        "FROM erp.order_lines l JOIN erp.products p USING (sku) "
        "WHERE l.order_id = %s ORDER BY l.sku",
        (order_id,),
    )
    return {**orders[0], "lines": lines}


@server.tool(annotations=WRITE)
async def erp_update_order_status(order_id: OrderId, status: OrderStatus) -> dict[str, Any]:
    """Change the status of an order."""
    async with store.write() as conn:
        cursor = await conn.execute(
            "UPDATE erp.orders SET status = %s WHERE id = %s RETURNING id", (status, order_id)
        )
        if await cursor.fetchone() is None:
            raise ToolError(f"no order {order_id}")
    return {"order_id": order_id, "status": status}


@server.tool(annotations=WRITE)
async def erp_adjust_stock(
    sku: Sku,
    change: Annotated[int, Field(description="Units to add, or to remove if negative")],
    reason: Annotated[str, Field(min_length=3, max_length=300)],
) -> dict[str, Any]:
    """Correct the stock level of a product."""
    async with store.write() as conn:
        cursor = await conn.execute(
            "UPDATE erp.products SET stock = stock + %s WHERE sku = %s AND stock + %s >= 0 "
            "RETURNING stock",
            (change, sku, change),
        )
        row = await cursor.fetchone()
    if row is None:
        raise ToolError(f"no product {sku}, or the stock would fall below zero")
    return {"sku": sku, "stock": row["stock"]}


if __name__ == "__main__":
    run(server)
