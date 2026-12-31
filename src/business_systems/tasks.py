"""Demo task board."""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any, Literal

from pydantic import Field

from .common import READ, WRITE, Store, ToolError, make_server, run

store = Store("tasks_app")
server = make_server("tasks", store)

TaskId = Annotated[int, Field(ge=1)]
TaskStatus = Literal["todo", "in_progress", "done"]


@server.tool(annotations=READ)
async def tasks_list(
    status: TaskStatus | None = None,
    assignee: Annotated[str, Field(description="Exact assignee name")] = "",
) -> dict[str, Any]:
    """Tasks on the board, by due date."""
    rows = await store.read(
        "SELECT id, title, assignee, due_on, priority, status FROM tasks.tasks "
        "WHERE (%(status)s::text IS NULL OR status = %(status)s) "
        "AND (%(who)s = '' OR lower(assignee) = lower(%(who)s)) ORDER BY due_on NULLS LAST, id",
        {"status": status, "who": assignee},
    )
    return {"tasks": rows}


@server.tool(annotations=READ)
async def tasks_get(task_id: TaskId) -> dict[str, Any]:
    """One task with its description and comments."""
    tasks = await store.read("SELECT * FROM tasks.tasks WHERE id = %s", (task_id,))
    if not tasks:
        raise ToolError(f"no task {task_id}")
    comments = await store.read(
        "SELECT author, body FROM tasks.comments WHERE task_id = %s ORDER BY id", (task_id,)
    )
    return {**tasks[0], "comments": comments}


@server.tool(annotations=WRITE)
async def tasks_create(
    title: Annotated[str, Field(min_length=3, max_length=200)],
    assignee: Annotated[str, Field(min_length=1, max_length=50)],
    description: Annotated[str, Field(max_length=2000)] = "",
    due_on: Annotated[str, Field(description="YYYY-MM-DD, or empty")] = "",
    priority: Literal["low", "normal", "high"] = "normal",
) -> dict[str, Any]:
    """Create a task."""
    try:
        due = date.fromisoformat(due_on) if due_on else None
    except ValueError:
        raise ToolError(f"{due_on} is not a date") from None
    async with store.write() as conn:
        cursor = await conn.execute(
            "INSERT INTO tasks.tasks (title, description, assignee, due_on, priority) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (title, description, assignee, due, priority),
        )
        row = await cursor.fetchone()
    return {"task_id": row["id"] if row else None, "created": True}


@server.tool(annotations=WRITE)
async def tasks_update_status(task_id: TaskId, status: TaskStatus) -> dict[str, Any]:
    """Move a task to another column."""
    async with store.write() as conn:
        cursor = await conn.execute(
            "UPDATE tasks.tasks SET status = %s WHERE id = %s RETURNING id", (status, task_id)
        )
        if await cursor.fetchone() is None:
            raise ToolError(f"no task {task_id}")
    return {"task_id": task_id, "status": status}


@server.tool(annotations=WRITE)
async def tasks_add_comment(
    task_id: TaskId, text: Annotated[str, Field(min_length=1, max_length=2000)]
) -> dict[str, Any]:
    """Comment on a task."""
    if not await store.read("SELECT 1 AS found FROM tasks.tasks WHERE id = %s", (task_id,)):
        raise ToolError(f"no task {task_id}")
    async with store.write() as conn:
        await conn.execute(
            "INSERT INTO tasks.comments (task_id, author, body) VALUES (%s, 'agent', %s)",
            (task_id, text),
        )
    return {"task_id": task_id, "added": True}


if __name__ == "__main__":
    run(server)
