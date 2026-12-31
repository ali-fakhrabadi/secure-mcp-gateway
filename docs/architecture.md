# Architecture

## Parts

| Part | Can | Cannot |
|---|---|---|
| Agent | call the tools its role names, through the gateway | reach a tool server or the database |
| Gateway | read, file a write request, run an approved request | approve anything, change or delete a record |
| Console / `gatewayctl` | record a decision | reach a tool server, file or run a request |
| Tool servers (CRM, calendar, ERP, tasks) | use their own database schema | see another system's tables or the gateway's |

The limits in the last column are database grants, triggers and Docker networks. They hold even if
the Python code of one part is wrong. `tests/integration/test_database_rules.py` checks them.

## One call

1. **Who.** Each agent has its own bearer token. The user name comes from the token, never from the
   request.
2. **Rate limit and budgets.** Calls per minute per user; calls, writes and returned characters per
   session; sessions per day. The counters are in PostgreSQL, so a restart does not reset them.
3. **Permission.** The role must name the tool, and the tool's live definition must match
   `tools.lock.json`.
4. **Arguments.** A closed JSON Schema (unknown arguments are refused), no hidden characters, no
   credentials, then the policy's own rules, for example allowed recipient domains.
5. **Decision record.** The decision goes into the audit log and is committed. If that fails,
   nothing else happens.
6. **Read:** the tool runs in a read-only transaction. Fields the role may not see are removed, and
   text that looks like instructions to the agent is replaced with a notice.
   **Write:** a request is filed and the call waits up to 20 s for a decision. Without one it
   returns `pending_approval`, and the agent can ask later with `gateway_approval_status`.

## Approvals

A decision is stored for one request id and the hash of its exact arguments. The database refuses a
decision or an execution that is late, does not match, or comes twice. The execution row is written
before the tool runs, so a crash in between leaves a request marked as started. It is not repeated,
because a second email is worse than a visible open question.

## Audit log

Each record is signed: `HMAC-SHA256(key, previous hash + sequence number + record)`. Changing,
removing or reordering a record breaks the chain. Cutting records off the end does not, so
`gatewayctl audit verify --head <hash>` compares the chain with a head hash you stored elsewhere.
Results are logged as hash and size, not as content, to keep customer data out of the log.

## Pinned tool definitions

An MCP server can change a tool's description after you reviewed it, and the model reads that
description as guidance. The gateway serves the reviewed text from `tools.lock.json` and compares
it with the live servers every 60 s. A changed tool is switched off until someone reviews it and
runs `gatewayctl tools lock`. A tool counts as a write unless it is pinned as read-only.
