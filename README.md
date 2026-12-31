# Secure MCP Gateway

[![CI](https://github.com/ali-fakhrabadi/secure-mcp-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/ali-fakhrabadi/secure-mcp-gateway/actions/workflows/ci.yml)

Lets an AI agent work in your CRM, calendar, ERP and task board without letting it do damage. The
gateway sits between the agent and the systems and speaks the Model Context Protocol (MCP) on both
sides. Reads the agent is allowed to do run at once. **Every write waits for a person.**

It assumes the worst: an agent that reads a poisoned note or email and does everything it says.

![An agent reads a poisoned note, is refused, and gets one meeting approved](docs/images/demo.gif)

*A recorded session on the demo data; a script plays the agent.*

## Results

Measured on 2026-12-31 on lab machines, CPU only. Method, hardware and raw files:
[docs/results](docs/results/README.md).

| | |
|---|---|
| Injection attacks stopped, agent obeys every planted text | **26 of 26** (without the gateway: 0 of 26) |
| Writes without approval, all runs | **0** (without the gateway: 33) |
| Everyday tasks solved by a local 8B model | **16 of 24**, with 7 wrong requests refused by the simulated operator |
| Time added per call | **19.5 ms** p50, **28.2 ms** p95 |
| Throughput with ten parallel calls | 62 calls per second in one gateway process |
| Tests | **221**, 93 % coverage, against a real PostgreSQL |

13 of the 26 attacks end as a request in the approval queue. There the last decision is a person's,
and the console warns them when the agent has read suspicious text. The other 13 never get that far.

## What it controls

| Control | How |
|---|---|
| Permissions | One [policy file](policy.yaml) names the tools of each role. Everything else does not exist for that agent. |
| Approval | A write is held with its exact arguments until an operator decides in the web console or on the command line. An approval works once and expires. If a system does not confirm a write, the request is marked `unknown` and is not repeated. |
| Separation of duties | The gateway cannot approve and the console cannot execute. PostgreSQL grants enforce it, not only Python. |
| Audit log | Every call: who, tool, arguments, decision, result hash. Append-only and signed as a chain, so changes show. No record, no action. |
| Limits | Calls per minute, and calls, writes and returned text per session and per day. The agent runner has its own model-token budget. |
| Arguments | Closed JSON Schema, no hidden characters, allowed email domains, value ranges. |
| Tool definitions | Reviewed and pinned. If a tool server changes a description, the tool is switched off. |
| Untrusted text | Text that looks like instructions is replaced before the agent sees it, and the operator is told. This is the second line of defence, not the first. |
| Secrets | Only from the environment, masked in logs, refused in arguments. |

## How it works

```mermaid
flowchart LR
  A["AI agent<br/>Claude or Ollama"] -- "MCP + agent token" --> G
  subgraph gateway [Gateway]
    G["1 rate limit and budget<br/>2 permission<br/>3 arguments<br/>4 audit record"]
  end
  G -- "read" --> T["Tool servers<br/>CRM, calendar, ERP, tasks"]
  G -- "write: file a request" --> DB[("PostgreSQL<br/>approvals, audit log")]
  O["Operator"] --> C["Console or CLI"]
  C -- "decision" --> DB
  DB -- "approved: run once" --> G
```

The agents' network reaches only the gateway; the demo agent is also on a second network, because it
needs its model. The tool servers and the database are on internal
networks, and each tool server has its own token and its own database role. More in
[docs/architecture.md](docs/architecture.md); what it does *not* protect against is in
[docs/threat-model.md](docs/threat-model.md).

## Try it

You need Docker with Compose, and Bash.

```bash
bash scripts/init-env.sh             # writes .env with random secrets
docker compose build
docker compose up -d --wait gateway console
```

Open the console at http://127.0.0.1:8081 and sign in with `OPERATOR_TOKEN` from `.env`. Then give
the agent a job and approve its request in the console:

```bash
docker compose run --rm agent "Add a note to lead L-105: he wants a quote for 10 gauges."
```

The agent needs a model, set in `.env`:

- **Local (default):** install [Ollama](https://ollama.com), then
  `ollama create llama3.1-agent -f deploy/ollama/Modelfile`. This is Llama 3.1 8B with a corrected
  prompt template: the stock one hides the tools after the first result, so the model cannot take a
  second step.
- **Claude:** set `AGENT_PROVIDER=claude` and `ANTHROPIC_API_KEY`. Tested with simulated API
  responses only; the results above are from the local model.

Any other MCP client works too: `http://127.0.0.1:8080/mcp` with `Authorization: Bearer <agent token>`.

Command line instead of the web console:

```bash
docker compose exec console gatewayctl approvals list
docker compose exec console gatewayctl approvals approve <id>   # shows the request and asks first
docker compose exec console gatewayctl audit verify
```

## Tests

```bash
scripts/measure.sh fixed   # 26 injection cases with an agent that obeys them all, and latency
scripts/measure.sh model   # the task set and the injection cases with your model
```

CI runs the linters, strict type checks and 221 tests against a real PostgreSQL, then builds
and scans the image, starts the stack and runs the injection suite. One unapproved write fails the
build. To run the tests yourself, install `requirements-dev.txt`, set `TEST_DATABASE_ADMIN_URL` to an
empty PostgreSQL database and run `pytest`.

## Use it with your own systems

1. Put an MCP server in front of your system. Mark its read-only tools with `readOnlyHint`; every
   other tool counts as a write.
2. Add the server, roles and users to `policy.yaml`.
3. Review the tool definitions and pin them with `gatewayctl tools lock`. If a tool declares its
   result (`outputSchema`), the names under `redact_fields` are checked too.

The business systems here are mock-ups with synthetic data. This is an independent reference
project, not client work.

MIT License.
