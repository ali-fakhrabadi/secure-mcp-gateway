# Changelog

## 0.1.1

Fixes from a line-by-line review of 0.1.0. Run `gatewayctl migrate` before starting this version
(Compose does it by itself), and `gatewayctl tools lock` for your own tool servers.

**Would have mattered in use**

- A misspelt argument or field name in `policy.yaml` is refused. It used to be accepted, and the
  limit never applied.
- The instruction filter no longer removes the tools' own error messages. The local model solves one
  more of the 24 tasks because of it.
- A write without an answer from the business system is reported as `unknown` instead of `failed`,
  is not filed again, and is settled by an operator in the console or with
  `gatewayctl approvals resolve`. This includes requests that were running when the gateway stopped.
- Budgets also count per agent and day, so a new session name does not reset them. Warnings about
  suspicious text follow the agent into its next sessions.

**Gateway**

- A refused action cannot be filed again in the same session. In another session the operator sees
  that it was refused before.
- Calls over the rate limit are counted in one audit record a minute instead of one each. Listing
  the tools costs a call and is recorded.
- Arguments with NUL characters, NaN, infinity or extreme nesting are refused and recorded.
- Results of writes are cleaned like results of reads, and credentials in results are masked.
- Dead database connections are replaced. `/healthz` answers 503 without a database, and a call
  gives up after 5 s instead of 30 s.
- A tool server that is down loses its tools until it can be checked, and the others are checked
  all the same.
- Approved writes run up to four at a time, in order within one session.
- Ordinary words after "bearer" are not masked any more.
- A call costs one call of the budget, also for agents that did not list the tools first.

**Console and command line**

- Signing out ends the session on the server. An operator's name may contain a dot.
- Wrong tokens cannot lock out an operator with the right one. Operator tokens need 24 characters.
- Sign-ins, failed sign-ins and refused decisions are in the audit log.
- The audit page checks the whole chain once an hour, and its end on every visit.
- `gatewayctl approvals approve` asks first, or takes the hash of the arguments with `--hash`.

**Compose**

- The agents' network has no way out. PostgreSQL runs read-only and with fewer rights.

## 0.1.0

First version: gateway with allow-list policy, human approval for every write, signed audit log,
limits, argument checks and pinned tool definitions; four mock business systems; operator console
and command line; agent runner for Claude and Ollama; task set, prompt-injection suite and latency
benchmark.
