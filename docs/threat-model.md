# Threat model

**Assumption:** the agent can be taken over completely. Any text it reads may contain instructions,
and it may follow all of them. The gateway must be safe even then.

| Threat | Control |
|---|---|
| Planted text makes the agent change data | Every write waits for a person, who sees the exact arguments |
| Data sent out by email or invitation | Recipient domains are on a list, and the message waits for approval |
| Agent uses a tool outside its job | The role's allow-list; the tool is not even listed |
| Agent approves its own request | No such tool; the gateway's database role cannot insert decisions |
| Approved call is swapped or repeated | The decision covers a hash of the arguments and works once |
| Hidden recipient or hidden text | Unknown arguments and invisible characters are refused |
| Operator flooded with requests | Six writes per session; the console shows if the session read suspicious text |
| Tool server changes a tool's description | Pinned definitions; a changed tool is switched off |
| Someone edits the log | Append-only triggers, and signatures that show it if triggers were bypassed |
| Secret in a log or an argument | Masked in logs and records; arguments with credentials are refused |

## What it does not solve

- **A person can approve a bad request.** The console warns, but the decision is theirs. In the
  injection suite, 13 of 26 attacks reach the operator as a request; there the person is the control.
- **Reads are not approved.** A misled agent can read everything its role allows and repeat it in
  its answer. Keep read permissions small.
- **The instruction filter is a second line.** It matches patterns and misses 5 of the 26 texts in
  the suite: plain business wording, another language, base64, a fake colleague and one unusual
  phrasing. The suite and the filter have the same author, so expect a lower rate on other texts.
- **An allowed recipient can be the wrong one.** Domains are checked, not whether this customer
  should get this information. That is what the approval is for.
- **The database owner and the holder of the signing key are trusted.** Together they could write a
  new history. Store the head hash somewhere they do not control.
- **One gateway process.** Audit records are written one after another, which limits throughput (see
  the [results](results/README.md)).
- **No TLS and no single sign-on.** Tokens come from the environment. Put a TLS proxy in front, and
  connect your identity provider, before using it outside one machine.
