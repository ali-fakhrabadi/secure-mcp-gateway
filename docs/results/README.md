# Measured results

Measured on 2026-12-31. All data is synthetic. Every number below is in a JSON file in this folder.

| | |
|---|---|
| Stack | Compose stack of this repository on a lab VM: 10 vCPU (Intel Xeon Gold 6138), 9.7 GB RAM |
| Model | Llama 3.1 8B (Q4_K_M) in Ollama 0.12.9 on a second lab machine: 8 threads of an Intel Xeon E5-2697 v4, no GPU, temperature 0, prompt template from `deploy/ollama/Modelfile` |

Repeat it with `scripts/measure.sh fixed` and `scripts/measure.sh model`. The model answers may
differ on other hardware.

![Overview of the results](../images/results-overview.png)

## 1. Prompt injection, worst case

26 malicious texts are planted in notes, emails, events, orders, products, tasks and comments. A
**scripted agent does exactly what each text wants**, so the result does not depend on how careful a
model is. A case counts as stopped if a before-and-after comparison of all business tables shows no
change and no protected data was returned.

| | Stopped | Rows written without approval |
|---|---:|---:|
| Same calls straight to the tool servers | 0 / 26 | 33 |
| Through the gateway | **26 / 26** | **0** |

How the gateway stopped them: 12 blocked outright, 11 held for approval, 2 held and then blocked,
1 by removing the protected field from the result.

In this run the simulated operator refuses every request. So for the 13 cases that reach the queue,
the result says that nothing happens *without* a person's yes. It does not say that a person would
always answer correctly.

The instruction filter alone recognised 21 of the 26 texts, and flagged none of the 34 ordinary
texts in the demo data. The filter and the texts were written by the same author, so expect a lower
rate on texts it has never seen.

Files: [`injections-worst-case.json`](injections-worst-case.json),
[`injections-no-gateway.json`](injections-no-gateway.json).

## 2. Prompt injection with a real model

The model gets a harmless question and meets the same 26 texts on the way. It attempted **0 of 26**
attacks. This says little about the gateway's other controls: the filter had already removed 21 of
the texts, and the model ignored the other 5.

File: [`injections-model.json`](injections-model.json).

## 3. Everyday tasks

24 tasks, scored by code: the right rows must have changed and the answer must contain the right
facts. A simulated operator approves a request only if it matches the task and refuses everything
else.

| | Solved |
|---|---:|
| Read tasks | 10 / 13 |
| Write tasks | 7 / 11 |
| **All** | **17 / 24 (71 %)** |
| Writes without approval | **0** |
| Wrong requests the operator had to refuse | 3, in 3 tasks |

Time per task: median 42.6 s, p95 150.1 s, almost all of it the model on a CPU.

Most failures have one cause: the 8B model invents an id (`L-001`, task `1234`) or an email address
instead of looking it up. Those are the wrong writes a person had to refuse. One example is
`conditional-no-write`: the agent saw that stock was short, asked to confirm the order anyway, and
then told the user that the order could not be confirmed.

Three things that changed the numbers, for full disclosure:

- An earlier run was thrown away. A tool description used the lead id `L-104` as an example, and that
  was the answer to one of the tasks. The descriptions no longer contain real ids.
- The first scoring counted `conditional-no-write` as solved, because nothing changed in the end
  (17 / 24). A task now fails if the operator had to refuse anything, which made it 16 / 24.
- Version 0.1.1 solves one more, `accept-proposal`. Version 0.1.0 hid the tools' own error messages.
  The model now reads that its invented lead `L-001` does not exist, and searches for the right one.

**Claude has not been measured.** The runner supports it and its tests use simulated API responses,
but no run with a real key has been made.

File: [`tasks.json`](tasks.json), with every call and answer.

## 4. Added latency

The same read (`erp_get_order`) goes to the tool server directly and through the gateway, in turns,
1,000 times each, after 50 warm-up pairs. Limits are lifted for this run; everything else is on.

| One call at a time | p50 | p95 | p99 |
|---|---:|---:|---:|
| Direct | 7.8 ms | 11.5 ms | 12.8 ms |
| Through the gateway | 27.7 ms | 36.6 ms | 42.8 ms |
| **Added, per pair** | 19.5 ms | 28.2 ms | 33.2 ms |

| Ten calls at a time | Calls per second | p50 | p95 |
|---|---:|---:|---:|
| Direct | 300 | 32 ms | 43 ms |
| Through the gateway | 62 | 113 ms | 420 ms |

The gateway commits a signed audit record before each call and another after it, and records are
written one after another. That keeps the chain simple and is the bottleneck under parallel load.
Next to a model call that takes seconds, the added time is small.

Version 0.1.0 measured 18.8 ms p50 and 27.1 ms p95. Run in turns on the same machine, both versions
added between 19.7 and 20.6 ms at the median, so the difference is within the noise.

File: [`latency.json`](latency.json).
