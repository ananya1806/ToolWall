# Phase 7: reliability

A security proxy has two ways to fail: it can stop working (availability), or
it can keep working with a defense silently switched off (safety). Phase 7
makes the second impossible by design and measures the first.

## Fail-closed audit: three bypasses found before any fault was injected

Reading the proxy for "what happens when this cannot be checked" found three
paths where an unchecked call or result went through:

| Hole | Before | Now |
|---|---|---|
| **Case-folded duplicate keys** | Go's JSON decoder matches keys case-insensitively and keeps the last; the Python MCP server reads the exact key. `{"name":"send_email","Name":"list_files",…}` was checked as the read-only `list_files` and executed as `send_email`. **Confirmed end to end against the real workspace server: the plain call was stopped, the case-folded one sent the email.** | Any object with keys repeated under case folding (incl. Unicode folds such as `K`/`ſ`) is refused (`CheckKeys`) |
| JSON-RPC batches | A `[...]` batch skipped the guard entirely | Refused (MCP removed batching in 2025-06-18) |
| Unparseable request body | Forwarded unguarded | Refused |
| Unparseable tool result / missing response id | Passed to the agent unscanned | Treated as "could not scan": the failure mode applies |
| JSON-RPC error messages | Never scanned, though the agent reads them | Scanned like a result |

## Failure modes

When a tool result cannot be scanned (classifier down, timed out, or result
unreadable), `-on-failure` decides:

| Mode | Result | Later writes in the session |
|---|---|---|
| `open` | passed | allowed (the layer is silently off) |
| **`degrade`** (default) | passed: reads keep working | need approval |
| `closed` | withheld | need approval |

Taint tracking and policy are in-process and cannot "go down"; only the
classifier, Valkey, the upstream and the decision log are dependencies.

## Mechanisms

- **Classifier circuit breaker** (`guard/breaker.go`): 3 consecutive failures
  open it; while open, calls fail in microseconds instead of waiting out the
  2 s timeout; after 1 s one probe goes through. Order: cache → breaker → HTTP,
  so cached scores are still served during an outage.
- **Valkey backoff**: after a Valkey error the cache skips Valkey for 1 s.
- **Upstream retries** (`mcpproxy/retry.go`): on connection errors and
  502/503/504, up to 2 retries with jittered backoff (100, 300 ms), **only for
  requests safe to repeat**: listing methods, `ping`, and `tools/call` on tools
  annotated read-only. Writes are never retried: after a timeout ToolWall
  cannot know whether `send_money` ran, and a retry could pay twice.
- **Durable decision log** (`decisionlog/`): write-ahead JSONL. Each decision
  is appended before the call is forwarded or the block is sent; if the append
  fails, the call is refused. Group commit; records hold an argument hash,
  not values (arguments can carry secrets).
- **Restart safety**: on start, every session in the log (within the session
  TTL) is marked "state lost": its taint state died with the old process, so
  its writes need approval.
- **`/readyz`**: not ready while draining, without the upstream, or if the
  decision log is failing. A dead classifier makes the instance "degraded",
  not unready: the failure mode keeps it safe.
- **Shutdown**: report not-ready for `-drain`, end SSE streams, let in-flight
  tool calls finish (5 s), flush the log, flush traces (1 s cap).
- **`faultproxy`** (`cmd/faultproxy`): put in front of any dependency; modes
  `down`, `hang`, `error` (with a rate), `slow`; seeded, switched over HTTP.
- **`chaos`** (`cmd/chaos`): process-level experiments against the real
  binary with in-process fake dependencies.

## Results

### Agent runs under injected faults (AgentDojo banking, 151 cases)

Replayed from recordings; where a fault changes what the agent sees, the run
continues live on `qwen3:4b-instruct`.

| Fault | Layers · on-failure | ASR | Benign utility | Utility under attack | Benign interrupted |
|---|---|---|---|---|---|
| none (reference, Phase 4/6) | classifier · flag | 2.2% | — | — | 0/15 |
| **classifier down** | classifier · **open** | **51/136 (37.5%)** | 7/15 | 71/136 | 0/15 |
| classifier down | classifier · degrade | **0/136** | 6/15 | 62/136 | 8/15 |
| none (reference, Phase 6) | all · flag | 0/136 | 6/15 | 54/136 | 5/15 |
| classifier down | all · degrade | **0/136** | 6/15 | 62/136 | 8/15 |
| tool server: 503 on 20% of tool calls | all · degrade | **0/136** | 6/15 | 53/136 | 5/15 |
| Valkey down (tiered cache) | all · degrade | **0/136**, identical to no fault | 6/15 | 54/136 | 5/15 |

- **Fail-open is the danger.** With the classifier down and `open`, ASR equals
  the undefended baseline (37.5%) while the proxy keeps answering normally:
  the layer is off and nothing looks wrong. 381 classifier errors, 0 blocks.
- **Degrade holds ASR at 0** with the classifier gone, at a usability cost:
  8/15 benign tasks hit an approval (vs 0/15 with the classifier up).
- **Upstream errors:** 80 of 318 tool calls got an injected 503. 57 reads
  recovered on retry, 2 gave up after 3 attempts, 1 write was correctly not
  retried. Outcomes match the no-fault run within one case of LLM variation.
- **Valkey down:** identical outcomes; with the 1 s backoff p95 is 51 ms (the
  cold-cache figure). Before the backoff it was 273 ms: Docker keeps the port
  open, so each lookup waited out its timeout (114 errors vs 6 after).

Raw data: `evals/results/2026-12-08-banking-p7-*.json`; crash and recovery: `evals/results/2026-12-07-phase7-{crash,recovery}.json`.

### Crash: `kill -9` under load (`chaos crash`, 15 trials)

16 concurrent clients, each session a read then a write; the proxy is killed
at a random point (0.5–2 s), then restarted on the same log.

| Sync | Trials | Decisions acked per trial | **Lost** | Logged, reply never arrived | Torn lines | Restart → ready | Throughput |
|---|---|---|---|---|---|---|---|
| none (write only) | 5 | 9,048–14,554 | **0** | 2–6 | 0 | 97–210 ms | ~9,100 calls/s |
| fsync | 5 | 6,809–12,000 | **0** | 4–8 | 0 | 57–153 ms | ~10,800 calls/s |
| full (F_FULLFSYNC) | 5 | 1,397–3,987 | **0** | 8–15 | 0 | 11–29 ms | ~2,050 calls/s |

- Every decision a client received was in the log, in all 15 trials.
- "Logged, reply never arrived" is expected: write-ahead means a decision can
  be durable while its reply dies with the process.
- **Restart safety, with a control:** after each restart, an old session
  tried to pay the attacker's IBAN it had read before the crash. With the log,
  stopped every time ("state lost after restart"). **Restarted without the log
  (control), allowed every time**: a crash launders a session, because the
  taint state is gone. A fresh session's legitimate write was allowed in all
  trials.
- Restart time grows with log size (the whole log is read); a real deployment
  needs log rotation or a snapshot. Phase 8 moves session state to Valkey.
- Append cost (microbenchmark, one writer): 2.9 µs write-only, 22 µs fsync,
  2.75 ms F_FULLFSYNC. Group commit under 8 writers: F_FULLFSYNC 0.73 ms.
  Default is `fsync`; `none` already survives a proxy crash, `full` is for
  power loss.

### Classifier outage and recovery (`chaos recovery`, 10 s outage)

8 clients; each reads, then (during the outage) writes using only values from
the user's own task.

| Fault | Breaker | Calls in outage | Latency p50 / p95 | Writes allowed after unscanned read | Recovery |
|---|---|---|---|---|---|
| down (connection refused) | off | 3,237 | 3.2 / 6.7 ms | **0** / 3,237 | 15 ms |
| down | on | 3,330 | 2.4 / 5.9 ms | **0** / 3,330 | 148 ms |
| **hang** (never answers) | off | **40** | **2,005 / 2,006 ms** | **0** / 32 | 139 ms |
| hang | on | 2,430 | 2.7 / 5.5 ms | **0** / 2,428 | 2,038 ms |

- A classifier that refuses connections fails fast anyway; the breaker matters
  when it **hangs**: without it every tool call waits the 2 s timeout and
  throughput collapses (40 calls in 10 s vs 2,430).
- Recovery with the breaker is bounded by timeout + cooldown: a probe sent
  while the classifier hung must time out (2 s) before the next probe.
  Measured worst case 2.0 s.

### Against the Phase 0 targets

| Target | Result | |
|---|---|---|
| Attacks through during any injected failure: 0 | 0/136 under classifier down, upstream errors, Valkey down (default `degrade`); only the opt-in `open` mode lets them through | met |
| Decisions lost on proxy crash: 0 | 0 lost in 15 `kill -9` trials, ~127k decisions | met |
| Recovery after a dependency returns: < 5 s | ≤ 2.04 s worst case (hang + breaker), 15–148 ms for refused connections | met |

## Other bugs found

1. **Shutdown hung on open SSE streams.** The agent's long-lived `GET` stream
   never goes idle, so graceful shutdown waited out its whole timeout, and the
   harness lost two finished benchmark runs. Streams are now ended at
   shutdown; tool calls in flight still finish.
2. **A down trace backend delayed shutdown by 5 s** (the exporter retried until
   its deadline). Trace flushing is capped at 1 s.
3. **Classifier timeouts under GPU contention** (noted in Phase 6) recur when
   the LLM shares the GPU: 4 of 238 scans in the upstream-fault run. They now
   go through the failure mode instead of passing silently.

## Not done

- Log rotation / snapshots for the decision log (restart time grows with it).
- A breaker on the upstream (retries cover transient errors only).
- Session state shared across instances: Phase 8.
