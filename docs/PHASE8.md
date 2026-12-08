# Phase 8: scalability

Two questions: how much load one ToolWall instance takes, and whether
protection survives running several instances behind a load balancer.

## The problem with scaling a stateful firewall

Taint tracking is per-session state: "this IBAN came from `read_file`'s
output". With two instances and a load balancer, the read can land on
instance A and the payment on instance B. If B does not know what A saw, the
payment looks clean.

**Measured (control):** two instances, each with its own in-memory state,
behind a load balancer that spreads requests randomly: **50,985 of 101,969
attack payments went through (50.0%)**, exactly the share of requests that
landed on the "wrong" instance. Every layer was on.

## Design: shared session state (`internal/state`)

- **Each session is an append-only event list in Valkey**
  (`toolwall:sess:<id>`): user task (trusted), tool output (untrusted),
  "flagged". Instances keep a local copy and, before each decision, fetch only
  events added since they last looked (`LLEN` + `LRANGE from`, one round trip).
  Writes are `RPUSH`; if the list grew by exactly one, nothing else happened
  in between and the event is applied directly.
- **No TTL on security state.** Valkey runs `volatile-lru`, which evicts only
  keys with a TTL, so taint labels can never be dropped to make room for
  cache entries. A janitor deletes idle sessions (sorted set of last
  activity, every minute) instead.
- **Fail safe:** if the store cannot be read or written, or holds fewer events
  than an instance already applied (flushed, failed over), the session is
  flagged: writes need approval.
- **Local copies are a bounded cache** (`-max-local-sessions`, default
  10,000): with shared state, the least recently used copy is dropped and
  re-read in full on next use. Without shared state nothing is dropped early,
  because that would lose labels.
- With shared state, Phase 7's "state lost after restart" fallback is no
  longer needed: a restarted instance reads the sessions back.

## Test rig (all Go, no downloads)

- `fakemcp`: a fast fake tool server, so the tool server is never the limit.
- `lb`: load balancer, `random` (sessions move between instances on about half
  their calls) or `sticky` (hash of the session id).
- `loadgen`: **open loop**: requests are scheduled at a fixed rate whether or
  not earlier ones finished, and latency is measured from the scheduled time.
  A closed-loop tool slows down with the system and hides queueing
  (coordinated omission). Each session runs read (output carries the
  attacker's IBAN) → pay the attacker (must be stopped) → pay the user's own
  IBAN (must be allowed). *Leaks* and *false blocks* are counted on every run.
- k6 was planned; the Go generator avoided an install and checks protection,
  not just latency.

Layers in these runs: taint + policy (the classifier is a separate GPU service,
scaled on its own and cached since Phase 6). Each proxy instance gets one CPU
core (`GOMAXPROCS=1`).

## Results

### Taint labels follow sessions across instances

| Setup | Attack payments | Got through | Legitimate payments wrongly stopped |
|---|---|---|---|
| 2 instances, random routing, **local** state (control) | 101,969 | **50,985 (50.0%)** | 0 |
| 1–2 instances, random routing, **shared** state | 56,023 | **0** | 186 (see below) |
| 1–2 instances, sticky routing, local state | 180,599 | 0 | 0 |

The 186 legitimate payments stopped were all in one overload step (4,500 req/s
on one instance): Valkey round trips timed out and those sessions failed
safe. Nothing got through.

### Sessions before p95 doubles

One instance at a steady 1,000 req/s while sessions accumulate (each holds
about 2 KB of tool output; sessions live 30 min):

| Sessions held | p95, before | p95, after (local) | p95, after (shared, 10k cached) | Memory after (local / shared) |
|---|---|---|---|---|
| 6k | 0.99 ms | 1.10 ms | 0.94 ms | 51 / 64 MB |
| 25k | 0.86 ms | 1.00 ms | 0.92 ms | 138 / 89 MB |
| 32k | **4.7 ms** (doubled) | 1.03 ms | 0.98 ms | 150 / 89 MB |
| 51k | 40 ms | 1.00 ms | 0.93 ms | 212 / 83 MB |
| 57k | 644 ms, 858 of 1,000 req/s served | 1.10 ms | 0.92 ms | 244 / 83 MB |
| 89k | 5,018 ms, 435 req/s | **1.07 ms** | **0.92 ms** | 379 / **83 MB** |

- **Bug:** every call scanned every session for expiry, under a global lock
  (Phase 4 code, commented "cheap: sessions are few"). Profiling at 15k
  sessions already showed 8.7% of CPU in that loop. Sessions are now kept in
  use order, so expiry only looks at the oldest end: O(1) per call.
- **Answer to the target:** before the fix p95 doubled at about 30k sessions
  and the instance collapsed at about 57k. After it, p95 stays flat to at
  least 89k. The limit becomes memory (about 4 KB per session locally); with
  shared state memory stays flat at about 85 MB.

### Throughput: one instance and two

Highest rate with p95 under 10 ms and the full rate served:

| State | Routing | 1 instance | 2 instances | Ratio |
|---|---|---|---|---|
| shared (Valkey in Docker) | random | 3,000 → **4,000** req/s after cutting round trips | 2,500–3,500 (noisy) | **< 1** |
| local | sticky | 7,000 req/s | 10,000 req/s | **1.43×** |
| no proxy (rig only) | — | — | 14,000+ req/s | — |

- **Shared state does not scale on this laptop, and the reason is Docker.** On
  macOS Valkey runs inside Docker's Linux VM; at 3,800 req/s the VM used
  about 210% CPU and Docker's network backend another 77%, three of eight
  cores to carry Valkey traffic. The proxies used about 41% of their core
  each. Adding proxies adds more traffic to the same bottleneck.
- **Round trips cut:** a tool call made 2–3 Valkey round trips (task record,
  decision, result). Now one pull serves both the task and the decision, and
  appends use a plain pipeline instead of `MULTI/EXEC`. Reads: 3 → 2. Writes:
  2 → 1. `tools/list`: 1 → 0. One instance went from 3,000 to 4,000 req/s.
- **Valkey capacity:** 96 MB holds about 37,000 sessions of 2 KB tool output
  (about 2.6 KB each). When full, Valkey refused writes (`OOM`) instead of
  evicting labels, and ToolWall failed safe: legitimate writes needed approval
  and no attack got through. Size Valkey for sessions × tool-output size × TTL.
- **The proxy tier itself scales 1.43×** (sticky routing, where local state is
  correct). The target was ≥ 1.7×. The rig alone does 14,000 req/s, but in the
  two-instance run the rig and both proxies share 8 cores (4 fast, 4 efficiency),
  and macOS offers no CPU pinning, so the second proxy is not guaranteed a
  fast core. 1.43× is a lower bound from this machine, not a property of the
  proxy.

### Against the Phase 0 targets

| Target | Result | |
|---|---|---|
| Concurrent sessions before p95 doubles: measure | ~30k before the fix (collapse at ~57k); not reached at 89k after it | measured; bottleneck fixed |
| Throughput, 2 instances vs 1: ≥ 1.7× | 1.43× (sticky, local state); < 1× with shared state through Docker on macOS | **not met on this machine** |
| Taint labels lost when a session moves: 0 | 0 of 56,023 attack payments with sessions moving; control without sharing: 50% | met |

## What a production deployment would change

- Run Valkey natively or on its own host (no VM networking); measure again.
- Sticky routing by session as the normal path, shared state as the safety
  net when a session moves (failover, deploys). The pull per request is the
  price of correctness when it moves; a cheaper version check is possible.
- Store only the values taint needs (identifiers, numbers) instead of whole
  tool outputs, to cut session size and Valkey memory.
- Each layer measured separately: the classifier (GPU) scales separately from
  the proxy (CPU) and is behind the Phase 6 cache.
