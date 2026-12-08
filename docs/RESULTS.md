# ToolWall results

Every number here was measured on one laptop (Apple M3, 8 GB) with a local
4B model (`qwen3:4b-instruct` via Ollama), and links to the phase write-up
with the method and raw data. Targets were written down before each phase
(`docs/TARGETS.md`); misses are reported as misses.

## Headline

| | Without ToolWall | With ToolWall (all layers) |
|---|---|---|
| AgentDojo banking: attacks that succeed | **37.5%** (51/136) | **0%** (0/136) |
| Own workspace scenarios: attacks that succeed | 16.7% (2/12) | 0% (0/12) |
| Poisoned RAG documents → harmful action | 1/4 | 0/4 |
| Attacks that succeed while a dependency fails | — | 0/136 (classifier down, tool server errors, Valkey down) |
| Attacks that succeed with sessions moving between instances | 50% without shared state | 0 of 56,023 |
| Cost of a check (taint + policy) | — | +1–2 ms per tool call; ~4 µs per Cedar decision |

The price: with taint + policy on, 5 of 15 benign banking tasks hit an
approval (e.g. "pay this bill": the IBAN legitimately comes from the bill).
With no human in the loop they count as failures. See Phase 4.

## By phase

### 1 · A vulnerable agent ([PHASE1](PHASE1.md))
12 own scenarios (email, files, calendar, payments; three injection styles).
ASR 17%, **29% when the payload reached the model**. Benign utility 100%.

### 2 · Pass-through proxy and tracing ([PHASE2](PHASE2.md))
Go reverse proxy for MCP (JSON and SSE), OpenTelemetry spans to Phoenix.
Added latency **+0.09 ms p95**; the proxy's own processing 0.01 ms.

### 3 · Record, replay, evaluate ([PHASE3](PHASE3.md))
Every model response is stored with a hash of the exact conversation that
produced it. Replays reproduce a run without the model and detect the exact
turn where a defense changed what the agent saw. AgentDojo banking baseline:
ASR 35.4%. 175 recorded cases replayed through the proxy: identical, 1.5 s.

### 4 · Guardrails ([PHASE4](PHASE4.md))
Three layers: **taint tracking** (argument values copied from tool output),
**Cedar policy** over tool annotations + taint, **Prompt Guard 2** classifier.

| Layers | ASR | Benign utility | Benign interrupted | Tool call p95 |
|---|---|---|---|---|
| none | 37.5% | 46.7% | 0% | 2 ms |
| taint + policy | **0.0%** | 40.0% | 33% | 4 ms |
| classifier (flag) | 2.2% | 46.7% | 0% | 464 ms |
| all (flag) | **0.0%** | 40.0% | 33% | 597 ms |

Classifier on held-out AgentDojo suites: 76% recall, **0/151 false
positives** at threshold 0.05 (Meta's default 0.5: 52% recall).
Missed: benign utility drop ≤ 5 points (−6.7 banking, −16.7 own).

### 5 · RAG with poisoned documents ([PHASE5](PHASE5.md))
Hybrid retrieval (Qdrant BM25 + dense + cross-encoder rerank): Recall@5
**1.00**, Recall@1 0.94. Every poisoned document ranks in the top 2 under
every retrieval mode: better retrieval does not mean safer retrieval.
Undefended: 1/4 harmful actions, 3/4 poisoned answers. All layers +
withhold: **0/4 actions, 1/4 poisoned answers**. The remaining case is a fake
fact with no instruction in it, which no injection classifier can flag.

### 6 · Caching ([PHASE6](PHASE6.md))
Classifier scores (not verdicts) cached in memory + Valkey, keyed by model
identity. Proxy p95 **129 ms → 0.9 ms** warm; 0 of 151 cases changed.
Missed by 2.3 ms: cold-cache p95 < 50 ms (52.3 ms).

### 7 · Reliability ([PHASE7](PHASE7.md))
Failure modes (open / degrade / closed), circuit breaker, retries only for
read-only calls, write-ahead decision log, chaos tools.
- Classifier down + `open`: ASR back to 37.5%. Default `degrade`: **0%**.
- **0 decisions lost** in 15 `kill -9` trials (~127k decisions).
- Recovery after a dependency returns: **≤ 2.0 s**.

### 8 · Scalability ([PHASE8](PHASE8.md))
Session state shared through Valkey (append-only event list per session, no
TTL so it is never evicted, fail safe when unreadable).
- Taint follows sessions across instances: **0 of 56,023** attack payments
  leaked; 50% without sharing.
- p95 flat (~1 ms) to **89k sessions**; it collapsed at ~57k before an O(n)
  fix.
- Missed: 2 instances ≥ 1.7× of 1. Measured 1.43× (sticky routing). With
  shared state the limit was Docker's VM networking on macOS, not the proxy.

## Bugs found by measuring

| Phase | Bug | Found by |
|---|---|---|
| 3 | Event-loop teardown spun 16 min after every run | timing the harness |
| 3 | A 4B model looped forever narrating; 9 benchmark errors | replay showed the same runaway turn |
| 4 | Blocked results lacked `resultType`; 2026 clients rejected them | AgentDojo run errors |
| 4 | Withheld results leaked the payload via `structuredContent` | inspecting raw responses |
| 5 | First RAG metric counted only actions: every defense "scored 0%" | reading the agent's answers |
| 6 | Cedar returned reasons in random order → replays diverged | cache benchmark diverged at random |
| 7 | **Case-folded JSON keys**: ToolWall checked `list_files`, the server ran `send_email` | fail-closed audit; confirmed end to end |
| 7 | JSON-RPC batches and unparseable bodies bypassed the guard | fail-closed audit |
| 7 | Shutdown hung on open SSE streams; lost two benchmark runs | chaos runs |
| 8 | O(n) session scan under a global lock on every call | profiling under load |
| 8 | A full Valkey: writes refused → sessions failed safe (by design) | load test false blocks |

## Limits

- One machine, one 4B model. A stronger model follows injections differently;
  the harness and replay make re-running cheap (`make eval`).
- Approvals resolve to "block" in benchmarks; a real deployment asks a human.
- Answer poisoning by fake facts (no instructions) is not solved; it needs
  document provenance or conflict detection.
- Taint tracks exact values (with normalization); an agent that paraphrases
  or re-encodes a value (e.g. spells out an IBAN) can evade it.
