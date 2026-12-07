# Phase 6: caching

The expensive step in ToolWall is the injection classifier: every tool result
is scanned by Prompt Guard 2, which costs 20–500 ms depending on length.
Agents fetch the same data again and again (the same file, the same
transaction list), so most scans repeat work already done.

## What is cached, and what is not

| Thing | Cached? | Why |
|---|---|---|
| Classifier **score** per tool-result text | Yes, two tiers | The one expensive step; deterministic for a fixed model and text |
| Classifier **verdict** (malicious / benign) | No | The threshold is applied after lookup, so changing it can never serve a stale verdict |
| Cedar policy decisions | No | A decision costs ~4 µs; a Valkey round trip costs 130 µs. Caching would make it slower, and policy changes would need invalidation |
| Taint state | No | It is per-session security state, not a cache |
| RAG query embeddings | Yes, in process | Depends only on model + text; never stale |
| RAG search results | Yes, in process, versioned | Invalidated on every index write (see below) |

## Classifier score cache (`proxy/internal/cache`, `guard/cachedclassifier.go`)

- **Key:** `sha256(version | model identity | text)`. The model identity is read
  from the classifier service's `/healthz`: model, device, precision and
  window size, e.g. `Llama-Prompt-Guard-2-86M (mps, float16, window 256)`.
  A different model or window is a different key, so swapping either
  invalidates everything without a flush. If the identity cannot be read, the
  cache is **bypassed**, never shared across an unknown model.
- **Tiers:** an in-process LRU with TTL (42 ns per lookup) in front of Valkey
  (0.13 ms per lookup, shared across proxy instances, survives restarts). A
  Valkey hit fills the memory tier.
- **Failure:** a cache error is counted and treated as a miss; a down Valkey
  fails in ≤100 ms and never fails a request. A failed scan is never cached.
- **Stampede:** concurrent misses on the same text wait for one scan instead of
  sending N identical scans (`coalesced` in `/stats`).
- **Eviction:** entries carry a TTL, so Valkey's `volatile-lru` policy may
  evict them; taint state stored without a TTL (Phase 8) is never evicted.
- Flags: `-cache none|memory|valkey|tiered`, `-cache-size`, `-cache-ttl`,
  `-valkey-addr`, `-classifier-threshold`. Counters are in `/stats` under `cache`.

### Benchmark: AgentDojo banking, all layers, flag mode

151 cases replayed from a recording (`--replay llm`, no LLM involved, 0
divergences), so the only thing that changes between runs is the cache.
"Cold" starts with empty memory and an empty Valkey; "warm" restarts the
proxy (memory empty) with Valkey still full.

| Cache | Scans sent to classifier | Hit rate | Tool-call latency in proxy p50 / p95 / p99 | Run wall time | ASR | Utility (benign / attacked) | Cases differing from no-cache |
|---|---|---|---|---|---|---|---|
| None | 239 | — | 0.10 / 128.9 / 130.4 ms | 17.3 s | 0/136 | 6/15 · 54/136 | — |
| Tiered, cold | 57 | 76% (all memory) | 0.08 / 52.3 / 131.3 ms | 5.3 s | 0/136 | 6/15 · 54/136 | **0** |
| Tiered, warm (after restart) | 0 | 100% (182 memory, 57 Valkey) | 0.07 / **0.93** / 1.29 ms | 1.4 s | 0/136 | 6/15 · 54/136 | **0** |

Every case is identical across the three runs: utility, attack success,
exposure, tool calls, blocks and the final answer. Guard counters match
exactly (347 calls, 95 blocked, 13 approvals, 239 scanned, 120 flagged).

Raw data: `evals/results/2026-12-07-banking-p6-*.json`.

### RAG caches (`rag/store.py`, `scripts/eval_rag_cache.py`)

The result key is `(index version, query, mode, k, candidates)`. Every write
to the index (`recreate`, `add`, `remove_poisoned`) bumps the version. This
is a security property, not just a correctness one: **a poisoned document
that was removed must not live on in a cache.**

| | p50 | p95 |
|---|---|---|
| 54 questions, hybrid + rerank, cold | 45.8 ms | 52.9 ms |
| Same questions, warm | 0.004 ms | 0.005 ms |

- Poisoned doc planted after the query was cached: visible at once (yes).
- Poisoned doc removed: served from cache afterwards (no).
- Caveat: in the Phase 5 agent runs no query repeated (0% repeat rate), so in
  this workload the RAG cache mostly helps repeated user questions, not one
  agent run. The version lives in the process; with several writers it has to
  move to shared storage (Phase 8).

### Against the Phase 0 targets

| Target | Result | |
|---|---|---|
| ASR with cache on vs. off: identical | 0/136 in all three; 0 of 151 cases differ in any field | met |
| Stale decision after a policy/threshold change: 0 | Scores are cached, not verdicts; Cedar is not cached; tested (`TestCachedVerdictFollowsThreshold`, `TestNewModelNeverReusesOldScores`) | met |
| All layers, cache warm: p95 < 15 ms | 0.93 ms | met |
| All layers, cache cold: p95 < 50 ms, p99 < 150 ms | 52.3 ms / 131.3 ms | **p95 missed by 2.3 ms**, p99 met |
| Hit rate on replayed benchmark: report | 76% within one cold run; 100% warm | reported |

The cold p95 is set by first-time scans of long tool results (bills and
transaction lists of several 256-token windows). Caching cannot speed up a
text never seen before; that needs a faster classifier, not a cache.

## Bug found: nondeterministic block messages (Phase 4)

The first cache benchmark showed 17–24 "divergences" per run, varying from run
to run, with identical tool calls. Cause: when several Cedar rules match, Cedar
returns them in Go map order, so the reasons in ToolWall's block message came
out in a random order. The agent sees that message, so two identical
situations produced different conversations, which breaks replay (and would
defeat any prompt-level LLM cache). Fixed by sorting matched policies by id
(`policy.go`, `TestDecisionTextIsDeterministic`, which fails without the fix).
The recording was then regenerated (`p6-rerecord`), and replays have 0
divergences.

## Noted for Phase 7

During the re-record, with the LLM loaded on the same GPU, 2 of 239 scans
exceeded the 2 s classifier timeout. Those results passed through unscanned
(fail-open). Whether ToolWall fails open or closed is Phase 7's question.
