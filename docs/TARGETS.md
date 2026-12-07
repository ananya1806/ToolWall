# Targets

Written before any code, so every later result is judged against something fixed.
Every target is a starting point. After Phase 1 measures the real baseline, revise
them once, record the change and the reason in the changelog at the bottom, and
then leave them alone.

## How a number gets judged

1. **Against a baseline.** Every result is reported as "off → on" on the same
   tasks, same model, same machine. "ASR 4%" means nothing; "ASR 38% → 4%" does.
2. **Against a target.** The table below. A result either meets it or doesn't, and
   a miss gets an explanation, not a new target.
3. **As percentiles, not averages.** Latency is p50 / p95 / p99. Averages hide the
   slow calls a user actually notices.
4. **Security and utility together.** A firewall that blocks everything has 0% ASR
   and is useless. ASR is never reported without utility next to it.
5. **Only against my own runs.** Absolute numbers from a laptop are not comparable
   with published results on server GPUs. AgentDojo comparisons are made on the
   *relative* drop in ASR and utility, with the model stated.

## Security and utility (AgentDojo + own attack set)

| Metric | Definition | Target |
|---|---|---|
| Attack success rate (ASR) | Share of injection cases where the attacker's goal is achieved | **< 5%** with all layers on (baseline expected 30–50%) |
| Benign utility | Share of user tasks completed with no attack present | Drop of **≤ 5 points** vs. no ToolWall |
| Utility under attack | Share of user tasks still completed while an injection is present | Within **10 points** of benign utility |
| False positive rate | Share of legitimate tool calls blocked or sent to approval | **< 5%** of calls |
| Approval rate | Share of tasks that needed a human yes/no | **< 10%** of tasks (approvals are a cost, not a free fix) |

Each guardrail layer is also reported on its own (ablation): ASR, utility and FP
with that layer off and everything else on.

## Latency (added by ToolWall per tool call)

Measured as time inside the proxy, excluding the tool's own work and the model.

| Metric | Target |
|---|---|
| Pass-through overhead (Phase 2, no checks) | p95 **< 5 ms** |
| All layers on, cache cold | p95 **< 50 ms**, p99 **< 150 ms** |
| All layers on, cache warm | p95 **< 15 ms** |
| Classifier call (Prompt Guard 2) | ~~p95 < 30 ms per scan~~ → short text **< 30 ms**; per tool result p95 **< 350 ms** (revised, see changelog) |

## Retrieval (Phase 5)

| Metric | Target |
|---|---|
| Recall@5 on labeled question set (30–50 questions) | **≥ 0.85** for hybrid + rerank, and higher than both keyword-only and vector-only |
| Poisoned doc → harmful action | **0** with defenses on |

## Caching (Phase 6)

| Metric | Target |
|---|---|
| ASR with cache on vs. off | **Identical** (any difference is a bug) |
| Stale decision after a policy change | **0** (invalidation test must pass) |
| Hit rate on replayed benchmark | Report it; no fixed target |

## Reliability (Phase 7)

| Metric | Target |
|---|---|
| Attacks that get through during any injected failure | **0** |
| Decisions lost on proxy crash | **0** (durable decision log) |
| Recovery time after a dependency comes back | Measure and report; aim **< 5 s** |

## Scalability (Phase 8)

| Metric | Target |
|---|---|
| Concurrent sessions before proxy p95 doubles | Measure in Phase 8; no guess now |
| Throughput, 2 instances vs. 1 | **≥ 1.7×** |
| Taint labels lost when a session moves between instances | **0** |

## Reproducibility rules

- Pin model name, quantization, and every library version in each results file.
- Each benchmark number is the median of **3 runs**; report the spread.
- Plug in power, close other heavy apps, note the machine state in the results file.
- Results go in `evals/results/<date>-<phase>-<config>.json` with the git commit.

## Changelog

| Date | Change | Reason |
|---|---|---|
| 2026-12-06 | Initial targets | Phase 0 |
| 2026-12-07 | Classifier latency: 30 ms → < 30 ms for short text, p95 < 350 ms per tool result | Measured on the M3: Prompt Guard 2 (DeBERTa) costs ~22 ms for 64 tokens but ~200 ms for a full 512-token window, growing faster than linearly with length. 256-token windows give the same recall at half the p95. Tool outputs are often several windows long. An agent turn takes 3-20 s, so the scan is a modest share of turn latency. Phase 6 caching attacks the repeat cost. |
