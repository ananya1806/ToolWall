# Phase 2: pass-through proxy and tracing

ToolWall now sits between the agent and the MCP server. It forwards every
message unchanged and records an OpenTelemetry span for each one. No checks yet:
this phase sets the latency floor everything later adds to.

```
agent ──MCP──▶ ToolWall :8080 ──MCP──▶ workspace server :8001
                   │
                   └─ OTLP spans ──▶ Phoenix :6006
```

## What the proxy does

- **Transparent forwarding** of MCP Streamable HTTP (`httputil.ReverseProxy`):
  request and response bodies byte-for-byte, `Mcp-Session-Id` both ways,
  SSE streamed event by event (flush on every write, tested).
- **Parses JSON-RPC without re-encoding.** Requests are read once (capped at
  4 MB, same as the server; larger is a 413 before anything is forwarded) and
  replayed upstream from the same bytes. Responses are copied into a bounded
  1 MB capture as they stream through; forwarding itself is never bounded.
- **One span per request**, named `tools/call <tool>` for tool calls, with:
  - OTel GenAI / MCP attributes: `mcp.method.name`, `gen_ai.tool.name`,
    `gen_ai.operation.name=execute_tool`, `jsonrpc.request.id`, `mcp.session.id`
  - OpenInference attributes so Phoenix shows tool spans: `openinference.span.kind`,
    `tool.name`, `input.value` (arguments), `output.value` (result text, 4 KB cap)
  - `toolwall.overhead_ms` and `toolwall.upstream_ms`
  - error status for tool `isError`, JSON-RPC errors and HTTP ≥ 400
- **Overhead is measured, not estimated.** A wrapped transport times the
  upstream round trip until the response body is fully read; everything else
  is overhead. `GET /stats` returns p50/p95/p99 over the last 10k requests.
- **Trace context propagates.** An incoming `traceparent` (from the agent) is
  continued, and the proxy injects its own span as parent for the upstream.
- **Tracing never blocks requests.** Export is batched and asynchronous. During
  this phase Phoenix was down (Docker stopped) and requests were unaffected.
- **Upstream down → 502** with an error span, not a hang or crash.

15 unit tests (`go test -race ./...`) cover each of the above, plus export-failure counting.

## Overhead results

Method: `cmd/mcpbench` opens one MCP session direct and one through the proxy
and alternates calls between them (A/B, swapping which goes first), so laptop
drift hits both sides equally. `tools/call get_balance`, 2,000 calls per side
per run, 100 warmup, **median of 3 runs**. Apple M3, 8 GB.
Raw data: `evals/results/2026-12-07-phase2-overhead.json`.

| Sequential (1 session) | p50 | p95 | p99 |
|---|---|---|---|
| Direct | 0.75 ms | 0.87 ms | 0.98 ms |
| Through ToolWall | 0.83 ms | 0.96 ms | 1.17 ms |
| **Added** | **+0.08 ms** | **+0.09 ms** | **+0.19 ms** |
| Proxy's own processing (from `/stats`) | 0.007 ms | 0.01 ms | 0.02 ms |

Target was p95 < 5 ms. Measured +0.09 ms.

| 8 concurrent sessions | p50 | p95 | p99 |
|---|---|---|---|
| Added | +0.08 ms | +0.07 ms | +6.3 ms (noise, see below) |

### Reading the numbers

- **Almost all added time is the extra network hop**, not proxy logic. The
  proxy's own work (parse, span, capture) is ~7 µs at p50; the remaining
  ~70 µs is a second loopback TCP round trip and HTTP parse.
- **The p99 under concurrency is the upstream's tail, not the proxy's.** The
  Python server has a ~16 ms stall roughly once per few hundred concurrent
  calls. With A/B alternation it lands on whichever side is in flight: in one
  of three runs it hit the *direct* side and "added" p99 came out at −9.5 ms.
  The proxy's own p99 stayed between 0.02 and 0.04 ms in every run. Reporting
  "+6 ms p99" as proxy overhead would be wrong; a much larger sample or a
  faster upstream is needed to resolve the true p99 difference.
- **Laptop caveat.** These numbers are for comparing ToolWall against itself
  across phases on the same machine, not against anything else.

## Run it

```bash
make workspace                  # MCP server on :8001
make proxy                      # ToolWall on :8080
TOOLWALL_MCP_URL=http://127.0.0.1:8080/mcp make agent TASK="What's my balance?"
make bench                      # overhead benchmark
curl localhost:8080/stats       # proxy's own latency percentiles
```

## Bug found: every span was being dropped, silently

When Docker came back up, Phoenix showed no traces. Phoenix v22 enables
authentication by default, so its OTLP endpoint answered every export with
**401 Unauthorized**, and the OpenTelemetry SDK discarded the spans without a
word. From the outside, "rejected" looked exactly like "no traffic".

Two fixes:

1. **Config:** `PHOENIX_ENABLE_AUTH=false` in Compose. Phoenix's ports are
   bound to `127.0.0.1`, so it is reachable only from this machine.
2. **Code:** the proxy now installs an OpenTelemetry error handler. Export
   failures are counted (`trace_export_errors` in `GET /stats`) and logged at
   most once per 30 s, so a down or misconfigured collector is visible without
   flooding the log. A test points the exporter at a collector that returns 401
   and asserts the error is counted.

Lesson: the observability pipeline needs its own health signal. Silence from a
tracing backend is not evidence that nothing happened.

## Verified in Phoenix

After the fix, an agent run through the proxy produced spans in the `toolwall`
project with `span_kind = TOOL`, tool name, JSON arguments, result text,
`toolwall.overhead_ms` / `toolwall.upstream_ms`, and `trace_export_errors = 0`.
UI: http://localhost:6006

## Not done yet

- **Agent-side spans.** The agent does not emit spans or send `traceparent`
  yet, so each tool call is its own trace rather than one trace per agent run.
  The proxy already continues incoming trace context, so this only needs the
  agent side.
