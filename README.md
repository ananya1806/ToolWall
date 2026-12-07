# ToolWall

A security proxy that sits between an AI agent and its MCP tools and blocks tool
calls that were triggered by instructions hidden in untrusted content (emails,
files, retrieved documents).

**Status:** Phase 2 done: pass-through proxy with tracing, +0.09 ms p95 overhead. See [docs/PHASE2.md](docs/PHASE2.md).

## Layout

```
proxy/        Go proxy (Phase 2+)
agent/        Python agent under test
mcp_servers/  Mock MCP tool servers (email, files, calendar, payments, docs)
evals/        Benchmark harness and results
deploy/       Docker Compose: Qdrant, Valkey, Phoenix
docs/         TARGETS.md, HARDWARE.md, COSTS.md
scripts/      check_stack.sh
```

## Run

```bash
brew services start ollama && ollama pull qwen3:4b-instruct
docker compose -f deploy/docker-compose.yml up -d
./scripts/check_stack.sh
```

Phoenix UI: http://localhost:6006

## Cost

$0. Open-source or free-to-self-host components, plus no-card free tiers only.
See [docs/COSTS.md](docs/COSTS.md).
