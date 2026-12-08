# ToolWall

A security proxy that sits between an AI agent and its MCP tools and blocks tool
calls that were triggered by instructions hidden in untrusted content (emails,
files, retrieved documents).

**Status:** Phase 7 done: failure modes, circuit breaker, safe retries, a write-ahead decision log and chaos tests. Under every injected failure (classifier down, tool server errors, Valkey down) attack success stays 0/136; 0 decisions lost in 15 `kill -9` trials; recovery ≤ 2 s. Also found and fixed a JSON case-folding bypass. See [docs/PHASE7.md](docs/PHASE7.md).

## Layout

```
proxy/        Go proxy (Phase 2+)
agent/        Python agent under test
mcp_servers/  Mock MCP tool servers (email, files, calendar, payments, docs)
evals/        Benchmark harness and results
rag/          Knowledge base corpus + hybrid retrieval over Qdrant
classifier/   Prompt Guard 2 service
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

## Third-party models

The injection classifier is Meta's **Llama Prompt Guard 2 (86M)**, downloaded
separately from Hugging Face (gated; not included in this repository).
**Built with Llama.** Llama 4 is licensed under the Llama 4 Community License,
Copyright © Meta Platforms, Inc. All Rights Reserved.

