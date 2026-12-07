# Hardware budget

Machine: Apple M3, **8 GB** unified memory, macOS 27.

## Measured (Phase 0, everything running at once)

| Component | Memory | Notes |
|---|---|---|
| qwen3:4b-instruct (Ollama, Q4_K_M, native, 100% GPU) | 2.9 GB | Dev model. Warm tool call ~1.2 s, ~30 tok/s |
| Phoenix | ~0.4–0.5 GB (limit 768 MB) | Boots slowly under memory pressure (>15 s) |
| Qdrant | ~0.2 GB (limit 512 MB) | |
| Valkey | ~10 MB (limit 128 MB) | `volatile-lru`: only TTL'd cache keys can be evicted |

With all of it running, about 0.6 GB is left free and swap is heavily used.
That is tight. Rules that follow from it:

- Use the **Instruct** model build. The plain `qwen3:4b` tag is a reasoning build
  that ignores `think:false` and wrote 100–600 tokens per reply (~15 s per call).
- Don't load a second model alongside the dev model. Prompt Guard 2 (86M) and
  embeddings are small, but add them one at a time and re-run `scripts/check_stack.sh`.
- Benchmark runs that go on the résumé use the free cloud tier (see COSTS.md), with
  `qwen3:4b-instruct` used for development only.
- Close heavy apps before benchmark runs, plug in power, and record machine state.
- Docker Desktop's VM is allocated ~4.8 GB but the stack needs ~1.4 GB. Lowering it
  to 2–3 GB in Docker Desktop → Settings → Resources frees memory for the model.
