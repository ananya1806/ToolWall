# Cost: $0

Rule: nothing in this project may require a payment method. A service that asks
for a card is not used, even if it has a free tier. With no card on file, there
is no way to be billed by accident.

## Local (free, open source or free to self-host)

| Component | Role | License |
|---|---|---|
| Go, Python, uv | Languages / tooling | BSD / PSF / MIT-Apache |
| Ollama | Runs the local model on the Mac GPU | MIT |
| Qwen3-4B | Local dev model | Apache 2.0 |
| Prompt Guard 2 (86M) | Injection classifier | Llama 4 Community License: free; gated download (free Hugging Face account + license acceptance). Not redistributed here (git-ignored). Any service using it, e.g. the Phase 9 demo, must prominently show "Built with Llama" and include the license; README carries the notice. |
| Cedar (`cedar-go`) | Policy engine | Apache 2.0 |
| Qdrant | Vector + hybrid search | Apache 2.0 |
| Valkey | Cache / shared taint state | BSD 3-Clause |
| Arize Phoenix | Tracing UI (OpenTelemetry) | Elastic License 2.0 (free to self-host) |
| OpenTelemetry | Trace instrumentation | Apache 2.0 |
| AgentDojo | Benchmark (banking suite) | MIT |
| ~~k6~~ | Not used: Phase 8 load testing uses a Go open-loop generator in this repo | — |
| MCP Python SDK | Tool servers and agent client | MIT |
| `openai` Python package | Client library only, pointed at Ollama / Groq / Gemini. No OpenAI account or key is used. | Apache 2.0 |
| uvicorn, httpx, PyYAML, pytest | Server, HTTP, config, tests | BSD / MIT |
| OpenTelemetry Go SDK | Tracing in the proxy | Apache 2.0 |
| go-redis | Valkey client in the proxy (Phase 6) | BSD 2-Clause |
| Docker Desktop | Runs the containers | Free for personal and education use |

## Cloud (free tier, no card)

| Service | Used for | Notes |
|---|---|---|
| Groq | Benchmark runs (larger model than fits locally) | API key only, no card. Per-model daily request and token limits: spread long benchmark runs over days. |
| Google Gemini API (AI Studio) | Backup benchmark model | API key only, no card. On the free tier Google may use prompts to improve its products: only send mock data (all ToolWall data is synthetic). |
| GitHub | Code hosting | Free |
| Hugging Face | Download Prompt Guard 2 | Free account; read token only |
| Cloudflare Pages / Vercel Hobby | Demo playground (Phase 9) | Free tier, no card |

## Audit

Last checked 2026-12-07 against the installed packages' own license
metadata (`importlib.metadata` for Python, LICENSE files for Go modules). The
code references no paid API endpoint; the only cloud model calls go to the
no-card free tiers above.

## Guardrails on spend

- `.env` holds API keys only for no-card free tiers. No paid keys, ever.
- The model client enforces a local daily request cap below each provider's
  free limit, and stops with a clear error instead of retrying when a provider
  returns a rate-limit response.
- Free-tier limits change often. Check each provider's current limits page
  before a long benchmark run.
