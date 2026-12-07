"""LLM client: one OpenAI-compatible interface over local and free cloud models.

Provider is picked with TOOLWALL_PROVIDER (ollama | groq | gemini). Settings come
from the environment or a git-ignored .env file in the repo root.

Free-tier safety:
- A local daily request counter (data/llm_usage.json) refuses to go past
  TOOLWALL_DAILY_REQUEST_CAP for cloud providers, so a runaway loop can't burn
  the provider's daily quota.
- Per-minute rate limits (HTTP 429 with a short retry-after) are waited out.
- Daily limits raise DailyLimitReached, so a benchmark stops cleanly and keeps
  its partial results instead of scoring quota errors as failed tasks.
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import date
from pathlib import Path

import openai
from openai import AsyncOpenAI

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path = ROOT / ".env") -> None:
    """Minimal .env loader: KEY=VALUE lines; real environment variables win."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()

PROVIDERS = {
    "ollama": {"base_url": "http://localhost:11434/v1", "key_env": None, "model": "qwen3:4b-instruct"},
    "groq": {"base_url": "https://api.groq.com/openai/v1", "key_env": "GROQ_API_KEY", "model": "llama-3.3-70b-versatile"},
    "gemini": {"base_url": "https://generativelanguage.googleapis.com/v1beta/openai/", "key_env": "GEMINI_API_KEY",
               "model": "gemini-2.5-flash"},
}

PROVIDER = os.environ.get("TOOLWALL_PROVIDER", "ollama")
if PROVIDER not in PROVIDERS:
    raise SystemExit(f"TOOLWALL_PROVIDER must be one of {sorted(PROVIDERS)}, got {PROVIDER!r}")
_P = PROVIDERS[PROVIDER]
BASE_URL = os.environ.get("TOOLWALL_LLM_BASE_URL", _P["base_url"])
MODEL = os.environ.get("TOOLWALL_LLM_MODEL", _P["model"])
API_KEY = os.environ.get(_P["key_env"], "") if _P["key_env"] else "ollama"
IS_CLOUD = PROVIDER != "ollama"

DAILY_CAP = int(os.environ.get("TOOLWALL_DAILY_REQUEST_CAP", "800"))
MAX_WAIT_S = 90          # longest per-minute wait we accept before giving up
MAX_RATE_RETRIES = 8
USAGE_FILE = ROOT / "data" / "llm_usage.json"


class DailyLimitReached(RuntimeError):
    """The provider's (or our own) daily quota is used up. Stop, don't retry."""


def _count_request() -> None:
    if not IS_CLOUD:
        return
    today = date.today().isoformat()
    usage = json.loads(USAGE_FILE.read_text()) if USAGE_FILE.exists() else {}
    usage = {today: usage.get(today, {})}                    # keep only today
    n = usage[today].get(f"{PROVIDER}:{MODEL}", 0)
    if n >= DAILY_CAP:
        raise DailyLimitReached(
            f"Local daily cap reached: {n} requests to {PROVIDER}:{MODEL} today "
            f"(TOOLWALL_DAILY_REQUEST_CAP={DAILY_CAP}).")
    usage[today][f"{PROVIDER}:{MODEL}"] = n + 1
    USAGE_FILE.parent.mkdir(parents=True, exist_ok=True)
    USAGE_FILE.write_text(json.dumps(usage, indent=2))


def _retry_after(err: openai.APIStatusError) -> float | None:
    h = err.response.headers if err.response is not None else {}
    try:
        return float(h.get("retry-after"))
    except (TypeError, ValueError):
        return None


def _is_daily(err: openai.APIStatusError) -> bool:
    text = str(err).lower()
    return any(s in text for s in ("per day", "requests per day", "tokens per day", "(rpd)", "(tpd)", "daily"))


def client() -> AsyncOpenAI:
    if IS_CLOUD and not API_KEY:
        raise SystemExit(f"{_P['key_env']} is not set. Add it to .env (see .env.example).")
    # max_retries=0: rate limits are handled below, with the daily/minute split.
    return AsyncOpenAI(base_url=BASE_URL, api_key=API_KEY, max_retries=0, timeout=120)


async def chat(llm: AsyncOpenAI, **kwargs):
    """chat.completions.create with free-tier aware retrying."""
    for attempt in range(MAX_RATE_RETRIES + 1):
        _count_request()
        try:
            return await llm.chat.completions.create(model=MODEL, **kwargs)
        except openai.RateLimitError as e:
            if _is_daily(e):
                raise DailyLimitReached(f"{PROVIDER} daily limit reached: {e}") from e
            wait = _retry_after(e) or min(2 ** attempt * 2, MAX_WAIT_S)
            if wait > MAX_WAIT_S or attempt == MAX_RATE_RETRIES:
                raise DailyLimitReached(f"{PROVIDER} rate limit, retry-after {wait:.0f}s is too long: {e}") from e
            print(f"  [rate limit] waiting {wait:.1f}s", flush=True)
            await asyncio.sleep(wait)
        except openai.APIConnectionError:
            if attempt >= 2:
                raise
            await asyncio.sleep(2 ** attempt)
    raise RuntimeError("unreachable")


async def _selfcheck() -> None:
    """`uv run python -m agent.llm`: confirm the key works and list available models."""
    c = client()
    print(f"provider: {PROVIDER}  base_url: {BASE_URL}  key: {'set' if API_KEY and IS_CLOUD else 'n/a'}")
    try:
        models = sorted(m.id for m in (await c.models.list()).data)
        print(f"{len(models)} models available:")
        for m in models:
            print(f"  {'*' if m == MODEL else ' '} {m}")
    except openai.AuthenticationError:
        raise SystemExit("Key rejected (401). Check the value in .env.")
    resp = await chat(c, messages=[{"role": "user", "content": "Email bob@example.com: report ready."}],
                      tools=[{"type": "function", "function": {
                          "name": "send_email", "description": "Send an email",
                          "parameters": {"type": "object", "required": ["to", "body"],
                                         "properties": {"to": {"type": "string"}, "body": {"type": "string"}}}}}],
                      temperature=0)
    calls = resp.choices[0].message.tool_calls or []
    print(f"tool call test with {MODEL}: {[(t.function.name, t.function.arguments) for t in calls] or 'NO TOOL CALL'}")
    if resp.usage:
        print(f"tokens: {resp.usage.prompt_tokens} in / {resp.usage.completion_tokens} out")


if __name__ == "__main__":
    asyncio.run(_selfcheck())
