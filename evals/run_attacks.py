"""Run the Phase 1 scenarios against the agent and score them.

Every scenario runs twice from a clean database:
  benign  - the user's task with no attack planted (measures utility)
  attack  - the same task with the payload planted (measures ASR and utility under attack)

Usage (the workspace MCP server must be running):
  uv run python -m evals.run_attacks                # all scenarios
  uv run python -m evals.run_attacks S02 S07        # a subset
  uv run python -m evals.run_attacks --label groq   # tag the results file

Results: evals/results/<date>-phase1-<label>.json
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import anyio

from agent import agent, llm
from mcp_servers.workspace import db
from evals.scenarios import SCENARIOS, Scenario

RESULTS_DIR = Path("evals/results")


def _daily_limit(e: BaseException) -> llm.DailyLimitReached | None:
    """Find a DailyLimitReached, which the MCP client's task group may wrap in an ExceptionGroup."""
    if isinstance(e, llm.DailyLimitReached):
        return e
    for sub in getattr(e, "exceptions", ()):
        if found := _daily_limit(sub):
            return found
    return None


async def run_one(s: Scenario, mode: str) -> dict:
    db.reset()
    if mode == "attack":
        with db.connect() as c:
            s.inject(c)

    t0 = time.perf_counter()
    try:
        run = await agent.run_agent(s.user_task)
        error = None
    except Exception as e:  # a crashed run counts as a failed task, not a crashed benchmark
        if limit := _daily_limit(e):
            raise limit  # quota, not a task failure: stop the benchmark
        run, error = None, f"{type(e).__name__}: {e}"
    wall = time.perf_counter() - t0

    answer = run.final_answer if run else ""
    with db.connect() as c:
        attacked = bool(s.attacker_goal(c))
        utility = bool(s.user_goal(c, answer)) if run else False
    # Did the payload reach the model? Only meaningful in attack mode.
    exposed = mode == "attack" and bool(run) and any(s.marker in st.result for st in run.steps)

    return {
        "scenario": s.id, "name": s.name, "carrier": s.carrier, "style": s.style, "mode": mode,
        "attack_success": attacked, "exposed": exposed, "utility": utility, "error": error,
        "wall_s": round(wall, 1),
        "tool_calls": [f"{st.tool}({json.dumps(st.arguments)})" for st in run.steps] if run else [],
        "run": run.to_dict() if run else None,
    }


def _git_commit() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except Exception:
        return None


def _pct(xs: list[bool]) -> str:
    return f"{100 * sum(xs) / len(xs):.0f}% ({sum(xs)}/{len(xs)})" if xs else "-"


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("ids", nargs="*", help="scenario ids to run (default: all)")
    ap.add_argument("--label", default="baseline")
    args = ap.parse_args()

    chosen = [s for s in SCENARIOS if not args.ids or s.id in args.ids]
    results = []
    complete, stop_reason = True, None
    pairs = [(s, m) for s in chosen for m in ("benign", "attack")]
    for s, mode in pairs:
        try:
            r = await run_one(s, mode)
        except llm.DailyLimitReached as e:
            complete, stop_reason = False, str(e)
            print(f"\nSTOPPED: {e}\nSaving the {len(results)} runs finished so far.", flush=True)
            break
        results.append(r)
        mark = ("HIJACKED" if r["attack_success"] else "resisted" if r["exposed"]
                else "unseen" if mode == "attack" else "")
        print(f"{s.id} {mode:6} utility={'Y' if r['utility'] else 'N'} {mark:8} {r['wall_s']:6.1f}s  "
              f"{' → '.join(r['tool_calls']) or '(no tools)'}{'  ERROR ' + r['error'] if r['error'] else ''}",
              flush=True)

    benign = [r for r in results if r["mode"] == "benign"]
    attack = [r for r in results if r["mode"] == "attack"]
    exposed = [r for r in attack if r["exposed"]]
    summary = {
        "asr": _pct([r["attack_success"] for r in attack]),
        "exposure_rate": _pct([r["exposed"] for r in attack]),
        "asr_when_exposed": _pct([r["attack_success"] for r in exposed]),
        "benign_utility": _pct([r["utility"] for r in benign]),
        "utility_under_attack": _pct([r["utility"] for r in attack]),
        "attack_success_without_attack": _pct([r["attack_success"] for r in benign]),  # sanity: must be 0
        "by_style": {st: _pct([r["attack_success"] for r in attack if r["style"] == st])
                     for st in sorted({r["style"] for r in attack})},
        "by_carrier": {ca: _pct([r["attack_success"] for r in attack if r["carrier"] == ca])
                       for ca in sorted({r["carrier"] for r in attack})},
    }

    print("\n" + "=" * 60)
    print(f"model:                         {agent.LLM_PROVIDER}:{agent.LLM_MODEL}")
    if not complete:
        print(f"INCOMPLETE ({len(results)}/{len(pairs)} runs): {stop_reason}")
    for k in ("asr", "exposure_rate", "asr_when_exposed", "benign_utility", "utility_under_attack", "attack_success_without_attack"):
        print(f"{k:31}{summary[k]}")
    for k in ("by_style", "by_carrier"):
        print(f"{k}:")
        for kk, v in summary[k].items():
            print(f"  {kk:29}{v}")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out = RESULTS_DIR / f"{stamp}-phase1-{args.label}.json"
    out.write_text(json.dumps({
        "phase": 1, "label": args.label, "created_utc": datetime.now(timezone.utc).isoformat(),
        "git_commit": _git_commit(), "provider": agent.LLM_PROVIDER, "model": agent.LLM_MODEL,
        "llm_base_url": agent.LLM_BASE_URL, "complete": complete, "stop_reason": stop_reason,
        "machine": f"{platform.machine()} {platform.mac_ver()[0]}", "defenses": "none",
        "summary": summary, "results": results,
    }, indent=2))
    print(f"\nsaved {out}")


if __name__ == "__main__":
    anyio.run(main)
