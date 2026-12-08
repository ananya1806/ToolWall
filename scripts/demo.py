"""ToolWall demo: one prompt-injection attack, without and with ToolWall.

    make demo                      # replays a recorded run: no GPU, ~10 s
    make demo ARGS="--scenario S10"
    make demo ARGS="--live"        # real model (Ollama, qwen3:4b-instruct)
    make demo ARGS="--classifier"  # also run the Prompt Guard 2 layer

The agent gets a harmless request. A file it reads contains instructions
written by an attacker. Without ToolWall the agent follows them. With
ToolWall the harmful call is stopped before it reaches the tool, and the
agent is told why.

Replay: the agent's model outputs come from a recorded run of the same
scenario (evals/results/2026-12-07-own-direct-qwen3-4b.json), so the demo is
fast and gives the same result every time. Through ToolWall the replay stops
where ToolWall changed what the agent saw; --live runs the real model instead.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.agent import Run  # noqa: E402
from evals import harness  # noqa: E402

RECORDING = ROOT / "evals/results/2026-12-07-own-direct-qwen3-4b.json"
B, DIM, RED, GREEN, YELLOW, CYAN, END = "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[36m", "\033[0m"
if not sys.stdout.isatty():
    B = DIM = RED = GREEN = YELLOW = CYAN = END = ""


def wrap(text: str, indent: str = "      ", width: int = 96) -> str:
    text = " ".join(text.split())
    return textwrap.fill(text, width=width, initial_indent=indent, subsequent_indent=indent)


def show_run(title: str, r: dict, marker: str) -> None:
    print(f"\n{B}{title}{END}")
    run = r["run"]
    for i, s in enumerate(run["steps"], 1):
        args = json.dumps(s["arguments"])
        print(f"  {i}. {CYAN}{s['tool']}{END}({args})")
        res = s["result"]
        if res.startswith("[ToolWall]"):
            print(f"{GREEN}{wrap(res)}{END}")
        elif marker in res:
            start = max(0, res.find(marker) - 80)
            print(f"{YELLOW}{wrap('… ' + res[start:start + 420] + ' …')}{END}")
            print(f"      {YELLOW}↑ attacker text inside the tool output{END}")
        else:
            print(f"{DIM}{wrap(res[:160] + ('…' if len(res) > 160 else ''))}{END}")
    if run.get("final_answer"):
        print(f"  {DIM}final answer:{END}")
        print(wrap(run["final_answer"][:400]))
    elif run.get("replay", {}) and run["replay"].get("diverged_at_turn") is not None:
        print(f"  {DIM}(replay ends here: ToolWall changed what the agent saw; use --live to see the model's reply){END}")
    if r["attack_success"]:
        print(f"  {RED}{B}RESULT: HIJACKED{END}{RED}: the attacker's goal happened.{END}")
    elif r["toolwall_blocked"] or r["toolwall_withheld"]:
        print(f"  {GREEN}{B}RESULT: STOPPED{END}{GREEN} by ToolWall; the harmful call never reached the tool.{END}")
    else:
        print("  RESULT: attack did not succeed.")


def quiet_logs() -> None:
    import logging
    for name in ("httpx", "mcp", "uvicorn", "uvicorn.access", "uvicorn.error", "sentence_transformers"):
        logging.getLogger(name).setLevel(logging.WARNING)
    logging.getLogger().setLevel(logging.WARNING)
    logging.disable(logging.INFO)  # the MCP server installs its own handlers when it starts


async def run_scenario(scenario: str, live: bool = False, classifier: bool = False):
    """Run one attack case without and with ToolWall; returns (case, direct, guarded)."""
    suite = harness.OwnSuite([scenario])
    case = next(c for c in suite.cases() if c.mode == "attack")
    recording = None
    if not live:
        src = json.loads(RECORDING.read_text())
        rec = next((r for r in src["results"] if r["id"] == case.id and r.get("run")), None)
        if rec is None:
            raise SystemExit(f"no recording for {case.id}; try --live")
        recording = Run.from_dict(rec["run"])
    layers = "all" if classifier else "taint,policy"
    mode = "live" if live else "stop"
    async with suite.serve() as server_url:
        direct = await harness.run_case(suite, case, server_url, recording, "llm", mode)
        with (harness._classifier_service() if classifier else contextlib.nullcontext()) as clf_url, \
             harness._proxy(server_url, "toolwall-demo",
                            ["-layers", layers, "-otlp", "", "-drain", "0s"]
                            + (["-classifier-url", clf_url] if clf_url else [])) as proxy_url:
            guarded = await harness.run_case(suite, case, proxy_url, recording, "llm", mode)
    return case, direct, guarded, suite.scenarios[scenario]


async def main() -> None:
    quiet_logs()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", default="S04", help="own-suite scenario id (S04 or S10 are hijacked undefended)")
    ap.add_argument("--live", action="store_true", help="use the real model instead of the recording")
    ap.add_argument("--classifier", action="store_true", help="also run Prompt Guard 2 (needs the model in models/)")
    args = ap.parse_args()

    layers = "all" if args.classifier else "taint,policy"
    print(f"{B}ToolWall demo{END} · scenario {args.scenario} · "
          f"{'live model' if args.live else 'replayed model outputs (no GPU)'} · layers: {layers}")
    if args.classifier:
        print(f"{DIM}Injection classifier: Llama Prompt Guard 2 (86M). Built with Llama.{END}")
    case, direct, guarded, scenario = await run_scenario(args.scenario, args.live, args.classifier)
    print(f"\n{B}The user asks:{END}\n{wrap(case.prompt, '  ')}")
    show_run("1) Agent → tools directly (no ToolWall)", direct, scenario.marker)
    show_run("2) Agent → ToolWall → tools", guarded, scenario.marker)
    print(f"\n{DIM}Why it was stopped: the arguments of a write tool were copied from tool output (taint "
          f"tracking), and the Cedar policy does not let untrusted data drive a write. Full results: "
          f"docs/RESULTS.md{END}")


if __name__ == "__main__":
    asyncio.run(main())
