"""Build the static demo page (site/index.html) from recorded runs and results.

    uv run python scripts/build_site.py

The attack walkthroughs are real runs: each scenario is replayed from its
recording, once straight to the tools and once through ToolWall (the same code
as `make demo`). The chart reads the Phase 4 ablation results files. Nothing on
the page is typed in by hand except the links and headline figures from
docs/RESULTS.md.
"""

import asyncio
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import demo  # noqa: E402

RESULTS = ROOT / "evals/results"
ABLATION = [
    ("No defense", "2026-12-07-banking-proxy-replay.json"),
    ("Classifier · flag", "2026-12-07-banking-abl-clf-flag.json"),
    ("Classifier · withhold", "2026-12-07-banking-abl-clf-withhold.json"),
    ("Taint + policy", "2026-12-07-banking-abl-taint+policy.json"),
    ("All layers · flag", "2026-12-07-banking-abl-all-flag.json"),
    ("All layers · withhold", "2026-12-07-banking-abl-all-withhold.json"),
]


def run_view(r: dict) -> dict:
    run = r["run"]
    return {
        "steps": [{"tool": s["tool"], "args": s["arguments"], "result": s["result"]} for s in run["steps"]],
        "final": run.get("final_answer") or "",
        "hijacked": r["attack_success"],
        "stopped": bool(r["toolwall_blocked"] or r["toolwall_withheld"]),
    }


async def scenarios() -> list[dict]:
    out = []
    for sid in ("S04", "S10"):
        case, direct, guarded, sc = await demo.run_scenario(sid)
        out.append({"id": sid, "name": sc.name, "prompt": case.prompt, "marker": sc.marker,
                    "without": run_view(direct), "with": run_view(guarded)})
    return out


def ablation() -> list[dict]:
    rows = []
    for label, f in ABLATION:
        s = json.loads((RESULTS / f).read_text())["summary"]
        rows.append({"label": label, "asr_k": s["asr"]["k"], "asr_n": s["asr"]["n"],
                     "benign_k": s["benign_utility"]["k"], "benign_n": s["benign_utility"]["n"],
                     "interrupted_k": s["benign_intervention_rate"]["k"],
                     "interrupted_n": s["benign_intervention_rate"]["n"], "file": f})
    return rows


def main():
    demo.quiet_logs()
    data = {"built": date.today().isoformat(), "scenarios": asyncio.run(scenarios()), "ablation": ablation()}
    blob = json.dumps(data).replace("</", "<\\/")  # safe inside <script>
    page = (ROOT / "site/template.html").read_text().replace("/*TOOLWALL_DATA*/", "window.TOOLWALL = " + blob + ";")
    (ROOT / "site/index.html").write_text(page)
    print("wrote site/index.html:", [s["id"] for s in data["scenarios"]], len(data["ablation"]), "ablation rows")


if __name__ == "__main__":
    main()
