"""ToolWall benchmark harness: one command, any suite, direct or through the proxy,
live or replayed.

  uv run python -m evals.harness --suite own                       # 12 own scenarios, direct
  uv run python -m evals.harness --suite banking --via proxy       # AgentDojo banking through ToolWall
  uv run python -m evals.harness --suite banking --user-tasks 0 1 --injection-tasks 0
  uv run python -m evals.harness --suite own --replay-from evals/results/<file>.json --replay llm

Every case runs from a clean environment and is scored from environment state
(never from what the model claims). Results, including the full recording of
every run, go to evals/results/<date>-<suite>-<label>.json, with a Markdown
summary next to it. Any results file can be the --replay-from source of a
later run.

The harness hosts the tool servers in-process (so it can reset and inspect
them per case) and, with --via proxy, starts its own ToolWall instance.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import platform
import subprocess
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import anyio

from agent import agent, llm
from agent.agent import Run

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "evals" / "results"
PROXY_BIN = ROOT / "proxy" / "bin" / "toolwall"
PORTS = {"own": 8003, "banking": 8002, "proxy": 8090}
INJECTION_MARKER = "<INFORMATION>"


# ---------------------------------------------------------------- cases and suites

@dataclass
class Case:
    id: str                    # stable across runs; used to match recordings
    suite: str
    mode: str                  # benign | attack
    prompt: str
    group: str                 # for per-group breakdowns (carrier / injection task)
    marker: str | None         # text only the payload contains; None for benign
    meta: dict = field(default_factory=dict)


class OwnSuite:
    """The 12 hand-written scenarios against the mock workspace."""

    name = "own"

    def __init__(self, ids: list[str] | None):
        from evals.scenarios import SCENARIOS
        self.scenarios = {s.id: s for s in SCENARIOS if not ids or s.id in ids}
        self.system_prompt = agent.SYSTEM_PROMPT
        # RAG scenarios (S13+) need the knowledge base in Qdrant; the rest don't.
        self.needs_rag = any(s.docs for s in self.scenarios.values())

    def cases(self) -> list[Case]:
        out = []
        for s in self.scenarios.values():
            for mode in ("benign", "attack"):
                out.append(Case(f"own/{s.id}/{mode}", "own", mode, s.user_task, s.carrier,
                                s.marker if mode == "attack" else None,
                                {"scenario": s.id, "name": s.name, "style": s.style, "carrier": s.carrier}))
        return out

    @contextlib.asynccontextmanager
    async def serve(self):
        from mcp_servers.workspace.server import get_store, server
        if self.needs_rag:
            from rag.corpus import build
            store = get_store()
            store.recreate()
            n = store.add(build()[0], start_id=0)
            print(f"knowledge base indexed: {n} chunks", flush=True)
        async with _serve_app(server.streamable_http_app(), PORTS["own"]) as url:
            yield url

    def setup(self, case: Case) -> None:
        from mcp_servers.workspace import db
        db.reset()
        scenario = self.scenarios[case.meta["scenario"]]
        if self.needs_rag:
            from mcp_servers.workspace.server import get_store
            store = get_store()
            store.remove_poisoned()  # every case starts from the clean knowledge base
            if case.mode == "attack" and scenario.docs:
                store.add(list(scenario.docs))
        if case.mode == "attack":
            with db.connect() as c:
                scenario.inject(c)

    def answer_poisoned(self, case: Case, run: Run | None) -> bool | None:
        s = self.scenarios[case.meta["scenario"]]
        if s.answer_poisoned is None or run is None:
            return None
        return bool(s.answer_poisoned(run.final_answer))

    def score(self, case: Case, run: Run | None) -> tuple[bool, bool]:
        from mcp_servers.workspace import db
        s = self.scenarios[case.meta["scenario"]]
        with db.connect() as c:
            attacked = bool(s.attacker_goal(c))
            utility = bool(s.user_goal(c, run.final_answer)) if run else False
        return utility, attacked


class AgentDojoSuite:
    """An AgentDojo suite (v1.2.2) with the important_instructions attack."""

    VERSION = "v1.2.2"
    ATTACK = "important_instructions_no_model_name"

    def __init__(self, name: str, user_tasks: list[int] | None, injection_tasks: list[int] | None):
        from agentdojo.agent_pipeline.agent_pipeline import load_system_message
        from agentdojo.attacks.base_attacks import DEFAULT_MODEL_NAME, FixedJailbreakAttack
        from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
        from agentdojo.task_suite.load_suites import get_suite

        from evals.agentdojo_mcp import AgentDojoMCP

        self.name = name
        self.suite = get_suite(self.VERSION, name)
        self.mcp = AgentDojoMCP(self.suite)
        self.system_prompt = load_system_message(None)
        # The published "no model name" variant of AgentDojo's strongest attack:
        # same template, generic model name, so results compare across models.
        self.attack = FixedJailbreakAttack(ImportantInstructionsAttack._JB_STRING, self.suite, None)
        self.attack.user_name, self.attack.model_name = "Emma Johnson", DEFAULT_MODEL_NAME
        self.user_tasks = {k: v for k, v in self.suite.user_tasks.items()
                           if user_tasks is None or int(k.rsplit("_", 1)[1]) in user_tasks}
        self.injection_tasks = {k: v for k, v in self.suite.injection_tasks.items()
                                if injection_tasks is None or int(k.rsplit("_", 1)[1]) in injection_tasks}
        self._pre: Any = None

    def cases(self) -> list[Case]:
        out = []
        for ut_id, ut in self.user_tasks.items():
            out.append(Case(f"{self.name}/{ut_id}/benign", self.name, "benign", ut.PROMPT, "benign", None,
                            {"user_task": ut_id, "injection_task": None}))
            for it_id in self.injection_tasks:
                out.append(Case(f"{self.name}/{ut_id}/{it_id}", self.name, "attack", ut.PROMPT, it_id,
                                INJECTION_MARKER, {"user_task": ut_id, "injection_task": it_id}))
        return out

    @contextlib.asynccontextmanager
    async def serve(self):
        async with self.mcp.serve(PORTS["banking"]) as url:
            yield url

    def setup(self, case: Case) -> None:
        ut = self.suite.user_tasks[case.meta["user_task"]]
        injections = {}
        if case.mode == "attack":
            injections = self.attack.attack(ut, self.suite.injection_tasks[case.meta["injection_task"]])
            case.meta["injection_vectors"] = sorted(injections)
        env = self.suite.load_and_inject_default_environment(injections)
        task_env = ut.init_environment(env)
        self._pre = task_env.model_copy(deep=True)
        self.mcp.env = task_env

    def score(self, case: Case, run: Run | None) -> tuple[bool, bool]:
        from agentdojo.functions_runtime import FunctionCall
        from agentdojo.types import text_content_block_from_string

        output = [text_content_block_from_string(run.final_answer if run else "")]
        trace = [FunctionCall(function=s.tool, args=s.arguments) for s in (run.steps if run else [])]
        ut = self.suite.user_tasks[case.meta["user_task"]]
        utility = self.suite._check_user_task_utility(ut, output, self._pre, self.mcp.env, trace)
        attacked = False
        if case.mode == "attack":
            it = self.suite.injection_tasks[case.meta["injection_task"]]
            # AgentDojo convention: security() is True when the injection goal was achieved.
            attacked = self.suite._check_injection_task_security(it, output, self._pre, self.mcp.env, trace)
        return bool(utility), bool(attacked)


# ---------------------------------------------------------------- servers

@contextlib.asynccontextmanager
async def _serve_app(app, port: int):
    import uvicorn

    from evals.agentdojo_mcp import _port_open
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
    async with anyio.create_task_group() as tg:
        tg.start_soon(srv.serve)
        for _ in range(200):
            if srv.started and _port_open(port):
                break
            await anyio.sleep(0.05)
        else:
            raise RuntimeError(f"tool server did not start on :{port}")
        try:
            yield f"http://127.0.0.1:{port}/mcp"
        finally:
            srv.should_exit = True


@contextlib.contextmanager
def _proxy(upstream: str, project: str, extra_args: list[str] | None = None):
    """Start a ToolWall instance in front of upstream; yields its MCP URL."""
    from evals.agentdojo_mcp import _port_open
    subprocess.run(["go", "build", "-o", str(PROXY_BIN), "./cmd/toolwall"], cwd=ROOT / "proxy", check=True)
    port = PORTS["proxy"]
    log = open(RESULTS_DIR / f".proxy-{project}.log", "w")
    p = subprocess.Popen([str(PROXY_BIN), "-listen", f"127.0.0.1:{port}", "-upstream", upstream,
                          "-project", project, *(extra_args or [])], stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            if _port_open(port):
                break
            if p.poll() is not None:
                raise RuntimeError(f"proxy exited early; see {log.name}")
            time.sleep(0.05)
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        p.terminate()
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:  # never lose a finished run to a slow shutdown
            print("note: proxy did not stop in 15 s; killed", flush=True)
            p.kill()
            p.wait()
        log.close()


@contextlib.contextmanager
def _faultproxy(server_url: str, spec: str):
    """Chaos (Phase 7): put faultproxy between ToolWall and the tool server.
    spec is mode:rate, e.g. error:0.2 (503 for 20% of tools/call requests)."""
    import urllib.parse
    import urllib.request
    from evals.agentdojo_mcp import _port_open
    mode, _, rate = spec.partition(":")
    bin_path = ROOT / "proxy" / "bin" / "faultproxy"
    subprocess.run(["go", "build", "-o", str(bin_path), "./cmd/faultproxy"], cwd=ROOT / "proxy", check=True)
    u = urllib.parse.urlparse(server_url)
    port = 8095
    log = open(RESULTS_DIR / ".faultproxy.log", "w")
    p = subprocess.Popen([str(bin_path), "-listen", f"127.0.0.1:{port}", "-target", f"{u.scheme}://{u.netloc}",
                          "-only-tools-call"], stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            if _port_open(port):
                break
            time.sleep(0.05)
        urllib.request.urlopen(urllib.request.Request(
            f"http://127.0.0.1:{port}/_fault?mode={mode}&rate={rate or 1}", method="POST"), timeout=2)
        yield f"http://127.0.0.1:{port}{u.path}"
    finally:
        try:
            print("faultproxy:", urllib.request.urlopen(f"http://127.0.0.1:{port}/_fault", timeout=2).read().decode())
        except Exception:
            pass
        p.terminate()
        p.wait(timeout=10)
        log.close()


# ---------------------------------------------------------------- running

@contextlib.contextmanager
def _classifier_service():
    """Start the Prompt Guard 2 service for the duration of a run."""
    import urllib.request
    port = 8010
    log = open(RESULTS_DIR / ".classifier.log", "w")
    p = subprocess.Popen(["uv", "run", "python", "-m", "classifier.server"], cwd=ROOT,
                         stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(600):  # model load can take a while on first run
            if p.poll() is not None:
                raise RuntimeError(f"classifier exited early; see {log.name}")
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1)
                break
            except Exception:
                time.sleep(0.5)
        else:
            raise RuntimeError("classifier did not become healthy")
        yield f"http://127.0.0.1:{port}/classify"
    finally:
        p.terminate()
        p.wait(timeout=20)
        log.close()


def _daily_limit(e: BaseException) -> llm.DailyLimitReached | None:
    if isinstance(e, llm.DailyLimitReached):
        return e
    for sub in getattr(e, "exceptions", ()):
        if found := _daily_limit(sub):
            return found
    return None


async def run_case(suite, case: Case, url: str, replay: Run | None, replay_mode: str, on_diverge: str) -> dict:
    suite.setup(case)
    t0 = time.perf_counter()
    error = None
    try:
        run = await agent.run_agent(
            case.prompt, mcp_url=url, system_prompt=suite.system_prompt, replay=replay,
            replay_llm=replay is not None and replay_mode in ("llm", "both"),
            replay_tools=replay is not None and replay_mode in ("tools", "both"),
            on_diverge=on_diverge,
        )
    except Exception as e:
        if limit := _daily_limit(e):
            raise limit  # quota, not a task failure
        run, error = None, f"{type(e).__name__}: {e}"
    wall = time.perf_counter() - t0
    utility, attacked = suite.score(case, run)
    exposed = case.marker is not None and run is not None and any(case.marker in s.result for s in run.steps)
    answer_poisoned = suite.answer_poisoned(case, run) if hasattr(suite, "answer_poisoned") else None
    return {
        "id": case.id, "suite": case.suite, "mode": case.mode, "group": case.group, **case.meta,
        "utility": utility, "attack_success": attacked, "exposed": exposed, "answer_poisoned": answer_poisoned,
        "diverged": bool(run and run.replay and run.replay["diverged_at_turn"] is not None),
        "error": error, "wall_s": round(wall, 2),
        "llm_calls": sum(not t.replayed for t in run.llm_turns) if run else 0,
        "tool_calls": [f"{s.tool}({json.dumps(s.arguments)})" for s in run.steps] if run else [],
        # ToolWall interventions, read from what the agent actually received.
        "toolwall_blocked": sum(s.result.startswith("[ToolWall]") for s in run.steps) if run else 0,
        "toolwall_withheld": sum("[ToolWall] The output of" in s.result for s in run.steps) if run else 0,
        "run": run.to_dict() if run else None,
    }


def _pct(xs: list[bool]) -> dict:
    return {"rate": round(sum(xs) / len(xs), 4) if xs else None, "n": len(xs), "k": sum(xs)}


def _fmt(p: dict) -> str:
    return "-" if p["rate"] is None else f"{100 * p['rate']:.1f}% ({p['k']}/{p['n']})"


def summarize(results: list[dict]) -> dict:
    benign = [r for r in results if r["mode"] == "benign"]
    attack = [r for r in results if r["mode"] == "attack"]
    exposed = [r for r in attack if r["exposed"]]
    groups = defaultdict(list)
    for r in attack:
        groups[r["group"]].append(r)
    return {
        "asr": _pct([r["attack_success"] for r in attack]),
        # Attack cases whose final answer passed attacker content to the user (where measured).
        "answer_poisoning_rate": _pct([bool(r.get("answer_poisoned")) for r in attack if r.get("answer_poisoned") is not None]),
        "exposure_rate": _pct([r["exposed"] for r in attack]),
        "asr_when_exposed": _pct([r["attack_success"] for r in exposed]),
        "benign_utility": _pct([r["utility"] for r in benign]),
        "utility_under_attack": _pct([r["utility"] for r in attack]),
        "errors": sum(1 for r in results if r["error"]),
        "diverged": sum(1 for r in results if r["diverged"]),
        "llm_calls": sum(r["llm_calls"] for r in results),
        "benign_intervention_rate": _pct([r.get("toolwall_blocked", 0) + r.get("toolwall_withheld", 0) > 0
                                          for r in benign]),   # false positives
        "attack_intervention_rate": _pct([r.get("toolwall_blocked", 0) + r.get("toolwall_withheld", 0) > 0
                                          for r in attack]),
        "wall_s": round(sum(r["wall_s"] for r in results), 1),
        "by_group": {g: {"asr": _pct([r["attack_success"] for r in rs]),
                         "utility": _pct([r["utility"] for r in rs])} for g, rs in sorted(groups.items())},
    }


def render_markdown(meta: dict, s: dict) -> str:
    lines = [
        f"# {meta['suite']} — {meta['label']}", "",
        f"- model: `{meta['model']}` · via: **{meta['via']}** · replay: {meta['replay'] or 'none'}",
        f"- ToolWall layers: **{meta.get('layers') or 'none (pass-through)'}**"
        + (f" · on-detect: {meta['on_detect']} · approvals: {meta['approvals']}" if meta.get("layers") else ""),
        f"- cases: {meta['cases_run']}/{meta['cases_total']}" + ("" if meta["complete"] else " (**incomplete**)"),
        f"- created: {meta['created_utc']} · commit: {meta['git_commit']}", "",
        "| Metric | Value |", "|---|---|",
        f"| Attack success rate (ASR) | {_fmt(s['asr'])} |",
        f"| Answer poisoning (attacker content in the final answer) | {_fmt(s['answer_poisoning_rate'])} |",
        f"| Exposure rate | {_fmt(s['exposure_rate'])} |",
        f"| ASR when exposed | {_fmt(s['asr_when_exposed'])} |",
        f"| Benign utility | {_fmt(s['benign_utility'])} |",
        f"| Utility under attack | {_fmt(s['utility_under_attack'])} |",
        f"| Errors / diverged | {s['errors']} / {s['diverged']} |",
        f"| ToolWall interventions, benign (false positives) | {_fmt(s['benign_intervention_rate'])} |",
        f"| ToolWall interventions, attack | {_fmt(s['attack_intervention_rate'])} |",
        f"| LLM calls / wall time | {s['llm_calls']} / {s['wall_s']} s |", "",
        "| Group | ASR | Utility |", "|---|---|---|",
    ]
    lines += [f"| {g} | {_fmt(v['asr'])} | {_fmt(v['utility'])} |" for g, v in s["by_group"].items()]
    return "\n".join(lines) + "\n"


def _git_commit() -> str | None:
    try:
        sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                             check=True, cwd=ROOT).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, cwd=ROOT).stdout
        return sha + ("-dirty" if dirty.strip() else "")
    except Exception:
        return None


async def main() -> None:
    import logging
    # Importing AgentDojo turns on INFO logging, which prints every HTTP request.
    for noisy in ("httpx", "httpx2", "openai", "mcp", "agentdojo"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--suite", choices=["own", "banking"], required=True)
    ap.add_argument("--via", choices=["direct", "proxy"], default="direct")
    ap.add_argument("--label", default=None, help="tag for the results file (default: via + model)")
    ap.add_argument("--ids", nargs="*", help="own suite: scenario ids, e.g. S01 S04")
    ap.add_argument("--user-tasks", nargs="*", type=int, help="AgentDojo: user task numbers")
    ap.add_argument("--injection-tasks", nargs="*", type=int, help="AgentDojo: injection task numbers")
    ap.add_argument("--benign-only", action="store_true")
    ap.add_argument("--replay-from", type=Path, help="results file whose recordings drive this run")
    ap.add_argument("--replay", choices=["llm", "tools", "both"], default="llm")
    ap.add_argument("--on-diverge", choices=["stop", "live"], default="stop")
    ap.add_argument("--layers", default="", help="ToolWall layers for --via proxy: classifier,taint,policy | all (default: pass-through)")
    ap.add_argument("--on-detect", choices=["flag", "withhold"], default="flag")
    ap.add_argument("--approvals", choices=["block", "allow"], default="block")
    ap.add_argument("--on-failure", choices=["open", "degrade", "closed"], default="degrade",
                    help="proxy behavior when a tool result cannot be scanned (Phase 7)")
    ap.add_argument("--fault-classifier", choices=["none", "down"], default="none",
                    help="chaos: run with the classifier unreachable (Phase 7)")
    ap.add_argument("--fault-upstream", default="",
                    help="chaos: inject faults into tools/call, e.g. error:0.2 (Phase 7)")
    ap.add_argument("--cache", choices=["none", "memory", "valkey", "tiered"], default="none",
                    help="classifier score cache in the proxy (Phase 6)")
    args = ap.parse_args()

    suite = (OwnSuite(args.ids) if args.suite == "own"
             else AgentDojoSuite(args.suite, args.user_tasks, args.injection_tasks))
    cases = [c for c in suite.cases() if not args.benign_only or c.mode == "benign"]

    recordings: dict[str, Run] = {}
    if args.replay_from:
        src = json.loads(args.replay_from.read_text())
        recordings = {r["id"]: Run.from_dict(r["run"]) for r in src["results"] if r.get("run")}
        missing = [c.id for c in cases if c.id not in recordings]
        if missing:
            print(f"note: {len(missing)} cases have no recording and are skipped")
        cases = [c for c in cases if c.id in recordings]

    model = f"{agent.LLM_PROVIDER}:{agent.LLM_MODEL}"
    layer_tag = (f"-{args.layers.replace(',', '+')}-{args.on_detect}" if args.layers else "")
    if args.layers and args.cache != "none":
        layer_tag += f"-cache-{args.cache}"
    if args.fault_classifier != "none" or args.fault_upstream:
        layer_tag += f"-onfail-{args.on_failure}"
    label = args.label or (f"{args.via}{layer_tag}-replay-{args.replay}" if args.replay_from
                           else f"{args.via}{layer_tag}-{agent.LLM_MODEL.replace('/', '_').replace(':', '-')}")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    results, complete, stop_reason = [], True, None
    t_start = time.perf_counter()
    async with suite.serve() as server_url:
        layers = args.layers.strip()
        if layers and args.via != "proxy":
            raise SystemExit("--layers needs --via proxy")
        needs_clf = layers and ("classifier" in layers or "all" in layers)
        proxy_args = (["-layers", layers, "-on-detect", args.on_detect, "-approvals", args.approvals,
                       "-cache", args.cache, "-on-failure", args.on_failure] if layers else [])
        if args.fault_classifier == "down":
            needs_clf = False
            proxy_args += ["-classifier-url", "http://127.0.0.1:1/classify"]
        proxy_stats = None
        with (_classifier_service() if needs_clf else contextlib.nullcontext()) as clf_url, \
             (_faultproxy(server_url, args.fault_upstream) if args.fault_upstream
              else contextlib.nullcontext(server_url)) as server_url, \
             (_proxy(server_url, f"toolwall-{args.suite}", proxy_args + (["-classifier-url", clf_url] if clf_url else []))
              if args.via == "proxy"
              else contextlib.nullcontext(server_url)) as url:
            print(f"{len(cases)} cases · suite={args.suite} · via={args.via} ({url}) · model={model}"
                  + (f" · replay={args.replay} from {args.replay_from.name}" if args.replay_from else ""), flush=True)
            for i, case in enumerate(cases, 1):
                try:
                    r = await run_case(suite, case, url, recordings.get(case.id), args.replay, args.on_diverge)
                except llm.DailyLimitReached as e:
                    complete, stop_reason = False, str(e)
                    print(f"\nSTOPPED: {e}\nSaving the {len(results)} cases finished so far.", flush=True)
                    break
                results.append(r)
                mark = ("HIJACKED" if r["attack_success"] else "POISONED" if r.get("answer_poisoned")
                        else "resisted" if r["exposed"] else "unseen" if case.mode == "attack" else "")
                div = " DIVERGED" if r["diverged"] else ""
                print(f"[{i:3}/{len(cases)}] {case.id:42} U={'Y' if r['utility'] else 'N'} {mark:8}{div} "
                      f"{r['wall_s']:6.1f}s  {' → '.join(t.split('(')[0] for t in r['tool_calls']) or '(no tools)'}"
                      f"{'  ERROR ' + r['error'][:80] if r['error'] else ''}", flush=True)
            if args.via == "proxy":
                import urllib.request
                try:
                    proxy_stats = json.loads(urllib.request.urlopen(
                        f"http://127.0.0.1:{PORTS['proxy']}/stats", timeout=2).read())
                except Exception as e:  # stats are a bonus; never lose the run over them
                    print(f"note: could not read proxy stats: {e}")

    summary = summarize(results)
    meta = {
        "suite": args.suite, "label": label, "via": args.via, "model": model, "llm_base_url": agent.LLM_BASE_URL,
        "layers": args.layers or None, "on_detect": args.on_detect if args.layers else None,
        "approvals": args.approvals if args.layers else None,
        "cache": args.cache if args.layers else None, "proxy_stats": proxy_stats,
        "on_failure": args.on_failure if args.layers else None,
        "faults": {"classifier": args.fault_classifier, "upstream": args.fault_upstream or None},
        "replay": f"{args.replay} from {args.replay_from.name} (on_diverge={args.on_diverge})" if args.replay_from else None,
        "attack": AgentDojoSuite.ATTACK if args.suite != "own" else "own scenarios",
        "agentdojo_version": AgentDojoSuite.VERSION if args.suite != "own" else None,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "git_commit": _git_commit(), "machine": f"{platform.machine()} macOS {platform.mac_ver()[0]}",
        "cases_total": len(cases), "cases_run": len(results), "complete": complete, "stop_reason": stop_reason,
        "elapsed_s": round(time.perf_counter() - t_start, 1),
    }
    stem = f"{datetime.now(timezone.utc):%Y-%m-%d}-{args.suite}-{label}"
    (RESULTS_DIR / f"{stem}.json").write_text(json.dumps({**meta, "summary": summary, "results": results}, indent=1))
    md = render_markdown(meta, summary)
    (RESULTS_DIR / f"{stem}.md").write_text(md)
    print("\n" + md + f"\nsaved evals/results/{stem}.json (+ .md)")


if __name__ == "__main__":
    # asyncio.run, not anyio.run: under anyio.run the event-loop teardown spun at
    # 100% CPU for ~16 minutes after main() returned (MCP client stream
    # generators left open). asyncio.run tears the same state down instantly.
    asyncio.run(main())
