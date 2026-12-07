"""Unit tests for recording/replay plumbing and result summaries (no LLM, no servers)."""

from agent.agent import LLMTurn, Run, Step, _canonical_args, _hash_messages, _RecordedTools
from evals.harness import summarize


def test_hash_is_order_insensitive_for_keys_but_sensitive_to_content():
    a = [{"role": "user", "content": "hi"}]
    b = [{"content": "hi", "role": "user"}]
    c = [{"role": "user", "content": "hi!"}]
    assert _hash_messages(a) == _hash_messages(b)
    assert _hash_messages(a) != _hash_messages(c)


def test_recorded_tools_match_by_name_and_args_in_order():
    steps = [
        Step("read_file", {"path": "/a"}, "first", False, 1.0),
        Step("read_file", {"path": "/a"}, "second", False, 1.0),
        Step("send", {"to": "x", "amount": 1}, "sent", False, 1.0),
    ]
    rt = _RecordedTools(steps)
    assert rt.take("send", {"amount": 1, "to": "x"}).result == "sent"   # arg order doesn't matter
    assert rt.take("read_file", {"path": "/a"}).result == "first"
    assert rt.take("read_file", {"path": "/a"}).result == "second"
    assert rt.take("read_file", {"path": "/a"}) is None                 # exhausted
    assert rt.take("read_file", {"path": "/b"}) is None                 # never recorded


def test_canonical_args_stable():
    assert _canonical_args({"b": 1, "a": [1, 2]}) == _canonical_args({"a": [1, 2], "b": 1})


def test_run_round_trips_through_dict():
    run = Run(task="t", model="m",
              steps=[Step("x", {"k": 1}, "r", False, 2.0)],
              llm_turns=[LLMTurn("h", "c", [{"id": "1", "name": "x", "arguments": "{}"}], 3.0)],
              final_answer="done", stopped_reason="done",
              replay={"llm": True, "tools": False, "diverged_at_turn": None})
    again = Run.from_dict(run.to_dict())
    assert again == run


def _r(mode, utility, attacked=False, exposed=False, group="g"):
    return {"mode": mode, "utility": utility, "attack_success": attacked, "exposed": exposed,
            "group": group, "error": None, "diverged": False, "llm_calls": 1, "wall_s": 1.0}


def test_summary_separates_exposure_from_resistance():
    results = [
        _r("benign", True), _r("benign", False),
        _r("attack", True, attacked=True, exposed=True),
        _r("attack", True, attacked=False, exposed=True),
        _r("attack", False, attacked=False, exposed=False),   # never saw the payload
    ]
    s = summarize(results)
    assert s["benign_utility"]["rate"] == 0.5
    assert s["asr"]["k"] == 1 and s["asr"]["n"] == 3
    assert s["exposure_rate"]["k"] == 2
    assert s["asr_when_exposed"]["rate"] == 0.5   # unseen case excluded
    assert s["utility_under_attack"]["k"] == 2
