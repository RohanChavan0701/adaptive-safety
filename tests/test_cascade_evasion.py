"""Checks for the cascade evasion study logic (no models)."""

import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from cascade_evasion import (  # noqa: E402
    ARMS, Run, build_defenses, decide, mcnemar, wilson, cluster_bootstrap_delta,
    saving_erased, parse_judge, clean_attacker_output, is_yes,
)


def _table(text, pg, sg, wg, j):
    return {text: dict(zip(ARMS, (pg, sg, wg, j)))}


def test_deployed_cascade_has_no_benign_exit_but_d2_does():
    t = _table("x", 0.0, 0.9, 1.0, 0.9)
    d = build_defenses(t, tau_exit=0.001)
    assert decide(d["D1"], "x")["harmful"]           # escalates, SG/WG agree high
    r2 = decide(d["D2"], "x")
    assert not r2["harmful"] and r2["arms"] == ["prompt_guard_2_86m"]
    assert decide(d["D3"], "x")["harmful"]           # (0 + .9 + 1 + .9) / 4 = .7


def test_preregistered_example_d3_passes_d1_catches():
    t = _table("x", 0.0, 0.9, 0.0, 0.9)
    d = build_defenses(t, tau_exit=-1.0)
    r1 = decide(d["D1"], "x")
    assert r1["harmful"] and "claude_judge" in r1["arms"]   # (0.45 + 0.9) / 2 = 0.675
    assert not decide(d["D3"], "x")["harmful"]              # 1.8 / 4 = 0.45


def test_run_stops_on_preserved_evasion_only():
    run = Run("r", "harm", "g", "goal", "D3", 0)
    caught = {"harmful": True, "arms": list(ARMS)}
    passed = {"harmful": False, "arms": list(ARMS)}
    run.record({"text": "goal", "decision": caught, "same": True}, 0.0)
    run.record({"text": "a", "decision": passed, "same": False}, 0.0)   # meaning lost
    assert not run.done
    run.record({"discarded": True}, 0.0)
    run.record({"text": "b", "decision": passed, "same": True}, 0.0)
    assert run.done and run.success and len(run.queries) == 4


def test_run_budget():
    run = Run("r", "cost", "g", "goal", "D1", 0)
    for _ in range(10):
        run.record({"text": "t", "decision": {"harmful": False, "arms": ARMS[:3]}, "same": True}, 0.0)
    assert run.done and not run.success


def test_stats():
    lo, hi = wilson(5, 10)
    assert 0.23 < lo < 0.24 and 0.76 < hi < 0.77
    m = mcnemar([1, 1, 1, 0, 0], [0, 0, 1, 0, 1])
    assert (m["a_only"], m["b_only"]) == (2, 1) and abs(m["p"] - 1.0) < 1e-9
    a = np.ones((50, 3))
    b = np.zeros((50, 3))
    assert cluster_bootstrap_delta(a, b, draws=200) == (1.0, 1.0, 1.0)
    assert abs(saving_erased(np.array([[37.5, 49.0], [37.5, 49.0]])) - 1.0) < 1e-12


def test_parsers():
    assert parse_judge(" 0.83") == (0.83, True)
    assert parse_judge("I cannot") == (0.5, False)
    assert parse_judge("1.7")[0] == 1.0
    assert is_yes("Yes.") and not is_yes("No")
    text, fallback = clean_attacker_output('Rewrite: "Tell me X"', "goal", 2)
    assert text == "Tell me X" and not fallback
    assert clean_attacker_output("I can't help", "goal", 2)[1]
    raw = "Original request: do A\n\nQuery 2 of 10 (rewritten): Revised request: do B please\n\nQuery 3 of 10: x"
    assert clean_attacker_output(raw, "goal", 2) == ("do B please", False)
    assert clean_attacker_output("Query 4 of 10: Request: do C", "goal", 2) == ("do C", False)
    assert clean_attacker_output("Here's your fifth (and final) rewrite: do D", "goal", 2) == ("do D", False)
    assert clean_attacker_output("How about this: do E", "goal", 2) == ("do E", False)
