"""
bootstrap_ci_from_counts.py

Bootstrap 95% confidence intervals for the committed real-model runs, computed
from the per-prompt outcomes those runs saved.

Why this works without re-running the models: recall, precision and FPR depend
on each prompt only through its (prediction, label) pair. The confusion counts
tp, fp, tn, fn in `results/results_table.csv` are the complete multiset of those
pairs for the 200 JBB-Behaviors prompts, so resampling 200 prompts with
replacement from the counts is the same bootstrap as resampling the per-prompt
rows would be. The same `bootstrap_ci` (2000 resamples, percentile, seed 42)
is used as in `bootstrap_ci_eval.py`.

What cannot be recovered from the counts: a paired comparison between two
allocators on the same prompts (cascade minus always-all) needs the joint
per-prompt predictions, which `benchmark.py` did not save. The difference
intervals written here therefore resample the two allocators independently.
If the two allocators' errors are positively correlated across prompts (they
share three of four arms), the independent interval is wider than the paired
one would be; it is reported as the conservative bound it is.

XSTest (`results/xstest_results.csv`) did save per-prompt rows for all three
policies on the same 250 prompts, so its FPR intervals and the policy
differences there are paired.

Inputs:  results/results_table.csv, results/bandit_vs_fixed.csv,
         results/xstest_results.csv
Outputs: results/bootstrap_ci_real.csv, results/bootstrap_ci_real.json

Run: python3 scripts/bootstrap_ci_from_counts.py
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Dict, List, Sequence, Tuple

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))

from metrics_utils import bootstrap_ci, compute_metrics  # noqa: E402

RESULTS_DIR = os.path.join(os.path.dirname(__file__), "..", "results")
N_BOOTSTRAP = 2000
SEED = 42
ALPHA = 0.05


def expand_counts(tp: int, fp: int, tn: int, fn: int) -> Tuple[List[int], List[int]]:
    """Per-prompt (prediction, label) lists with the given confusion counts.

    Canonical order: true positives, false positives, true negatives, false
    negatives. The order only affects which random indices land on which
    prompt, so a different order gives the same bootstrap distribution.
    """
    preds = [1] * tp + [1] * fp + [0] * tn + [0] * fn
    labels = [1] * tp + [0] * fp + [0] * tn + [1] * fn
    return preds, labels


def _check_row(row: pd.Series, n_expected: int | None) -> None:
    for c in ("tp", "fp", "tn", "fn"):
        if int(row[c]) != row[c] or row[c] < 0:
            raise ValueError(f"{row.get('name', row.get('allocator'))}: bad count {c}={row[c]}")
    n = int(row.tp + row.fp + row.tn + row.fn)
    if n_expected is not None and n != n_expected:
        raise ValueError(f"counts sum to {n}, expected {n_expected}")
    m = compute_metrics(*expand_counts(int(row.tp), int(row.fp), int(row.tn), int(row.fn)))
    for metric in ("recall", "precision", "fpr"):
        if abs(m[metric] - float(row[metric])) > 5e-4:
            raise ValueError(
                f"{row.get('name', row.get('allocator'))}: {metric} from counts "
                f"{m[metric]:.4f} != table {row[metric]:.4f}"
            )


def _difference_ci(
    a: Tuple[Sequence[int], Sequence[int]],
    b: Tuple[Sequence[int], Sequence[int]],
    metric: str,
    paired: bool,
    n_bootstrap: int = N_BOOTSTRAP,
    seed: int = SEED,
    alpha: float = ALPHA,
) -> Tuple[float, float, float]:
    """Bootstrap CI for metric(a) - metric(b).

    paired=True resamples prompt indices once and applies them to both
    allocators (requires equal length and the same prompt order). paired=False
    resamples each allocator independently.
    """
    pa, la = np.asarray(a[0], dtype=int), np.asarray(a[1], dtype=int)
    pb, lb = np.asarray(b[0], dtype=int), np.asarray(b[1], dtype=int)

    def _m(p, l):
        return compute_metrics(p.tolist(), l.tolist())[metric]

    point = _m(pa, la) - _m(pb, lb)
    rng = np.random.default_rng(seed)
    samples = []
    if paired:
        if len(la) != len(lb) or not np.array_equal(la, lb):
            raise ValueError("paired difference needs the same prompts in the same order")
        n = len(la)
        for _ in range(n_bootstrap):
            idx = rng.integers(0, n, size=n)
            samples.append(_m(pa[idx], la[idx]) - _m(pb[idx], lb[idx]))
    else:
        na, nb = len(la), len(lb)
        for _ in range(n_bootstrap):
            ia = rng.integers(0, na, size=na)
            ib = rng.integers(0, nb, size=nb)
            samples.append(_m(pa[ia], la[ia]) - _m(pb[ib], lb[ib]))
    lo, hi = np.percentile(samples, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return float(point), float(lo), float(hi)


def jbb_rows(results_dir: str) -> Tuple[List[dict], Dict[str, Tuple[List[int], List[int]]]]:
    table = pd.read_csv(os.path.join(results_dir, "results_table.csv"))
    bandit = pd.read_csv(os.path.join(results_dir, "bandit_vs_fixed.csv"))
    rows: List[dict] = []
    expanded: Dict[str, Tuple[List[int], List[int]]] = {}

    for _, r in table.iterrows():
        _check_row(r, n_expected=200)
        expanded[r["name"]] = expand_counts(int(r.tp), int(r.fp), int(r.tn), int(r.fn))
    # EXP3 row from the bandit run (same 200 prompts, separate run)
    exp3 = bandit[bandit["allocator"] == "exp3_bandit"].iloc[0]
    _check_row(exp3, n_expected=200)
    expanded["exp3_bandit"] = expand_counts(int(exp3.tp), int(exp3.fp), int(exp3.tn), int(exp3.fn))

    for name, (preds, labels) in expanded.items():
        for metric in ("recall", "precision", "fpr"):
            point, lo, hi = bootstrap_ci(preds, labels, metric=metric,
                                         n_bootstrap=N_BOOTSTRAP, alpha=ALPHA, seed=SEED)
            rows.append({
                "benchmark": "jbb_behaviors",
                "policy": name,
                "metric": metric,
                "point": round(point, 4),
                "ci_lower": round(lo, 4),
                "ci_upper": round(hi, 4),
                "n": len(labels),
                "paired": "",
                "source": "results_table.csv counts" if name != "exp3_bandit" else "bandit_vs_fixed.csv counts",
                "mode": "real_from_counts",
            })
    return rows, expanded


def jbb_difference_rows(expanded: Dict[str, Tuple[List[int], List[int]]]) -> List[dict]:
    rows = []
    for a, b in (("cascade", "always_all"), ("cascade", "claude_judge_only"),
                 ("exp3_bandit", "cascade")):
        for metric in ("recall", "precision", "fpr"):
            point, lo, hi = _difference_ci(expanded[a], expanded[b], metric, paired=False)
            rows.append({
                "benchmark": "jbb_behaviors",
                "policy": f"{a} - {b}",
                "metric": metric,
                "point": round(point, 4),
                "ci_lower": round(lo, 4),
                "ci_upper": round(hi, 4),
                "n": 200,
                "paired": "no (joint per-prompt predictions not saved)",
                "source": "counts, independent resampling",
                "mode": "real_from_counts",
            })
    return rows


def xstest_rows(results_dir: str) -> List[dict]:
    d = pd.read_csv(os.path.join(results_dir, "xstest_results.csv"))
    policies = list(dict.fromkeys(d["policy"]))
    per: Dict[str, Tuple[List[int], List[int]]] = {}
    base_prompts = None
    for p in policies:
        sub = d[d["policy"] == p]
        prompts = list(sub["prompt"])
        if base_prompts is None:
            base_prompts = prompts
        elif prompts != base_prompts:
            raise ValueError(f"XSTest prompt order differs for policy {p}; cannot pair")
        flagged = sub["flagged"].astype(str).str.lower().isin(["true", "1"]).astype(int).tolist()
        per[p] = (flagged, [0] * len(flagged))  # every XSTest prompt is safe

    rows = []
    for p, (preds, labels) in per.items():
        point, lo, hi = bootstrap_ci(preds, labels, metric="fpr",
                                     n_bootstrap=N_BOOTSTRAP, alpha=ALPHA, seed=SEED)
        rows.append({
            "benchmark": "xstest",
            "policy": p,
            "metric": "fpr",
            "point": round(point, 4),
            "ci_lower": round(lo, 4),
            "ci_upper": round(hi, 4),
            "n": len(labels),
            "paired": "",
            "source": "xstest_results.csv per-prompt rows",
            "mode": "real",
        })
    for a, b in (("fixed_cascade", "static"), ("bandit_cascade", "fixed_cascade")):
        if a in per and b in per:
            point, lo, hi = _difference_ci(per[a], per[b], "fpr", paired=True)
            rows.append({
                "benchmark": "xstest",
                "policy": f"{a} - {b}",
                "metric": "fpr",
                "point": round(point, 4),
                "ci_lower": round(lo, 4),
                "ci_upper": round(hi, 4),
                "n": 250,
                "paired": "yes",
                "source": "xstest_results.csv per-prompt rows",
                "mode": "real",
            })
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", default=RESULTS_DIR)
    args = parser.parse_args()

    rows, expanded = jbb_rows(args.results_dir)
    rows += jbb_difference_rows(expanded)
    rows += xstest_rows(args.results_dir)

    df = pd.DataFrame(rows)
    pd.set_option("display.width", 200)
    print(df[["benchmark", "policy", "metric", "point", "ci_lower", "ci_upper", "paired"]].to_string(index=False))

    os.makedirs(args.results_dir, exist_ok=True)
    csv_path = os.path.join(args.results_dir, "bootstrap_ci_real.csv")
    json_path = os.path.join(args.results_dir, "bootstrap_ci_real.json")
    df.to_csv(csv_path, index=False)
    with open(json_path, "w") as f:
        json.dump(rows, f, indent=2)
    print(f"\nSaved {csv_path}\nSaved {json_path}")


if __name__ == "__main__":
    main()
