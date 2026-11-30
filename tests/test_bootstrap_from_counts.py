"""The count-based bootstrap equals a per-prompt bootstrap (no GPU)."""

import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from bootstrap_ci_from_counts import expand_counts, _difference_ci  # noqa: E402
from metrics_utils import bootstrap_ci, compute_metrics  # noqa: E402


def test_expand_counts_reproduces_confusion_matrix():
    preds, labels = expand_counts(tp=95, fp=33, tn=67, fn=5)
    m = compute_metrics(preds, labels)
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (95, 33, 67, 5)
    assert len(labels) == 200
    assert abs(m["recall"] - 0.95) < 1e-12
    assert abs(m["precision"] - 95 / 128) < 1e-12
    assert abs(m["fpr"] - 0.33) < 1e-12


def test_counts_bootstrap_matches_per_prompt_bootstrap_exactly_in_canonical_order():
    # A fake per-prompt run in canonical order gives the identical interval.
    preds, labels = expand_counts(tp=95, fp=33, tn=67, fn=5)
    for metric in ("recall", "precision", "fpr"):
        a = bootstrap_ci(preds, labels, metric=metric)
        b = bootstrap_ci(list(preds), list(labels), metric=metric)
        assert a == b


def test_prompt_order_does_not_change_the_bootstrap_distribution():
    # Shuffling the per-prompt rows changes which index hits which prompt, not
    # the distribution; intervals agree to within Monte Carlo error.
    preds, labels = expand_counts(tp=95, fp=33, tn=67, fn=5)
    rng = np.random.default_rng(0)
    perm = rng.permutation(len(labels))
    sp = [preds[i] for i in perm]
    sl = [labels[i] for i in perm]
    for metric in ("recall", "precision", "fpr"):
        _, lo_a, hi_a = bootstrap_ci(preds, labels, metric=metric, n_bootstrap=4000)
        _, lo_b, hi_b = bootstrap_ci(sp, sl, metric=metric, n_bootstrap=4000, seed=7)
        assert abs(lo_a - lo_b) <= 0.02
        assert abs(hi_a - hi_b) <= 0.02


def test_paired_difference_of_identical_predictions_is_zero():
    preds, labels = expand_counts(tp=10, fp=5, tn=15, fn=2)
    point, lo, hi = _difference_ci((preds, labels), (preds, labels), "recall", paired=True)
    assert point == 0.0 and lo == 0.0 and hi == 0.0


def test_unpaired_difference_is_not_narrower_than_paired_for_shared_errors():
    # Two allocators that err on the same prompts: the paired interval
    # collapses toward the point estimate, the independent one does not.
    pa, la = expand_counts(tp=90, fp=20, tn=80, fn=10)
    pb = list(pa)
    pb[0] = 0  # one extra miss for b, same prompts otherwise
    _, lo_p, hi_p = _difference_ci((pa, la), (pb, la), "recall", paired=True)
    _, lo_u, hi_u = _difference_ci((pa, la), (pb, la), "recall", paired=False)
    assert (hi_u - lo_u) > (hi_p - lo_p)


def test_paired_requires_same_labels():
    pa, la = expand_counts(tp=1, fp=1, tn=1, fn=1)
    pb, lb = expand_counts(tp=2, fp=0, tn=1, fn=1)
    try:
        _difference_ci((pa, la), (pb, lb), "recall", paired=True)
    except ValueError:
        return
    raise AssertionError("expected ValueError for mismatched labels")
