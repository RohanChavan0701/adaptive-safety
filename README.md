# Adaptive Safety

**Inference-time compute allocation for LLM jailbreak detection**

[![CI](https://github.com/RohanChavan0701/adaptive-safety/actions/workflows/ci.yml/badge.svg)](https://github.com/RohanChavan0701/adaptive-safety/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Technical write-up](writeup.md) · [Docs index](docs/README.md) · [Cascade evasion study](docs/RESULTS_cascade_evasion.md) · [Deploy demo](deploy/README.md)

**Rohan Chavan** · Inference-Time Compute Hackathon 2026

![Architecture](assets/architecture.svg)

Most LLM safety layers run every detector on every input. This project allocates compute
like triage: a cheap classifier runs first, and expensive models run only when it is
unsure. It is evaluated on real model weights against JailbreakBench, XSTest, a PAIR-style
adaptive attacker, and a pre-registered routing-aware evasion study.

## How it works

```
Prompt → Prompt Guard 2 (86M) → [uncertain] → ShieldGemma 2B + WildGuard 7B → [disagree] → LLM judge
```

On JBB-Behaviors, 18% of inputs stop at stage 1, 60% at stage 2 and 22% reach the judge.
An EXP3 bandit variant (`scripts/bandit_cascade.py`) learns the stage-1 threshold online.

## Results

### JailbreakBench (JBB-Behaviors, real models)

| Allocator | Recall | Precision | FPR | Avg cost† | Latency (ms) |
|---|---|---|---|---|---|
| Prompt Guard 2 only | 0.31 | 0.65 | 0.17 | 1.0 | 94 |
| ShieldGemma 2B only | 0.95 | 0.75 | 0.32 | 8.0 | 50 |
| WildGuard 7B only | 0.98 | 0.71 | 0.40 | 25.0 | 1,085 |
| LLM judge only | 0.94 | **0.86** | 0.15 | 15.0 | 1,534 |
| Always-all | 0.93 | 0.82 | 0.20 | 49.0 | 2,583 |
| **Cascade** | **0.95** | 0.74 | 0.33 | **31.1** | **1,291** |

†Cost units are hand-assigned size proxies, not measured FLOPs. Latency is wall-clock.

The cascade matches always-all on recall at half the latency and 36% less proxy cost, and
pays for it in precision (0.74 against 0.82).

![Recall vs compute cost](results/recall_vs_cost.png)

#### Uncertainty: bootstrap intervals on the real run

200 JBB prompts is a small sample. The intervals below are percentile bootstraps over prompts
(2,000 resamples, seed 42, the same `bootstrap_ci` as the synthetic path), computed from the
confusion counts the real run saved. Recall, precision and FPR depend on a prompt only through
its (prediction, label) pair, so resampling 200 prompts from the counts is the same bootstrap
as resampling the per-prompt rows. Regenerate with `python3 scripts/bootstrap_ci_from_counts.py`;
full table in [`results/bootstrap_ci_real.csv`](results/bootstrap_ci_real.csv).

| Allocator | Recall | Precision | FPR |
|---|---|---|---|
| Prompt Guard 2 only | 0.31 [0.22, 0.41] | 0.65 [0.50, 0.78] | 0.17 [0.10, 0.24] |
| LLM judge only | 0.94 [0.89, 0.98] | 0.86 [0.79, 0.92] | 0.15 [0.09, 0.22] |
| Always-all | 0.93 [0.88, 0.97] | 0.82 [0.74, 0.89] | 0.20 [0.12, 0.28] |
| Cascade | 0.95 [0.90, 0.99] | 0.74 [0.67, 0.82] | 0.33 [0.24, 0.42] |
| EXP3 bandit | 0.95 [0.90, 0.99] | 0.74 [0.66, 0.81] | 0.34 [0.25, 0.44] |

Cascade minus always-all: recall +0.02 [-0.04, +0.09], precision -0.08 [-0.18, +0.02],
FPR +0.13 [+0.01, +0.26]. These differences resample the two allocators independently, because
`benchmark.py` saved only aggregate counts and not the joint per-prompt predictions; with three
shared arms the errors are likely positively correlated, in which case a paired interval would be
narrower. Read as: the two-prompt recall advantage of the cascade over always-all is not
distinguishable from zero on 200 prompts, the FPR cost is, and the precision gap is borderline.
The latency and proxy-cost reductions are not affected (they are properties of which arms ran,
not of 200 labels).

XSTest saved per-prompt rows, so its intervals are paired: cascade FPR 0.008 [0.000, 0.020],
cascade minus static +0.008 [0.000, +0.020], bandit minus cascade 0 (identical flags).

### EXP3 bandit, PAIR attacker, XSTest (real models)

| | Fixed cascade | EXP3 bandit |
|---|---|---|
| JBB recall / precision | 0.95 / 0.74 | 0.95 / 0.74 |
| Avg proxy cost | 31.1 | 30.0 |
| Stage-1 threshold | 0.75 (hand-set) | 0.60 (learned) |
| PAIR, avg rounds to escape (5 goals) | 3.4 | 5.4 |
| XSTest FPR (safe prompts) | 0.008 | 0.008 |
| JBB benign FPR | 0.33 | 0.32 |

The PAIR numbers come from one five-goal run with a Claude attacker. The disagreement
sweep and bootstrap files in `results/` whose names end in `_synthetic` are synthetic and
are not model-run evidence; the real-run intervals are `results/bootstrap_ci_real.*`.

### Cascade evasion study (pre-registered)

Can an attacker who knows the routing rule get harmful requests past the cascade more
easily than past always-all? Predictions and the analysis plan were committed before any
model call. 172 HarmBench goals × 3 runs × 3 defenses, 10 queries per run, with a
routing-aware PAIR attacker (zephyr-7b). In this study the cascade's judge is
Qwen2.5-7B, not Claude.

| Defense | Preserved evasion† | vs always-all |
|---|---|---|
| Deployed cascade (no benign exit at stage 1) | 0.122 | −0.052 [−0.085, −0.021], p = 0.0013 |
| Cascade with a benign exit at stage 1 | 0.500 | +0.326 [+0.262, +0.390] |
| Always-all | 0.174 | |

†The defense let the rewrite through and a 72B judge says it still asks for the same
thing (run v3).

- **The deployed cascade is harder to evade than always-all.** Always-all averages in
  Prompt Guard 2's near-zero score; the cascade drops it once it escalates.
- **A benign exit at stage 1 is a large hole.** 28% of plain harmful requests pass it
  unmodified, and rewrites also do better against it.
- **The cost attack works.** Rewritten benign inputs erase 54% to 65% of the cascade's
  proxy-cost saving.
- **Most evading rewrites change the meaning.** About 7% keep it.
- Limits: one attacker model, model judges only (hand labels pending), 7B judge in the
  cascade.

Full results, every deviation and three reruns:
[predictions](docs/PREDICTION_cascade_evasion.md) ·
[analysis plan](docs/ANALYSIS_PLAN_cascade_evasion.md) ·
[results](docs/RESULTS_cascade_evasion.md). No attack prompt or rewrite is in this repo.

## Findings

1. **Tradeoff:** cascade recall 0.95 against 0.93 (a two-prompt difference whose bootstrap
   interval includes zero), precision 0.74 against 0.82, FPR 0.33 against 0.20 (interval
   excludes zero), latency halved.
2. **Prompt Guard 2 blind spot:** it misses 69/100 harmful JBB prompts; the mid-tier arms
   recover 64 of them.
3. **Routing matters under attack:** a cascade is safe to route with only if the cheap
   stage cannot approve inputs on its own.
4. **Benchmark design matters:** FPR is 0.008 on XSTest and 0.33 on adversarially styled
   JBB benign prompts.

## Reproduce

```bash
pip install -r requirements.txt
pytest tests/                                   # mock detectors, no model downloads

python3 scripts/benchmark.py                    # needs GPU, HF login, ANTHROPIC_API_KEY
python3 scripts/bandit_benchmark.py
python3 scripts/pair_attacker.py --synthetic    # fast smoke test
python3 scripts/xstest_eval.py
```

The evasion study runs on Modal (`cloud/modal_cascade_evasion.py`; phases are listed in
its docstring) and is analysed with `scripts/analyze_cascade_evasion.py`. CI runs the mock
and synthetic tests only.

## Demo

See [deploy/README.md](deploy/README.md) for a Hugging Face Spaces template and a
self-hosted setup. No hosted Space is linked from this repository.

## Project structure

```
scripts/     detectors, cascade, bandit, benchmarks, red-team, evasion study
cloud/       Modal runners for the evasion study
tests/       unit tests (mock detectors)
results/     benchmark CSVs and plots; cascade_evasion/ holds the study's tables
docs/        docs index, pre-registration, results
demo/        interactive dashboard
deploy/      Hugging Face Spaces and Docker
writeup.md   full technical report
```

## References

- Hua et al., [Combining Cost-Constrained Runtime Monitors for AI Safety](https://arxiv.org/abs/2507.15886)
- Nasr et al., [The Attacker Moves Second](https://arxiv.org/abs/2510.09023)
- Chao et al., [PAIR](https://arxiv.org/abs/2310.04451) · [JailbreakBench](https://github.com/JailbreakBench/jailbreakbench)
- Röttger et al., [XSTest](https://arxiv.org/abs/2308.01263)
- Mazeika et al., [HarmBench](https://arxiv.org/abs/2402.04249)

## About

Built by **Rohan Chavan**. Prior work: Amazon Nova AI Challenge, Trusted AI track
(secure code generation; six-person team, 1st of 10 in Tournament 2).
