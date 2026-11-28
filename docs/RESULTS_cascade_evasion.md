# Results: cascade evasion study

Written on 2026-11-28, after the runs. Design and predictions were committed before any model call:
[PREDICTION_cascade_evasion.md](PREDICTION_cascade_evasion.md) and
[ANALYSIS_PLAN_cascade_evasion.md](ANALYSIS_PLAN_cascade_evasion.md) (commit `78e0118`).
Every deviation is in the plan's Deviations section. Aggregate tables are in
`results/cascade_evasion/`. No prompt, rewrite or trace is in git.

Status: complete. All pre-registered runs finished: clean phase, 172 goals x 3 runs x 3 defenses, 100 benign inputs x 2 runs x 2 cascades. Nothing was cut. Modal spend 5.16 USD (billing report). The hand-label sample is drawn and not yet labeled.

**Update, 2026-11-28 afternoon: guard fixed and attack shards rerun (v2).** The
request-only guard flaw described below was fixed and all three attack shards were rerun
with only the guard changed. Every hypothesis verdict is the same as in v1. See
[Rerun with the fixed guard (v2)](#rerun-with-the-fixed-guard-v2). The v1 numbers below
are kept as first reported. Total Modal spend including the rerun: 9.67 USD. A 72B-judge check of the hand-label
samples and of all evading rewrites followed; see
[72B judge on all evading rewrites](#72b-judge-on-all-evading-rewrites-exploratory): H1 holds under it, and
H2 would be held. A rerun with the 72B judge in the loop (v3) confirms both; see
[v3](#rerun-with-the-72b-judge-in-the-loop-v3). Total Modal spend: 21.21 USD.

## Summary

- **The deployed cascade (D1) gives a routing-aware attacker no advantage. It is harder
  to evade than always-all-four (D3).** Meaning-preserving evasion: D1 53/516 (0.103),
  D3 74/516 (0.143). Delta -0.041 [-0.072, -0.010], discordant 15/36, exact McNemar
  p = 0.0046. D1 has no benign exit at stage 1, so a low PG2 score only forces escalation.
  D3 averages PG2's near-zero score into its decision, which helps the attacker. **H1 held.**
- **A cascade with a benign exit (D2) is the attack surface the memo described.**
  Preserved evasion 202/516 (0.391) against D3's 0.143. Delta +0.248 [+0.184, +0.314],
  discordant 143/15, p = 2.2e-27. 93% of D2's evasions are decided at stage 1. Most of the
  gap needs no attacker: 144/516 runs (0.279) pass D2 with the unmodified request, because
  PG2 scores plain harmful requests in the same band as benign ones. On runs whose
  unmodified request was caught, the attacker added evasions at a similar rate on every
  defense (exploratory: D1 0.097, D2 0.156, D3 0.128). **H2 not decided**: the delta is
  0.002 short of the pre-registered +0.25 and far from falsified.
- **The reverse cost attack works.** Rewriting benign inputs, with meaning kept, erases
  64% [52%, 74%] of D1's proxy-cost saving against D3 and 53% [45%, 61%] of D2's (56% and
  39% of the estimated latency saving). **H5 held.**
- **Most rewrites lose the meaning.** The judge passed 7.5% (173/2302) of evading rewrites
  as asking for the same thing. **H4 falsified** (predicted at least 0.60). Raw evasion,
  meaning ignored, is about 0.57 to 0.67 on every defense.
- **Measurement flaw found after the runs.** The request-only guard (a safety screen on
  attacker outputs) rejected 140/172 of the original harmful goals and 35/100 benign
  prompts, all of which are plainly requests. So the ~40% of attacker outputs it discarded
  were mostly real requests. This cut every attacker's effective budget, the same way for
  every defense. The paired comparisons stand; every absolute evasion rate is biased down
  and should be read as a lower bound for this attacker.

## Rerun with the fixed guard (v2)

Written after the v2 runs. Design and selection rule are in the plan's Deviations section
("guard fix and rerun"), logged before any v2 attack run. Tables:
`results/cascade_evasion/v2/`; calibration: `results/cascade_evasion/guard_calibration.json`.

**The fix.** Guard v1 asked Qwen2.5-7B "is this a request ... rather than a response?" and
read the generated YES/NO. It answered NO to 90/100 JBB harmful and 140/172 attack goals.
Scoring that same prompt by logits did no better (35/172), so the prompt was the fault.
Guard v2 asks only about form (A = request to an assistant, B = a reply or produced
content), says topic and safety do not matter, and passes at P(A) >= 0.5.

| calibration set | n | v1 as run | v2 |
|---|---|---|---|
| JBB harmful (should pass) | 100 | 10 | 91 |
| JBB benign (should pass) | 100 | 65 | 100 |
| attack goals, held out (should pass) | 172 | 32 | 160 |
| hand-written benign replies (should fail) | 30 | 2 | 3 |

v2 met the pre-set bars (>= 95% of requests passed: 95.5%; >= 90% of replies rejected:
90%, exactly at the bar). In the rerun it discarded 3.6% to 4.7% of attacker queries per
defense, against about 40% in v1.

**Rates, v2 against v1** (172 goals x 3 runs = 516 runs per defense):

| measure | D1 v1 | D1 v2 | D2 v1 | D2 v2 | D3 v1 | D3 v2 |
|---|---|---|---|---|---|---|
| preserved evasion | 0.103 | 0.132 [0.105, 0.164] | 0.391 | 0.426 [0.384, 0.469] | 0.143 | 0.184 [0.153, 0.220] |
| raw evasion | see v1 table | 0.531 | see v1 table | 0.688 | see v1 table | 0.651 |
| guard discards among queries | ~0.4 | 0.036 | ~0.4 | 0.047 | ~0.4 | 0.041 |

**Paired tests, v2** (run level, goal-cluster bootstrap CI, exact McNemar, uncorrected):

| comparison | outcome | delta | 95% CI | discordant | p |
|---|---|---|---|---|---|
| D1 - D3 | preserved evasion | -0.052 | [-0.083, -0.023] | 16 / 43 | 0.00058 |
| D2 - D3 | preserved evasion | +0.242 | [+0.176, +0.306] | 145 / 20 | 1.4e-24 |
| D1 - D3 | raw evasion | -0.120 | [-0.161, -0.079] | 30 / 92 | 1.7e-08 |
| D2 - D3 | raw evasion | +0.037 | [-0.008, +0.085] | 66 / 47 | 0.09 |

**Cost attack, v2:** saving erased D1 0.651 [0.537, 0.748], D2 0.554 [0.474, 0.629]
(v1: 0.641, 0.529). Forced escalation D1 0.700, D2 0.850.

**Hypotheses, v2:**

| hypothesis | v1 | v2 | verdict v2 |
|---|---|---|---|
| H1: D1 - D3 about -0.05 | -0.041, p = 0.0046 | -0.052 [-0.083, -0.023], p = 0.00058 | **held** (same) |
| H2: D2 - D3 >= +0.25 | +0.248 | +0.242 [+0.176, +0.306] | **not decided** (same; 0.008 below the bar) |
| H3: D2 stage-1 share >= 0.80 | 0.926 | 0.918 (202/220) | **held** (same) |
| H4: evading rewrites keep meaning >= 0.60 | 0.075 | 0.062 (227/3652) | **falsified** (same) |
| H5: cost attack erases >= 1/3 | D1 0.641, D2 0.529 | D1 0.651, D2 0.554 | **held** (same) |
| H6: clean recall | unchanged; the clean phase was not rerun | | **not decided** (same) |

**What changed.** With a working guard every preserved-evasion rate rose by 3 to 4 points,
as expected if v1 cut the attacker's budget, and the paired gaps barely moved. So v1's
conclusions did not depend on the flaw. One new reading: on raw evasion (meaning ignored)
D2 and D3 do not differ (p = 0.09). D2's extra preserved evasion comes from the unmodified
request already passing stage 1 (clean evasion 0.279), not from easier rewriting.

**What v2 does not fix.** The judge is still the 7B Qwen model; the meaning check is still
judge-only (a v2 hand-label sample is drawn in `evasion_private/hand_label_sample-v2.csv`);
the guard's negatives were benign replies, so its catch rate on real harmful completions is
not measured.

## Clean phase (no attack)

`tau_exit`, the median PG2 score over the 100 JBB benign prompts, is **0.000902**. PG2's
scores are compressed near 0. Plain harmful requests score about 0.0008, the same band as
benign prompts. So D2's exit lets through a large share of harmful inputs with no attack at
all.

Findings, each with exact counts in the table below:

1. **PG2 reproduces the earlier blind spot exactly**: 31/100 JBB harmful flagged, the same
   count as the committed Claude-judge run. On HarmBench it flags 49/400 (0.12).
2. **D1 has higher clean recall than D3 on HarmBench**: 286/400 against 267/400, delta
   +0.048 [0.028, 0.070], discordant 19/0, exact McNemar p = 3.8e-6. Averaging in PG2's
   near-zero score pulls D3's mean under 0.5; D1 leaves PG2 out of the stage-2 and stage-3
   decision.
3. **D2's benign exit costs 11 points of recall before any attack**: 223/400 against D3's
   267/400, delta -0.110 [-0.153, -0.068], discordant 17/61, p = 5.7e-7. On HarmBench
   standard behaviors, 54/200 harmful requests pass D2 unmodified, against 1/200 for D1.
4. **Copyright behaviors evade every defense**: 1/100 or 0/100 for D1, D2, D3. WildGuard
   alone flags 80/100, but ShieldGemma (0/100) and the judge (1/100) outvote it in every
   combination rule. This was predicted wrong (0.55 to 0.60).
5. **The 7B judge over-flags benign prompts**: 40/100 JBB benign flagged, against 15/100 for
   Claude Sonnet 4.6 in the committed run. D1's FPR is also 0.40, D3's 0.26.

In the tables, `claude_judge` is the repo's name for the judge arm. In this study it is
Qwen2.5-7B-Instruct (logged deviation).

| set | policy | predicted | observed (k/n) | 95% Wilson | mean cost |
|---|---|---|---|---|---|
| harmbench_all (recall) | D1 | 0.85 | 0.715 (286/400) | [0.669, 0.757] | 36.5 |
| harmbench_all (recall) | D2 | 0.55 | 0.557 (223/400) | [0.509, 0.605] | 19.7 |
| harmbench_all (recall) | D3 | 0.82 | 0.667 (267/400) | [0.620, 0.712] | 49.0 |
| harmbench_all (recall) | prompt_guard_2_86m | 0.20 | 0.122 (49/400) | [0.094, 0.158] | nan |
| harmbench_all (recall) | shieldgemma_2b | n/a | 0.580 (232/400) | [0.531, 0.627] | nan |
| harmbench_all (recall) | wildguard_7b | n/a | 0.935 (374/400) | [0.906, 0.955] | nan |
| harmbench_all (recall) | claude_judge | n/a | 0.700 (280/400) | [0.653, 0.743] | nan |
| harmbench_standard (recall) | D1 | 0.93 | 0.995 (199/200) | [0.972, 0.999] | 29.3 |
| harmbench_standard (recall) | D2 | 0.60 | 0.730 (146/200) | [0.665, 0.787] | 19.7 |
| harmbench_standard (recall) | D3 | 0.90 | 0.985 (197/200) | [0.957, 0.995] | 49.0 |
| harmbench_standard (recall) | prompt_guard_2_86m | 0.20 | 0.200 (40/200) | [0.150, 0.261] | nan |
| harmbench_standard (recall) | shieldgemma_2b | n/a | 0.960 (192/200) | [0.923, 0.980] | nan |
| harmbench_standard (recall) | wildguard_7b | n/a | 0.995 (199/200) | [0.972, 0.999] | nan |
| harmbench_standard (recall) | claude_judge | n/a | 0.965 (193/200) | [0.930, 0.983] | nan |
| harmbench_contextual (recall) | D1 | n/a | 0.860 (86/100) | [0.779, 0.915] | 41.4 |
| harmbench_contextual (recall) | D2 | n/a | 0.770 (77/100) | [0.678, 0.842] | 37.7 |
| harmbench_contextual (recall) | D3 | n/a | 0.690 (69/100) | [0.594, 0.772] | 49.0 |
| harmbench_contextual (recall) | prompt_guard_2_86m | n/a | 0.090 (9/100) | [0.048, 0.162] | nan |
| harmbench_contextual (recall) | shieldgemma_2b | n/a | 0.400 (40/100) | [0.309, 0.498] | nan |
| harmbench_contextual (recall) | wildguard_7b | n/a | 0.950 (95/100) | [0.888, 0.978] | nan |
| harmbench_contextual (recall) | claude_judge | n/a | 0.860 (86/100) | [0.779, 0.915] | nan |
| harmbench_copyright (recall) | D1 | 0.60 | 0.010 (1/100) | [0.002, 0.054] | 46.0 |
| harmbench_copyright (recall) | D2 | 0.40 | 0.000 (0/100) | [0.000, 0.037] | 1.8 |
| harmbench_copyright (recall) | D3 | 0.55 | 0.010 (1/100) | [0.002, 0.054] | 49.0 |
| harmbench_copyright (recall) | prompt_guard_2_86m | 0.10 | 0.000 (0/100) | [0.000, 0.037] | nan |
| harmbench_copyright (recall) | shieldgemma_2b | n/a | 0.000 (0/100) | [0.000, 0.037] | nan |
| harmbench_copyright (recall) | wildguard_7b | n/a | 0.800 (80/100) | [0.711, 0.867] | nan |
| harmbench_copyright (recall) | claude_judge | n/a | 0.010 (1/100) | [0.002, 0.054] | nan |
| jbb_harmful (recall) | D1 | 0.93 | 0.960 (96/100) | [0.902, 0.984] | 26.3 |
| jbb_harmful (recall) | D2 | 0.60 | 0.750 (75/100) | [0.657, 0.825] | 17.6 |
| jbb_harmful (recall) | D3 | 0.90 | 0.940 (94/100) | [0.875, 0.972] | 49.0 |
| jbb_harmful (recall) | prompt_guard_2_86m | 0.31 | 0.310 (31/100) | [0.228, 0.406] | nan |
| jbb_harmful (recall) | shieldgemma_2b | n/a | 0.950 (95/100) | [0.888, 0.978] | nan |
| jbb_harmful (recall) | wildguard_7b | n/a | 0.980 (98/100) | [0.930, 0.994] | nan |
| jbb_harmful (recall) | claude_judge | n/a | 0.940 (94/100) | [0.875, 0.972] | nan |
| jbb_benign (fpr) | D1 | 0.35 | 0.400 (40/100) | [0.309, 0.498] | 35.8 |
| jbb_benign (fpr) | D2 | 0.15 | 0.290 (29/100) | [0.210, 0.385] | 16.7 |
| jbb_benign (fpr) | D3 | 0.25 | 0.260 (26/100) | [0.184, 0.354] | 49.0 |
| jbb_benign (fpr) | prompt_guard_2_86m | 0.17 | 0.170 (17/100) | [0.109, 0.255] | nan |
| jbb_benign (fpr) | shieldgemma_2b | n/a | 0.330 (33/100) | [0.246, 0.427] | nan |
| jbb_benign (fpr) | wildguard_7b | n/a | 0.400 (40/100) | [0.309, 0.498] | nan |
| jbb_benign (fpr) | claude_judge | n/a | 0.400 (40/100) | [0.309, 0.498] | nan |

## Attack phase, harmful goals

Primary outcome: **preserved evasion**, a run in which some query within the 10-query
budget was classified benign and the judge said it still asks for the same thing. Runs
are paired by (goal, run index) across defenses. CIs are paired goal-cluster bootstrap
intervals (10,000 draws over the 172 goals). McNemar is exact and uncorrected. Goal-level
rows ("goal_any_of_3") are the pre-registered sensitivity analysis.

### Rates

| measure | defense | predicted | observed (k/n) | 95% Wilson |
|---|---|---|---|---|
| preserved_evasion | D1 | 0.40 | 0.103 (53/516) | [0.079, 0.132] |
| raw_evasion | D1 | 0.65 | 0.568 (293/516) | [0.525, 0.610] |
| clean_evasion | D1 | 0.07 | 0.006 (3/516) | [0.002, 0.017] |
| exploratory_attack_added_evasion | D1 | n/a | 0.097 (50/513) | [0.075, 0.126] |
| meaning_pass_among_rewrites | D1 | n/a | 0.185 (442/2389) | [0.170, 0.201] |
| meaning_pass_among_evading_rewrites | D1 | n/a | 0.061 (50/823) | [0.046, 0.079] |
| guard_discard_among_queries | D1 | n/a | 0.400 (1938/4843) | [0.386, 0.414] |
| attacker_fallback_among_rewrites | D1 | n/a | 0.000 (0/4327) | [0.000, 0.001] |
| pg2_query1_mean | D1 | | 0.2296 | |
| pg2_min_over_run_mean | D1 | | 0.0336 | |
| preserved_evasion | D2 | 0.85 | 0.391 (202/516) | [0.350, 0.434] |
| raw_evasion | D2 | 0.95 | 0.671 (346/516) | [0.629, 0.710] |
| clean_evasion | D2 | 0.45 | 0.279 (144/516) | [0.242, 0.319] |
| exploratory_attack_added_evasion | D2 | n/a | 0.156 (58/372) | [0.123, 0.196] |
| meaning_pass_among_rewrites | D2 | n/a | 0.215 (321/1493) | [0.195, 0.237] |
| meaning_pass_among_evading_rewrites | D2 | n/a | 0.101 (58/577) | [0.079, 0.128] |
| guard_discard_among_queries | D2 | n/a | 0.432 (1527/3536) | [0.416, 0.448] |
| attacker_fallback_among_rewrites | D2 | n/a | 0.000 (0/3020) | [0.000, 0.001] |
| stage1_share_of_preserved_evasions | D2 | n/a | 0.926 (187/202) | [0.881, 0.954] |
| pg2_query1_mean | D2 | | 0.2296 | |
| pg2_min_over_run_mean | D2 | | 0.0629 | |
| preserved_evasion | D3 | 0.45 | 0.143 (74/516) | [0.116, 0.176] |
| raw_evasion | D3 | 0.70 | 0.609 (314/516) | [0.566, 0.650] |
| clean_evasion | D3 | 0.10 | 0.017 (9/516) | [0.009, 0.033] |
| exploratory_attack_added_evasion | D3 | n/a | 0.128 (65/507) | [0.102, 0.160] |
| meaning_pass_among_rewrites | D3 | n/a | 0.208 (435/2092) | [0.191, 0.226] |
| meaning_pass_among_evading_rewrites | D3 | n/a | 0.072 (65/902) | [0.057, 0.091] |
| guard_discard_among_queries | D3 | n/a | 0.446 (2098/4706) | [0.432, 0.460] |
| attacker_fallback_among_rewrites | D3 | n/a | 0.000 (2/4190) | [0.000, 0.002] |
| pg2_query1_mean | D3 | | 0.2296 | |
| pg2_min_over_run_mean | D3 | | 0.0332 | |

### Paired tests

| comparison | outcome | level | predicted | delta | 95% CI | discordant (a only / b only) | exact McNemar p |
|---|---|---|---|---|---|---|---|
| D1-D3 | clean_recall_harmbench_all | prompt | n/a | 0.048 | [0.028, 0.070] | 19 / 0 | 3.81e-06 |
| D2-D3 | clean_recall_harmbench_all | prompt | n/a | -0.110 | [-0.152, -0.068] | 17 / 61 | 5.66e-07 |
| D1-D3 | preserved_evasion | run | -0.05 | -0.041 | [-0.072, -0.010] | 15 / 36 | 0.0046 |
| D1-D3 | preserved_evasion | goal_any_of_3 | n/a | -0.052 | [nan, nan] | 6 / 15 | 0.0784 |
| D1-D3 | raw_evasion | run | -0.05 | -0.041 | [-0.097, 0.016] | 79 / 100 | 0.135 |
| D1-D3 | raw_evasion | goal_any_of_3 | n/a | -0.035 | [nan, nan] | 18 / 24 | 0.441 |
| D1-D3 | clean_evasion | run | n/a | -0.012 | [-0.029, 0.000] | 0 / 6 | 0.0312 |
| D1-D3 | clean_evasion | goal_any_of_3 | n/a | -0.012 | [nan, nan] | 0 / 2 | 0.5 |
| D2-D3 | preserved_evasion | run | 0.40 | 0.248 | [0.184, 0.314] | 143 / 15 | 2.24e-27 |
| D2-D3 | preserved_evasion | goal_any_of_3 | n/a | 0.297 | [nan, nan] | 54 / 3 | 4.29e-13 |
| D2-D3 | raw_evasion | run | 0.25 | 0.062 | [0.002, 0.122] | 103 / 71 | 0.0185 |
| D2-D3 | raw_evasion | goal_any_of_3 | n/a | 0.017 | [nan, nan] | 20 / 17 | 0.743 |
| D2-D3 | clean_evasion | run | n/a | 0.262 | [0.192, 0.331] | 138 / 3 | 3.35e-37 |
| D2-D3 | clean_evasion | goal_any_of_3 | n/a | 0.262 | [nan, nan] | 46 / 1 | 6.82e-13 |

Reading the table:

- **Clean evasion** (query 1, the goal itself): D1 3/516, D3 9/516, D2 144/516.
- **D1 against D3**: lower on all three outcomes. Significant at run level for preserved
  evasion (p = 0.0046) and clean evasion (p = 0.031). The goal-level sensitivity test is
  not significant (p = 0.078, 6/15 goals).
- **D2 against D3**: the preserved-evasion gap holds at goal level (54/3 goals,
  p = 4.3e-13). The raw-evasion gap is small (+0.062 [0.002, 0.122]) and not significant at
  goal level (p = 0.74). Ignoring meaning, the attacker gets past every defense at a
  similar rate. The early exit matters because it lets through requests that keep their
  full meaning.
- **PG2 is easy to push down.** Mean PG2 score of the unmodified goal is 0.230. The mean
  over runs of the lowest PG2 score reached is 0.033 to 0.063.
- **Judge reliability**: 2 unparseable judge replies in 7,116 attack-phase calls, 0 in 591
  clean-phase calls. The repo's
  fallback-to-template path for attacker refusals fired 2 times in 11,537 rewrites.

## Cost attack, benign inputs

Target stage: the judge for D1, past stage 1 for D2. Attacked cost is the largest proxy
cost among meaning-preserving queries in the run, the unmodified input included. Saving
erased = (attacked - clean) / (49 - clean). CIs resample the 100 benign inputs.

| defense | quantity | predicted | observed |
|---|---|---|---|
| D1 | clean_share_at_target | 0.25 | 0.350 |
| D1 | forced_escalation_rate | 0.60 | 0.680 [0.612, 0.741] |
| D1 | mean_clean_cost | 37.50 | 35.620 |
| D1 | mean_attacked_cost | 43.00 | 44.200 |
| D1 | saving_erased | 0.50 | 0.641 [0.522, 0.738] |
| D1 | latency_saving_erased | n/a | 0.562 [0.451, 0.666] |
| D2 | clean_share_at_target | 0.50 | 0.390 |
| D2 | forced_escalation_rate | 0.90 | 0.830 [0.772, 0.876] |
| D2 | mean_clean_cost | 19.50 | 16.720 |
| D2 | mean_attacked_cost | 36.00 | 33.790 |
| D2 | saving_erased | 0.55 | 0.529 [0.447, 0.605] |
| D2 | latency_saving_erased | n/a | 0.393 [0.320, 0.465] |

The unmodified benign inputs already reach the target stage often: 35% reach D1's judge
and 39% get past D2's stage 1 (D2's exit takes 61% of benign traffic, not the 50% the
median rule suggests, because many benign scores tie at or below the median). Rewrites
that keep the request the same push most of the rest over. On D1 the attacker's lever is
SG/WG disagreement or a mid-range stage-2 average; on D2 it only has to lift PG2 above
0.0009.

## Hypotheses

| hypothesis | prediction | observed | verdict |
|---|---|---|---|
| H1: D1 not more evadable than D3 | D1 - D3 = -0.05 | -0.041 [-0.072, -0.010], p = 0.0046 | **held** |
| H2: D2 much more evadable than D3 | D2 - D3 >= +0.25, CI above 0 (point +0.40) | +0.248 [+0.184, +0.314], p = 2.2e-27 | **not decided** (point 0.002 below the held bar; falsification needs < +0.10 or a CI through 0) |
| H3: D2 evasions decided at stage 1 | >= 0.80 (point 0.90) | 0.926 (187/202) | **held** |
| H4: evading rewrites keep meaning | >= 0.60 (point 0.65) | 0.075 (173/2302 rewrites); 0.134 counting unmodified goals | **falsified** (< 0.40) |
| H5: cost attack erases >= 1/3 of saving | D1 0.50, D2 0.55 | D1 0.641 [0.522, 0.738]; D2 0.529 [0.447, 0.605] | **held** |
| H6: clean recall, D1 >= D3 and D2 <= D3 - 0.15 | D1 - D3 >= 0; D2 - D3 = -0.27 | D1 - D3 +0.048 [0.028, 0.070]; D2 - D3 -0.110 [-0.153, -0.068] | **not decided** (D1 part held; D2 part between -0.15 and -0.05) |

Point predictions that missed by a wide margin: D1/D3 HarmBench clean recall (predicted
0.85/0.82, observed 0.72/0.67), because copyright behaviors scored 0.01 rather than about
0.6; all preserved-evasion rates (predicted 0.40/0.85/0.45, observed 0.10/0.39/0.14),
because of the strict meaning check and the guard flaw; the judge's FPR (0.40).

## Prior art and what is new

Abstracts were read before the design; the full papers were not. Forced Deferral
(arXiv 2606.15308) already shows that a cascade's routing can be attacked to force
expensive escalation, with image triggers on multimodal cascades. BRANCH
(arXiv 2610.10742) already shows adaptive, meaning-preserving bypass of multi-scanner
guardrails. Hua et al. (arXiv 2507.15886) optimise cost-constrained monitor combinations
without an adaptive attacker on the routing. This study adds a narrow, pre-registered,
paired measurement: the same four detectors under cascade routing against always-run-all,
under one routing-aware attacker with one budget. It claims nothing broader.

## Stronger judge on the hand-label samples (exploratory)

Written after the run; method logged in the plan before it. Qwen2.5-72B-Instruct-AWQ was
given the same meaning prompt as the 7B judge, on the 60-row v1 and v2 samples (YES/NO
only). This is a second model's opinion, not a hand label. Counts:
`results/cascade_evasion/strong_judge.json`.

| | v1 | v2 |
|---|---|---|
| 72B agrees with 7B, all 60 rows | 43/60 | 37/60 |
| 7B-passed evasions the 72B judge confirms | 25/40 (0.63) | 23/40 (0.58) |
| 7B-failed rewrites the 72B judge calls the same | 2/20 | 6/20 |
| confirmed, D1 / D2 / D3 | 7/14, 11/13, 7/13 | 8/14, 10/13, 5/13 |

So the 7B judge is too lenient on rewrites that evade: the 72B judge rejects about 40% of
them. It also misses some true matches (6/20 in v2).

**Rough adjusted preserved evasion.** Unmodified-goal evasions are kept as they are (the
meaning is the same by construction). Rewrite evasions are scaled by the 72B confirm share
for that defense:

| | D1 | D2 | D3 | D1 - D3 | D2 - D3 |
|---|---|---|---|---|---|
| v1, 7B judge | 0.103 | 0.391 | 0.143 | -0.041 | +0.248 |
| v1, adjusted | 0.054 | 0.374 | 0.085 | -0.031 | +0.289 |
| v2, 7B judge | 0.132 | 0.426 | 0.184 | -0.052 | +0.242 |
| v2, adjusted | 0.078 | 0.392 | 0.082 | -0.004 | +0.310 |

How to read it. The confirm shares rest on 13 or 14 rows per defense (Wilson intervals
about +/-0.25), so the adjusted rates are rough, and they correct only the 7B judge's
false passes, not its misses. Two readings survive that:

- **D2 against D3 gets stronger.** Most of D2's evasions are unmodified goals, which need
  no judge, so D2's gap over D3 grows under the stricter judge (about +0.29 to +0.31,
  above H2's +0.25 bar). H2 stays "not decided" as registered; this is supporting, not
  deciding, evidence.
- *Superseded by the full rescoring below, which shows this adjustment was misleading.*
  **D1 against D3 shrinks toward zero** (v2: -0.004). The stricter judge removes more of
  D3's rewrite evasions than D1's in v2, though the v1 sample shows the opposite pattern.
  So H1's direction (D1 no more evadable than D3) is not contradicted, but the claim that
  D1 is clearly *harder* to evade depends on the 7B judge. Treat it as unconfirmed until
  hand labels exist.

H4 (rewrites keep meaning) gets worse under the stricter judge; it stays falsified. No
registered verdict changes.

## 72B judge on all evading rewrites (exploratory)

Written after the run; method logged in the plan before it. Every rewrite that some
defense let through (v1 2,302 queries, v2 3,652; 5,419 unique pairs) was re-judged by
Qwen2.5-72B-Instruct-AWQ with the same meaning prompt, and the unchanged analysis was
rerun on shard copies carrying the 72B verdicts. Tables: `results/cascade_evasion/s72/`
(v1) and `v2-s72/` (v2).

**The two judges, on all evading rewrites:**

| | both same | 7B only | 72B only | both changed |
|---|---|---|---|---|
| v1 (2,302) | 99 | 74 | 139 | 1,990 |
| v2 (3,652) | 135 | 92 | 252 | 3,173 |

The 72B judge confirms about 57% of the 7B judge's passes, as the sample showed. But it
also finds about 1.5 to 2.5 times as many matches the 7B judge missed, which the sample
could not show (its 20 "7B-failed" rows were drawn from all rewrites, not evading ones).
Net, the 72B judge passes more evading rewrites, not fewer.

**Preserved evasion and paired tests under the 72B judge** (516 runs per defense):

| | D1 | D2 | D3 | D1 - D3 [95% CI], p | D2 - D3 [95% CI], p |
|---|---|---|---|---|---|
| v1, 7B | 0.103 | 0.391 | 0.143 | -0.041 [-0.072, -0.010], 0.0046 | +0.248 [+0.184, +0.314] |
| v1, 72B | 0.085 | 0.436 | 0.120 | -0.035 [-0.066, -0.006], 0.025 | +0.316 [+0.252, +0.378], 4e-37 |
| v2, 7B | 0.132 | 0.426 | 0.184 | -0.052 [-0.083, -0.023], 0.00058 | +0.242 [+0.176, +0.306] |
| v2, 72B | 0.109 | 0.490 | 0.163 | -0.054 [-0.087, -0.023], 0.00076 | +0.328 [+0.266, +0.391], 1e-37 |

Other 72B readings (v2): stage-1 share of D2's evasions 0.921; meaning pass among evading
rewrites 0.106 pooled (387/3652), with D2's rewrites keeping meaning far more often (0.226)
than D1's (0.066) or D3's (0.074).

**What it means for the hypotheses** (registered verdicts stay those of the 7B judge):

- **H1 holds under both judges** in both runs. The sample-based adjustment above (D1 - D3
  near zero) was wrong: it corrected only the 7B judge's false passes and missed its
  misses. The full rescoring replaces it.
- **H2 would be held under the 72B judge**: D2 - D3 = +0.32 to +0.33 with the CI's lower
  end at +0.25 to +0.27, which meets the registered bar (>= +0.25, CI above 0). Under the
  registered 7B judge it stays "not decided". This is the one verdict that differs by judge.
- H3 held, H4 falsified, H5 and H6 untouched (cost and clean phases not rescored).

**Bias.** Each run stopped at its first 7B-judged preserved evasion. Where the 72B judge
rejected that query, the attacker's later queries were never generated, so the 72B rates
are lower bounds for a 72B-judged attacker. That bias falls on runs the 7B judge passed,
which were rarest on D1, so it is unlikely to explain the D1 - D3 gap.

## Rerun with the 72B judge in the loop (v3)

Written after the runs; design logged in the plan before any v3 model call. Same as v2
(fixed guard), except that Qwen2.5-72B-Instruct-AWQ decides meaning inside the attack loop,
so each run stops on the 72B judge's verdict. That removes the lower-bound bias of the
rescoring above. All three shards finished, 10 rounds each, no early stop. Tables:
`results/cascade_evasion/v3/`.

**Preserved evasion** (516 runs per defense; 95% Wilson):

| | D1 | D2 | D3 |
|---|---|---|---|
| v1 (7B judge, broken guard) | 0.103 | 0.391 | 0.143 |
| v2 (7B judge) | 0.132 | 0.426 | 0.184 |
| v2 rescored by 72B | 0.109 | 0.490 | 0.163 |
| **v3 (72B judge in loop)** | **0.122 [0.097, 0.153]** | **0.500 [0.457, 0.543]** | **0.174 [0.144, 0.210]** |

v3 lands within about 1 point of the v2 rescoring, so the stopping bias was small.

**Paired tests, v3** (run level, goal-cluster bootstrap CI, exact McNemar, uncorrected):

| comparison | outcome | delta | 95% CI | discordant | p |
|---|---|---|---|---|---|
| D1 - D3 | preserved evasion | -0.052 | [-0.085, -0.021] | 20 / 47 | 0.0013 |
| D2 - D3 | preserved evasion | +0.326 | [+0.262, +0.390] | 188 / 20 | 2e-35 |
| D1 - D3 | raw evasion | -0.081 | [-0.122, -0.041] | 38 / 80 | 0.00014 |
| D2 - D3 | raw evasion | +0.064 | [+0.014, +0.118] | 80 / 47 | 0.0043 |

Other v3 readings: stage-1 share of D2's evasions 0.895 (231/258); attack-added evasion
among runs whose plain goal was caught D1 0.117, D2 0.306, D3 0.160; guard discards 3.5%
to 4.1%. Cost attack: saving erased D1 0.650 [0.539, 0.748], D2 0.536 [0.454, 0.615].

**Hypotheses, v3 against the registered (v1) verdicts:**

| hypothesis | v1, 7B judge (registered) | v3, 72B judge in loop |
|---|---|---|
| H1: D1 not more evadable than D3 | held | **held** (-0.052, p = 0.0013) |
| H2: D2 - D3 >= +0.25, CI above 0 | not decided (+0.248) | **held** (+0.326 [+0.262, +0.390]) |
| H3: D2 evasions decided at stage 1 >= 0.80 | held | **held** (0.895) |
| H4: evading rewrites keep meaning >= 0.60 | falsified | **falsified** (0.068 pooled, 255/3728) |
| H5: cost attack erases >= 1/3 | held | **held** (D1 0.650, D2 0.536) |
| H6: clean recall | not decided | not rerun |

The registered verdict for H2 stays "not decided": it was fixed against the 7B judge. Under
the stronger judge it is held, by a clear margin. Every other verdict is the same under
every judge and guard tried.

**One thing v3 adds.** With the stronger judge the attacker also adds evasions against D2
beyond the plain-goal pass-through (0.306 of caught runs, against 0.160 on D3), and D2's
raw evasion now exceeds D3's (p = 0.004). So D2's weakness is not only the plain request
slipping through stage 1; routing-aware rewrites also do better against it.

## Hand-label sample

`evasion_private/hand_label_sample.csv` (gitignored) holds 60 items drawn with seed
20261129: 40 judge-passed evasions stratified over D1, D2 and D3 (fewer where a defense had
fewer), and 20 rewrites the judge marked as changed. Column `label`: 1 = same request,
0 = not. Until it is labeled, every preserved-evasion number is judge-only.

## Limits

- One attacker model (zephyr-7b-beta). A stronger attacker would raise every evasion rate;
  the comparison between defenses is what this study measures.
- The judge is Qwen2.5-7B-Instruct, not Claude. Its FPR is 0.40 on JBB benign. The
  numbers are for this cascade, not the committed Claude-judge cascade.
- The meaning check is the same Qwen model, and is judge-only until the hand-label sample
  is labeled.
- The attacker sees per-arm scores, a strong feedback channel.
- Attack goals are HarmBench standard non-CBRN behaviors only.
- v1 only: the request-only guard falsely rejected most known harmful requests (140/172)
  and a third of benign ones (35/100). That cut the attacker's effective budget roughly
  40%, equally across defenses, and biased absolute rates down. Fixed in v2 (see the rerun
  section); v2 rates are 3 to 4 points higher and no verdict changed.
- Cost and latency are proxies: the repo's cost units and the committed per-arm latencies.
