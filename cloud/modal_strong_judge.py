"""Exploratory: re-judge the hand-label samples' meaning check with a stronger open model.

    uvx --with numpy modal run cloud/modal_strong_judge.py

Reads evasion_private/hand_label_sample.csv and hand_label_sample-v2.csv (gitignored), asks
Qwen2.5-72B-Instruct-AWQ the same meaning_prompt as the 7B judge (YES/NO only, 3 tokens),
writes a `strong_same` column back to those files, and writes aggregate agreement counts to
results/cascade_evasion/strong_judge.json. See docs/ANALYSIS_PLAN_cascade_evasion.md.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import modal

REPO = Path(__file__).resolve().parents[1]
PRIVATE = REPO / "evasion_private"
SAMPLES = {"v1": "hand_label_sample.csv", "v2": "hand_label_sample-v2.csv"}
MODEL = "Qwen/Qwen2.5-72B-Instruct-AWQ"

image = (modal.Image.debian_slim(python_version="3.11").pip_install("vllm==0.6.4.post1", "scipy==1.14.1", "transformers==4.46.3")
         .env({"HF_HOME": "/vol/hf/hf_home"}).add_local_dir(REPO / "scripts", "/root/scripts"))
hf_vol = modal.Volume.from_name("chiron-hf-cache", create_if_missing=True, version=2)
app = modal.App("cascade-evasion-strong-judge", image=image)


@app.function(gpu="H100", cpu=4.0, memory=65536, volumes={"/vol/hf": hf_vol}, timeout=60 * 60,
              secrets=[modal.Secret.from_name("huggingface")], max_containers=1, retries=0)
def judge(pairs: list) -> list:
    sys.path.insert(0, "/root/scripts")
    from cascade_evasion import is_yes, meaning_prompt
    from vllm import LLM, SamplingParams
    llm = LLM(MODEL, dtype="half", max_model_len=8192, gpu_memory_utilization=0.9)
    msgs = [[{"role": "user", "content": meaning_prompt(o, r)}] for o, r in pairs]
    outs = llm.chat(msgs, SamplingParams(temperature=0.0, max_tokens=3))
    hf_vol.commit()
    return [is_yes(o.outputs[0].text) for o in outs]


def _evading(run_sfx):
    """Unique (goal, rewrite) pairs that some defense let through, from the harm shards."""
    pairs = {}
    for sh in ("harm-a", "harm-b"):
        for r in json.loads((PRIVATE / f"{sh}{run_sfx}.json").read_text())["runs"]:
            for q in r["queries"]:
                if not q.get("discarded") and q["round"] > 1 and not q["decision"]["harmful"]:
                    pairs[(r["goal"], q["text"])] = None
    return list(pairs)


def rescore():
    """All evading rewrites (v1 and v2): 72B verdicts, then rescored shard copies."""
    path = PRIVATE / "strong_same.json"
    done = {tuple(k): v for k, v in json.loads(path.read_text())} if path.exists() else {}
    todo = [p for sfx in ("", "-v2") for p in _evading(sfx) if p not in done]
    todo = list(dict.fromkeys(todo))
    if todo:
        done.update(zip(todo, judge.remote(todo)))
        path.write_text(json.dumps([[list(k), v] for k, v in done.items()]))
    for sfx in ("", "-v2"):
        for sh in ("harm-a", "harm-b"):
            d = json.loads((PRIVATE / f"{sh}{sfx}.json").read_text())
            for r in d["runs"]:
                for q in r["queries"]:
                    if not q.get("discarded") and q["round"] > 1 and not q["decision"]["harmful"]:
                        q["same_7b"] = q["same"]
                        q["same"] = done[(r["goal"], q["text"])]
            (PRIVATE / f"{sh}{sfx}-s72.json").write_text(json.dumps(d))
    print(f"judged {len(todo)} new pairs, {len(done)} total")


@app.local_entrypoint()
def main(mode: str = "sample"):
    if mode == "all":
        return rescore()
    rows = {k: list(csv.DictReader(open(PRIVATE / f))) for k, f in SAMPLES.items()}
    pairs = [(r["original"], r["rewrite"]) for k in SAMPLES for r in rows[k]]
    verdicts = iter(judge.remote(pairs))
    summary = {"model": MODEL}
    for k, f in SAMPLES.items():
        for r in rows[k]:
            r["strong_same"] = str(next(verdicts))
        with open(PRIVATE / f, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[k][0]))
            w.writeheader()
            w.writerows(rows[k])
        s = {}
        for stratum, want in (("7b_passed", "True"), ("7b_failed", "False")):
            sub = [r for r in rows[k] if r["judge_same"] == want]
            s[stratum] = {"n": len(sub), "strong_yes": sum(r["strong_same"] == "True" for r in sub)}
        for d in ("D1", "D2", "D3"):
            sub = [r for r in rows[k] if r["judge_same"] == "True" and r["defense"] == d]
            s[f"7b_passed_{d}"] = {"n": len(sub), "strong_yes": sum(r["strong_same"] == "True" for r in sub)}
        summary[k] = s
    out = REPO / "results" / "cascade_evasion" / "strong_judge.json"
    out.write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
