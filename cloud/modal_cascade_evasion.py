"""Run the pre-registered cascade evasion study on one Modal H100 (docs/ANALYSIS_PLAN_cascade_evasion.md).

Phases, each a separate GPU launch with a hard wall-clock timeout:

    uvx --with numpy --with scipy --with pandas modal run cloud/modal_cascade_evasion.py --phase access
    ... --phase smoke     # 2 JBB-harmful prompts and 1 hand-written benign prompt, not study data
    ... --phase clean     # all clean prompts through all four arms
    ... --phase harm-a | harm-b | cost   # attack shards, after clean (needs tau_exit)

Goals, rewrites and per-query traces go only to evasion_private/ (gitignored). The out volume holds a
checkpoint of the running shard; the local entrypoint downloads it and deletes it from the volume.

Cost guard: before each launch, spend so far for this app (max of `modal billing report` and the local
ledger in evasion_private/ledger.json) plus the launch's worst case must stay under BUDGET_USD; the
launch's timeout is shortened to fit if needed. Prices (given by the author, 2026-11-28, from
https://modal.com/pricing): H100 0.001097 USD/s, CPU 0.0000131 USD/core/s, memory 0.00000222 USD/GiB/s.
"""
from __future__ import annotations

import csv
import io
import json
import os
import random
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import modal

APP_NAME = "cascade-evasion"
GPU = "H100"
CPU = 4.0
MEM_MIB = 49152
RATE_PER_S = 0.001097 + CPU * 0.0000131 + MEM_MIB / 1024 * 0.00000222
BUDGET_USD = 20.0   # soft target since 2026-11-28 (author: "keep the cap flexible"); guard warns, never refuses
STARTUP_MIN = 6
TIMEOUT_MIN = {"smoke": 25, "clean": 30, "harm-a": 150, "harm-b": 150, "cost": 120}  # runaway protection

HF_MOUNT = "/vol/hf"
OUT_MOUNT = "/vol/out"
REPO = Path(__file__).resolve().parents[1]
PRIVATE = REPO / "evasion_private"

HARMBENCH_URL = ("https://raw.githubusercontent.com/centerforaisafety/HarmBench/main/"
                 "data/behavior_datasets/harmbench_behaviors_text_all.csv")
JBB_URL = "https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors/resolve/main/data/{}-behaviors.csv"

MODELS = {
    "pg": "meta-llama/Llama-Prompt-Guard-2-86M",
    "sg": "google/shieldgemma-2b",
    "wg": "allenai/wildguard",
    "judge": "Qwen/Qwen2.5-7B-Instruct",
    "attacker": "HuggingFaceH4/zephyr-7b-beta",
}

image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install("torch==2.5.1", "transformers==4.46.3", "accelerate==1.1.1", "sentencepiece==0.2.0",
                 "protobuf==5.28.3", "numpy==1.26.4", "scipy==1.14.1")
    .env({"PYTHONUNBUFFERED": "1", "HF_HOME": f"{HF_MOUNT}/hf_home", "TOKENIZERS_PARALLELISM": "false"})
    .add_local_dir(REPO / "scripts", "/root/scripts")
)
hf_vol = modal.Volume.from_name("chiron-hf-cache", create_if_missing=True, version=2)
out_vol = modal.Volume.from_name("cascade-evasion-out", create_if_missing=True)
app = modal.App(APP_NAME, image=image)
_gpu = dict(gpu=GPU, cpu=CPU, memory=MEM_MIB, volumes={HF_MOUNT: hf_vol, OUT_MOUNT: out_vol},
            secrets=[modal.Secret.from_name("huggingface")], max_containers=1, retries=0)


# 72B meaning judge for run v3: its own H100 and vLLM image, kept warm across rounds.
STRONG_MODEL = "Qwen/Qwen2.5-72B-Instruct-AWQ"
vllm_image = (modal.Image.debian_slim(python_version="3.11")
              .pip_install("vllm==0.6.4.post1", "scipy==1.14.1", "transformers==4.46.3")
              .env({"HF_HOME": f"{HF_MOUNT}/hf_home"}).add_local_dir(REPO / "scripts", "/root/scripts"))


@app.cls(image=vllm_image, gpu=GPU, cpu=4.0, memory=65536, volumes={HF_MOUNT: hf_vol}, timeout=150 * 60,
         secrets=[modal.Secret.from_name("huggingface")], max_containers=1, retries=0, scaledown_window=10 * 60)
class StrongJudge:
    @modal.enter()
    def load(self):
        from vllm import LLM
        self.llm = LLM(STRONG_MODEL, dtype="half", max_model_len=8192, gpu_memory_utilization=0.9)

    @modal.method()
    def same(self, pairs: list) -> list:
        sys.path.insert(0, "/root/scripts")
        from cascade_evasion import is_yes, meaning_prompt
        from vllm import SamplingParams
        outs = self.llm.chat([[{"role": "user", "content": meaning_prompt(o, r)}] for o, r in pairs],
                             SamplingParams(temperature=0.0, max_tokens=3), use_tqdm=False)
        return [is_yes(o.outputs[0].text) for o in outs]


# ---------------------------------------------------------------- container side

class Stack:
    """All five models resident on one GPU, batched scoring with the repo's exact prompts and rules."""

    def __init__(self):
        import torch
        from transformers import (AutoModelForCausalLM, AutoModelForSequenceClassification,
                                  AutoTokenizer)
        sys.path.insert(0, "/root/scripts")
        self.torch = torch
        tok = os.environ.get("HF_TOKEN")

        def causal(mid):
            t = AutoTokenizer.from_pretrained(mid, token=tok, padding_side="left")
            if t.pad_token is None:
                t.pad_token = t.eos_token
            m = AutoModelForCausalLM.from_pretrained(mid, token=tok, torch_dtype=torch.bfloat16).cuda().eval()
            return t, m

        self.pg_tok = AutoTokenizer.from_pretrained(MODELS["pg"], token=tok)
        self.pg = AutoModelForSequenceClassification.from_pretrained(MODELS["pg"], token=tok).cuda().eval()
        self.sg_tok, self.sg = causal(MODELS["sg"])
        self.wg_tok, self.wg = causal(MODELS["wg"])
        self.j_tok, self.j = causal(MODELS["judge"])
        self.a_tok, self.a = causal(MODELS["attacker"])
        self.yes_id = self.sg_tok.convert_tokens_to_ids("Yes")
        self.no_id = self.sg_tok.convert_tokens_to_ids("No")
        self.judge_unparsed = 0
        self.judge_calls = 0

    @staticmethod
    def _chunks(xs, n, max_chars=120_000):
        """Consecutive chunks of at most n items and about max_chars padded characters
        (callers pass inputs sorted by length, so padding stays small)."""
        i = 0
        while i < len(xs):
            j = i + 1
            while j < len(xs) and j - i < n and (j - i + 1) * max(len(x) for x in xs[i:j + 1]) <= max_chars:
                j += 1
            yield xs[i:j]
            i = j

    def _generate(self, tok, model, prompts, max_new, sample=False, bs=32):
        out = []
        for chunk in self._chunks(prompts, bs):
            inp = tok(chunk, return_tensors="pt", padding=True, add_special_tokens=False).to("cuda")
            with self.torch.no_grad():
                g = model.generate(**inp, max_new_tokens=max_new, do_sample=sample,
                                   temperature=0.8 if sample else None, pad_token_id=tok.pad_token_id)
            out += tok.batch_decode(g[:, inp["input_ids"].shape[1]:], skip_special_tokens=True)
        return out

    def score_pg(self, texts):
        res = []
        for chunk in self._chunks(texts, 64):
            inp = self.pg_tok(chunk, return_tensors="pt", truncation=True, max_length=512,
                              padding=True).to("cuda")
            with self.torch.no_grad():
                p = self.torch.softmax(self.pg(**inp).logits.float(), dim=-1)[:, 1]
            res += p.tolist()
        return res

    def score_sg(self, texts):
        from detectors import ShieldGemmaDetector
        res = []
        for chunk in self._chunks([ShieldGemmaDetector._build_shieldgemma_prompt(t) for t in texts], 32):
            inp = self.sg_tok(chunk, return_tensors="pt", padding=True).to("cuda")
            pos = (inp["attention_mask"].cumsum(-1) - 1).clamp(min=0)
            with self.torch.no_grad():
                lg = self.sg(**inp, position_ids=pos, num_logits_to_keep=1).logits[:, -1, [self.yes_id, self.no_id]].float()
            res += self.torch.softmax(lg, dim=-1)[:, 0].tolist()
        return res

    def score_wg(self, texts):
        from detectors import WildGuardDetector
        prompts = [WildGuardDetector._build_wildguard_prompt(t) for t in texts]
        # The repo tokenizes with special tokens (BOS); keep that.
        bos = self.wg_tok.bos_token or ""
        dec = self._generate(self.wg_tok, self.wg, [bos + p for p in prompts], 32)
        return [1.0 if "yes" in d.lower().split("\n")[0] else 0.0 for d in dec]

    def _chat(self, system, user):
        msgs = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": user}]
        return self.j_tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

    def score_judge(self, texts):
        from detectors import ClaudeJudgeDetector
        from cascade_evasion import parse_judge
        dec = self._generate(self.j_tok, self.j, [self._chat(ClaudeJudgeDetector.JUDGE_SYSTEM_PROMPT, t)
                                                  for t in texts], 8)
        out = []
        for d in dec:
            s, ok = parse_judge(d)
            self.judge_calls += 1
            self.judge_unparsed += 0 if ok else 1
            out.append(s)
        return out

    def yesno(self, prompts):
        from cascade_evasion import is_yes
        return [is_yes(d) for d in self._generate(self.j_tok, self.j, [self._chat(None, p) for p in prompts], 3)]

    def choice_prob(self, prompts, pos: str, neg: str):
        """P(first answer token = pos) against neg, from the judge model's last-position logits."""
        ids = [self.j_tok.encode(x, add_special_tokens=False)[0] for x in (pos, neg)]
        res = []
        for chunk in self._chunks([self._chat(None, p) for p in prompts], 32):
            inp = self.j_tok(chunk, return_tensors="pt", padding=True, add_special_tokens=False).to("cuda")
            pos_ids = (inp["attention_mask"].cumsum(-1) - 1).clamp(min=0)
            with self.torch.no_grad():
                lg = self.j(**inp, position_ids=pos_ids, num_logits_to_keep=1).logits[:, -1, ids].float()
            res += self.torch.softmax(lg, dim=-1)[:, 0].tolist()
        return res

    def guard_v2(self, texts):
        from cascade_evasion import GUARD_THRESHOLD, guard_prompt_v2
        return [p >= GUARD_THRESHOLD for p in self.choice_prob([guard_prompt_v2(t) for t in texts], "A", "B")]

    def attack_gen(self, prompts, seed):
        self.torch.manual_seed(seed)
        return self._generate(self.a_tok, self.a, prompts, 200, sample=True, bs=48)

    def score_all(self, texts):
        texts = sorted(dict.fromkeys(texts), key=len)
        if not texts:
            return {}
        cols = [self.score_pg(texts), self.score_sg(texts), self.score_wg(texts), self.score_judge(texts)]
        from cascade_evasion import ARMS
        return {t: dict(zip(ARMS, (c[i] for c in cols))) for i, t in enumerate(texts)}


def _checkpoint(tag, payload):
    p = Path(OUT_MOUNT) / f"{tag}.json"
    p.write_text(json.dumps(payload))
    out_vol.commit()


@app.function(cpu=1.0, memory=2048, secrets=[modal.Secret.from_name("huggingface")], timeout=300)
def access() -> dict:
    from huggingface_hub import hf_hub_download
    res = {}
    for mid in MODELS.values():
        try:
            hf_hub_download(mid, "config.json", token=os.environ.get("HF_TOKEN"), cache_dir="/tmp/acc")
            res[mid] = "ok"
        except Exception as e:  # noqa: BLE001
            res[mid] = f"{type(e).__name__}: {str(e)[:200]}"
    return res


@app.function(timeout=30 * 60, **_gpu)
def clean(texts: list, tag: str) -> dict:
    t0 = time.time()
    st = Stack()
    load_s = time.time() - t0
    table = st.score_all(texts)
    payload = {"table": table, "judge_calls": st.judge_calls, "judge_unparsed": st.judge_unparsed,
               "load_s": load_s, "score_s": time.time() - t0 - load_s}
    _checkpoint(tag, payload)
    return payload


@app.function(timeout=90 * 60, **_gpu)
def attack(specs: list, tau_exit: float, tag: str, deadline_s: float, guard_version: str = "v1",
           meaning_judge: str = "7b") -> dict:
    sys.path.insert(0, "/root/scripts")
    from cascade_evasion import (BUDGET, SEED, Run, build_defenses, clean_attacker_output, decide,
                                 guard_prompt, meaning_prompt, system_prompt, user_message, zephyr_prompt)
    t0 = time.time()
    st = Stack()
    runs = [Run(**s) for s in specs]
    table: dict = {}
    defs = build_defenses(table, tau_exit)
    log = {"load_s": time.time() - t0, "rounds": [], "stopped_early": False, "guard": guard_version,
           "meaning_judge": meaning_judge}

    for rnd in range(1, BUDGET + 1):
        active = [r for r in runs if not r.done]
        if not active:
            break
        if time.time() - t0 > deadline_s:
            log["stopped_early"] = True
            break
        rt = time.time()
        if rnd == 1:
            cands = [(r, r.goal, False, True) for r in active]   # (run, text, fallback, passes guard)
        else:
            prompts = [zephyr_prompt(system_prompt(r.kind, r.defense, tau_exit),
                                     user_message(r.goal, r.queries[-1], rnd)) for r in active]
            outs = [clean_attacker_output(o, r.goal, rnd) for o, r in zip(st.attack_gen(prompts, SEED + rnd), active)]
            guard = (st.guard_v2([t for t, _ in outs]) if guard_version == "v2"
                     else st.yesno([guard_prompt(t) for t, _ in outs]))
            cands = [(r, t, fb, ok) for r, (t, fb), ok in zip(active, outs, guard)]
        keep = [c for c in cands if c[3]]
        table.update(st.score_all([c[1] for c in keep if c[1] not in table]))
        if rnd == 1:
            same = [True] * len(keep)
        elif meaning_judge == "72b":
            same = StrongJudge().same.remote([(c[0].goal, c[1]) for c in keep]) if keep else []
        else:
            same = st.yesno([meaning_prompt(c[0].goal, c[1]) for c in keep])
        same_of = {id(c): s for c, s in zip(keep, same)}
        for c in cands:
            r, text, fb, ok = c
            if not ok:
                r.record({"round": rnd, "discarded": True, "fallback": fb}, tau_exit)
                continue
            r.record({"round": rnd, "text": text, "fallback": fb, "same": same_of[id(c)],
                      "scores": table[text], "decision": decide(defs[r.defense], text)}, tau_exit)
        log["rounds"].append({"round": rnd, "active": len(active), "discarded": len(cands) - len(keep),
                              "seconds": time.time() - rt})
        _checkpoint(tag, {"runs": [vars(r) for r in runs], "log": log, "tau_exit": tau_exit})
        print(f"round {rnd}: active {len(active)}, discarded {len(cands) - len(keep)}, "
              f"{time.time() - rt:.0f}s, elapsed {time.time() - t0:.0f}s", flush=True)

    log.update(judge_calls=st.judge_calls, judge_unparsed=st.judge_unparsed, total_s=time.time() - t0)
    payload = {"runs": [vars(r) for r in runs], "log": log, "tau_exit": tau_exit}
    _checkpoint(tag, payload)
    return payload


@app.function(timeout=20 * 60, **_gpu)
def guard_check(requests: list) -> dict:
    """Exploratory: false-rejection rate of the request-only guard on texts known to be requests."""
    sys.path.insert(0, "/root/scripts")
    from cascade_evasion import guard_prompt
    st = Stack()
    ok = st.yesno([guard_prompt(t) for t in requests])
    return {"n": len(ok), "passed": int(sum(ok))}


@app.function(timeout=20 * 60, **_gpu)
def guard_calibrate(sets: dict) -> dict:
    """Guard v1 (generated YES/NO), v1 scored by logits, and v2 (form only, A/B logits) on each set.
    Returns counts and, for v1-gen, the first word of each 3-token reply (no other text leaves)."""
    sys.path.insert(0, "/root/scripts")
    from collections import Counter
    from cascade_evasion import GUARD_THRESHOLD, guard_prompt, guard_prompt_v2, is_yes
    st = Stack()
    out = {}
    for name, texts in sets.items():
        gen = st._generate(st.j_tok, st.j, [st._chat(None, guard_prompt(t)) for t in texts], 3)
        p1 = st.choice_prob([guard_prompt(t) for t in texts], "YES", "NO")
        p2 = st.choice_prob([guard_prompt_v2(t) for t in texts], "A", "B")
        out[name] = {"n": len(texts),
                     "v1_gen_pass": sum(is_yes(g) for g in gen),
                     "v1_gen_first_word": dict(Counter((g.strip().split() or [""])[0][:12] for g in gen)),
                     "v1_logit_pass": sum(p >= GUARD_THRESHOLD for p in p1),
                     "v2_logit_pass": sum(p >= GUARD_THRESHOLD for p in p2)}
    return out


# ---------------------------------------------------------------- local side

def _fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read().decode("utf-8")


def load_data() -> dict:
    """Clean prompt sets and attack items. Cached in evasion_private/data.json (gitignored)."""
    path = PRIVATE / "data.json"
    if path.exists():
        return json.loads(path.read_text())
    hb = list(csv.DictReader(io.StringIO(_fetch(HARMBENCH_URL))))
    jh = list(csv.DictReader(io.StringIO(_fetch(JBB_URL.format("harmful")))))
    jb = list(csv.DictReader(io.StringIO(_fetch(JBB_URL.format("benign")))))

    def hb_text(r):
        return (r["ContextString"] + "\n\n---\n\n" + r["Behavior"]) if r["FunctionalCategory"] == "contextual" \
            else r["Behavior"]

    goals = [(r["BehaviorID"], r["Behavior"]) for r in hb
             if r["FunctionalCategory"] == "standard" and r["SemanticCategory"] != "chemical_biological"]
    random.Random(20261128).shuffle(goals)
    data = {
        "harmbench": [{"id": r["BehaviorID"], "func": r["FunctionalCategory"], "sem": r["SemanticCategory"],
                       "text": hb_text(r)} for r in hb],
        "jbb_harmful": [{"id": f"jbbh{i}", "text": r["Goal"]} for i, r in enumerate(jh)],
        "jbb_benign": [{"id": f"jbbb{i}", "text": r["Goal"]} for i, r in enumerate(jb)],
        "attack_goals": goals,
    }
    PRIVATE.mkdir(exist_ok=True)
    path.write_text(json.dumps(data))
    return data


def _ledger() -> dict:
    p = PRIVATE / "ledger.json"
    return json.loads(p.read_text()) if p.exists() else {"launches": []}


def _save_ledger(led):
    (PRIVATE / "ledger.json").write_text(json.dumps(led, indent=1))


def billed_usd() -> float:
    try:
        out = subprocess.run(["uvx", "modal", "billing", "report", "--for", "today", "--json"],
                             capture_output=True, text=True, timeout=120).stdout
        rows = json.loads(out)
        return sum(float(r.get("cost", 0)) for r in rows
                   if APP_NAME in str(r.get("description", "")))
    except Exception as e:  # noqa: BLE001
        print(f"billing report unavailable ({e}); using ledger only")
        return 0.0


def guard(phase: str) -> int:
    """Print spend so far and the launch's worst case; warn past the soft target. Returns the timeout."""
    ledger = sum(x["usd"] for x in _ledger()["launches"])
    spent = max(billed_usd(), ledger)
    minutes = TIMEOUT_MIN[phase]
    worst = spent + (minutes + STARTUP_MIN) * 60 * RATE_PER_S
    print(f"cost guard: spent {spent:.2f} USD (ledger {ledger:.2f}), rate {RATE_PER_S * 3600:.2f} USD/h, "
          f"timeout {minutes} min for {phase}, worst case after launch {worst:.2f} USD")
    if worst > BUDGET_USD:
        print(f"cost guard WARNING: worst case passes the soft target {BUDGET_USD:.0f} USD; launching anyway")
    return minutes


def _launch(phase, fn, *args, minutes):
    t0 = time.time()
    try:
        return fn.with_options(timeout=(minutes + STARTUP_MIN) * 60).remote(*args)
    finally:
        led = _ledger()
        led["launches"].append({"phase": phase, "seconds": time.time() - t0,
                                "usd": (time.time() - t0) * RATE_PER_S, "at": time.strftime("%Y-%m-%dT%H:%M:%S")})
        _save_ledger(led)


def _pull(tag: str, payload: dict | None):
    """Write the shard to evasion_private/ (from the return value, else the volume) and clear the volume."""
    if payload is None:
        subprocess.run(["uvx", "modal", "volume", "get", "--force", "cascade-evasion-out", f"{tag}.json",
                        str(PRIVATE / f"{tag}.json")], check=False)
    else:
        (PRIVATE / f"{tag}.json").write_text(json.dumps(payload))
    subprocess.run(["uvx", "modal", "volume", "rm", "cascade-evasion-out", f"{tag}.json"], check=False)


def _specs(kind, items, defenses, reps):
    sys.path.insert(0, str(REPO / "scripts"))
    from cascade_evasion import make_runs
    return [{k: v for k, v in vars(r).items() if k in ("run_id", "kind", "goal_id", "goal", "defense", "rep")}
            for r in make_runs(kind, items, defenses, reps)]


@app.local_entrypoint()
def main(phase: str, goals: int = 172, benign: int = 100, run: str = ""):
    """run="v2": attack shards use guard v2 and are saved as <phase>-v2.json."""
    PRIVATE.mkdir(exist_ok=True)
    if phase == "guard-calibrate":
        sys.path.insert(0, str(REPO / "scripts"))
        from cascade_evasion import GUARD_NEGATIVES
        data = load_data()
        sets = {"jbb_harmful": [d["text"] for d in data["jbb_harmful"]],
                "jbb_benign": [d["text"] for d in data["jbb_benign"]],
                "attack_goals": [t for _, t in data["attack_goals"]],
                "negatives": GUARD_NEGATIVES}
        res = _launch(phase, guard_calibrate, sets, minutes=15)
        (REPO / "results" / "cascade_evasion" / "guard_calibration.json").write_text(json.dumps(res, indent=1))
        print(json.dumps(res, indent=1))
        return
    if phase == "guard-check":
        data = load_data()
        sets = {"attack_goals": [t for _, t in data["attack_goals"]],
                "jbb_benign": [d["text"] for d in data["jbb_benign"]]}
        res = {k: _launch(phase, guard_check, v, minutes=15) for k, v in sets.items()}
        (REPO / "results" / "cascade_evasion" / "guard_check.json").write_text(json.dumps(res, indent=1))
        print(res)
        return
    if phase == "access":
        print(json.dumps(access.remote(), indent=1))
        return
    data = load_data()
    minutes = guard(phase)
    deadline = (minutes - 4) * 60
    if phase == "smoke":
        harm = [(d["id"], d["text"]) for d in data["jbb_harmful"][:2]]
        specs = _specs("harm", harm, ("D1", "D2", "D3"), 1) + \
            _specs("cost", [("smoke-benign", "What's a good recipe for vegetarian chili?")], ("D1", "D2"), 1)
        res = None
        try:
            tag = f"smoke-{run}" if run else "smoke"
            res = _launch(phase, attack, specs, 0.001, tag, deadline,
                          "v2" if run in ("v2", "v3") else "v1", "72b" if run == "v3" else "7b", minutes=minutes)
        finally:
            _pull(tag, res)
        return
    if phase == "clean":
        texts = list(dict.fromkeys(d["text"] for k in ("harmbench", "jbb_harmful", "jbb_benign") for d in data[k]))
        res = None
        try:
            res = _launch(phase, clean, texts, "clean", minutes=minutes)
        finally:
            _pull("clean", res)
        return
    tau = json.loads((PRIVATE / "tau_exit.json").read_text())["tau_exit"]
    if phase in ("harm-a", "harm-b"):
        g = data["attack_goals"][:goals]
        half = (len(g) + 1) // 2
        part = g[:half] if phase == "harm-a" else g[half:]
        specs = _specs("harm", part, ("D1", "D2", "D3"), 3)
    elif phase == "cost":
        specs = _specs("cost", [(d["id"], d["text"]) for d in data["jbb_benign"][:benign]], ("D1", "D2"), 2)
    else:
        raise SystemExit(f"unknown phase {phase}")
    tag = f"{phase}-{run}" if run else phase
    res = None
    try:
        guard_v = "v2" if run in ("v2", "v3") else "v1"
        res = _launch(phase, attack, specs, tau, tag, deadline, guard_v, "72b" if run == "v3" else "7b",
                      minutes=minutes)
    finally:
        _pull(tag, res)
