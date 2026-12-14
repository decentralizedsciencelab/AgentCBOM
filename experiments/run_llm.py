"""Real-LLM case study: a locally hosted open-weight model selects the tools.

Requires a running llama.cpp server (llama-server --jinja) on 127.0.0.1:<port>
serving Qwen3-0.6B-Q4_K_M.gguf. The testbed's model endpoints become TLS
gateways to it; the primary gateway injects 503s (FAIL_P) to exercise the
model fallback path -- this is infrastructure fault injection, not simulated
model behaviour.

  main      12 prompts x R repetitions, temperature 0.7, concurrency 2
  overhead  12 prompts x 3 repetitions, temperature 0, concurrency 1, no fault
            injection; tracing off vs AgentCBOM spans + sensor (paired by prompt/rep)
"""
import argparse
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
import urllib.request
from collections import Counter, defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from testbed import PY314, Testbed, agent_env  # noqa: E402
from evaluate import evaluate, truth  # noqa: E402

RES = os.path.join(ROOT, "results", "llm")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def run(rd, port, reps, temperature, concurrency, tracing, fail_p, sensor, seed, extra=()):
    shutil.rmtree(rd, ignore_errors=True)
    os.makedirs(rd)
    with Testbed(rd, llm_backend=port, llm_fail_p=fail_p, sensor=sensor):
        t0 = time.time()
        r = subprocess.run([PY314, os.path.join(ROOT, "agent", "llm_agent.py"), "--run-dir", rd, "--reps", str(reps),
                            "--temperature", str(temperature), "--concurrency", str(concurrency), "--tracing", tracing,
                            "--seed", str(seed), *extra], env=agent_env(), capture_output=True, text=True, cwd=ROOT)
        if r.returncode != 0:
            raise RuntimeError(r.stderr[-3000:])
        wall = time.time() - t0
    return [json.loads(l) for l in open(os.path.join(rd, "executions.jsonl"))], wall


def path_of(e):
    return json.dumps(e["turns"])


def behaviour(execs, gt_labels):
    by_prompt = defaultdict(list)
    for e in execs:
        by_prompt[e["prompt_id"]].append(e)
    out = {}
    for p, es in sorted(by_prompt.items()):
        paths = Counter(path_of(e) for e in es)
        labels = Counter(gt_labels.get(e["exec"], "none") for e in es)
        out[p] = {"executions": len(es), "distinct_tool_paths": len(paths), "gt_labels": dict(labels),
                  "fallbacks": sum(e["fallbacks"] for e in es), "discovered": sum(bool(e["discovered"]) for e in es),
                  "tool_calls": sum(len(t) for e in es for t in e["turns"]), "errors": sum(e["status"] != "ok" for e in es),
                  "archive_calls": sum(t.count("archive_fetch") for e in es for t in e["turns"]),
                  "delegate_calls": sum(t.count("ask_research_agent") for e in es for t in e["turns"]),
                  "paths": dict(paths)}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--reps-v2", type=int, default=8)
    ap.add_argument("--model", default=os.environ.get("AGENTCBOM_MODEL", "/home/claude/models/Qwen3-0.6B-Q4_K_M.gguf"))
    ap.add_argument("--only", default="main,overhead")
    a = ap.parse_args()
    os.makedirs(RES, exist_ok=True)
    props = json.load(urllib.request.urlopen(f"http://127.0.0.1:{a.port}/props", timeout=5))
    env = {"model_file": os.path.basename(a.model), "model_sha256": sha256(a.model),
           "server_build": props.get("build_info"), "server_props": {k: props.get(k) for k in ("total_slots", "model_path", "chat_template_caps") if k in props},
           "started": time.strftime("%Y-%m-%dT%H:%M:%S")}
    json.dump(env, open(os.path.join(RES, "environment.json"), "w"), indent=1)
    only = set(a.only.split(","))
    if "main" in only:
        rd = os.path.join(RES, "main")
        execs, wall = run(rd, a.port, a.reps, 0.7, 2, "agentcbom", 0.1, True, 1)
        r, _ = evaluate(rd)
        _, _, gt_labels = truth(rd)
        lat = sorted(e["t_end"] - e["t_start"] for e in execs)
        r["llm"] = {"executions": len(execs), "wall_s": wall, "latency_s_mean": statistics.mean(lat), "latency_s_p50": lat[len(lat) // 2],
                    "model_calls": sum(len(e["turns"]) for e in execs), "tool_calls": sum(len(t) for e in execs for t in e["turns"]),
                    "fallback_executions": sum(e["fallbacks"] > 0 for e in execs),
                    "discovery_executions": sum(bool(e["discovered"]) for e in execs),
                    "archive_calls": sum(t.count("archive_fetch") for e in execs for t in e["turns"]),
                    "errors": sum(e["status"] != "ok" for e in execs),
                    "tokens_in": sum(e["tokens_in"] for e in execs), "tokens_out": sum(e["tokens_out"] for e in execs),
                    "per_prompt": behaviour(execs, gt_labels)}
        json.dump(r, open(os.path.join(RES, "main-metrics.json"), "w"), indent=1)
        print("main done", json.dumps(r["llm"], indent=None)[:400])
    if "v2" in only:
        # Three conditions isolate the sources of path variation:
        #   model : temperature 0.7, tool data fixed per prompt, no fault injection  -> model sampling only
        #   data  : temperature 0, tool data varies per repetition, no faults        -> data-dependent branches
        #   infra : temperature 0, tool data fixed, gateway 503s injected (p=0.2)    -> infrastructure only
        out = {}
        for cond, temp, fail, extra in (("model", 0.7, 0.0, ["--data-seed", "11"]), ("data", 0.0, 0.0, []),
                                        ("infra", 0.0, 0.2, ["--data-seed", "11"])):
            rd = os.path.join(RES, f"v2-{cond}")
            execs, wall = run(rd, a.port, a.reps_v2, temp, 2, "agentcbom", fail, True, 21, ["--suite", "v2", *extra])
            r, _ = evaluate(rd)
            _, _, gt_labels = truth(rd)
            r["llm"] = {"condition": cond, "temperature": temp, "fail_p": fail, "executions": len(execs), "wall_s": wall,
                        "model_calls": sum(len(e["turns"]) for e in execs), "tool_calls": sum(len(t) for e in execs for t in e["turns"]),
                        "fallback_executions": sum(e["fallbacks"] > 0 for e in execs),
                        "discovery_executions": sum(bool(e["discovered"]) for e in execs),
                        "archive_calls": sum(t.count("archive_fetch") for e in execs for t in e["turns"]),
                        "delegate_calls": sum(t.count("ask_research_agent") for e in execs for t in e["turns"]),
                        "errors": sum(e["status"] != "ok" for e in execs), "per_prompt": behaviour(execs, gt_labels)}
            json.dump(r, open(os.path.join(RES, f"v2-{cond}-metrics.json"), "w"), indent=1)
            out[cond] = r["llm"]
            print("v2", cond, {k: v for k, v in r["llm"].items() if k != "per_prompt"})
    if "overhead" in only:
        res = {}
        for cond, tracing, sensor in (("off", "off", False), ("agentcbom", "agentcbom", True)):
            rd = os.path.join(RES, f"overhead-{cond}")
            execs, wall = run(rd, a.port, 3, 0.0, 1, tracing, 0.0, sensor, 7)
            res[cond] = {(e["prompt_id"], e["rep"]): e for e in execs}
            res[cond + "_wall"] = wall
        pairs = sorted(set(res["off"]) & set(res["agentcbom"]))
        d = [(res["agentcbom"][k]["t_end"] - res["agentcbom"][k]["t_start"]) - (res["off"][k]["t_end"] - res["off"][k]["t_start"]) for k in pairs]
        same = sum(res["agentcbom"][k]["turns"] == res["off"][k]["turns"] for k in pairs)
        lat = lambda c: [res[c][k]["t_end"] - res[c][k]["t_start"] for k in pairs]  # noqa: E731
        out = {"pairs": len(pairs), "same_tool_path": same, "latency_s_mean_off": statistics.mean(lat("off")),
               "latency_s_mean_on": statistics.mean(lat("agentcbom")), "delta_s_mean": statistics.mean(d),
               "delta_s_median": statistics.median(d), "delta_rel_mean": statistics.mean(d) / statistics.mean(lat("off")),
               "wall_off": res["off_wall"], "wall_on": res["agentcbom_wall"]}
        r, _ = evaluate(os.path.join(RES, "overhead-agentcbom"), methods=["AgentCBOM"])
        out["agentcbom_eval"] = r["methods"]["AgentCBOM"]
        json.dump(out, open(os.path.join(RES, "overhead-metrics.json"), "w"), indent=1)
        print("overhead done", out)


if __name__ == "__main__":
    main()
