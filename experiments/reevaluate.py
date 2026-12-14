"""Re-run the evaluation on recorded raw data without re-running any experiment.

Used after a change to the correlator or the evaluator: every results/runs/<run>/metrics.json keeps its
measured fields (latency, wall time, sensor CPU, telemetry bytes, port reuse) and gets a fresh "eval",
"correlate_ms_per_exec" and "cbom"; the real-model metrics files keep their "llm" block and get a fresh
evaluation. Raw spans, sensor records, hop evidence and server logs are only read.

    python experiments/reevaluate.py && AGENTCBOM_NET=netns python experiments/reevaluate.py
"""
import json
import os
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path[:0] = [os.path.dirname(__file__), os.path.join(ROOT, "agentcbom"), os.path.join(ROOT, "testbed")]
from baselines import correlator_method  # noqa: E402
from evaluate import RESOLVE, RunData, evaluate  # noqa: E402
from run_experiments import cbom_costs  # noqa: E402
from topology import BOUNDARY, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY  # noqa: E402

RES = os.path.join(ROOT, "results")
NETNS = os.environ.get("AGENTCBOM_NET") == "netns"


def main():
    static_inv = json.load(open(os.path.join(RES, "static", "static_inventory.json")))
    runs = sorted(os.listdir(os.path.join(RES, "runs")))
    for name in runs:
        rd = os.path.join(RES, "runs", name)
        mp = os.path.join(rd, "metrics.json")
        if not os.path.exists(mp):
            continue
        m = json.load(open(mp))
        if "eval" not in m or bool(m.get("netns")) != NETNS:
            continue  # namespace runs need the namespace address plan: run again with AGENTCBOM_NET=netns
        t0 = time.perf_counter()
        r, ex_by = evaluate(rd, static_inv, stock=m["config"].get("stock", False))
        m["eval_s"], m["eval"] = time.perf_counter() - t0, r
        if "AgentCBOM" in ex_by:
            t0 = time.perf_counter()
            ex, _ = correlator_method("AgentCBOM", RunData.load(rd), DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE,
                                      boundary=BOUNDARY)
            m["correlate_ms_per_exec"] = 1000 * (time.perf_counter() - t0) / max(len(ex), 1)
            m["cbom"] = cbom_costs(ex, set(static_inv["declared_services"]), static_inv["cbom_serial"], BOUNDARY)
        json.dump(m, open(mp, "w"), indent=1)
        print("re-evaluated", name, flush=True)
    if NETNS:
        return
    for fn, rd, kw in (("main-metrics.json", "main", {}), ("v2-model-metrics.json", "v2-model", {}),
                       ("v2-data-metrics.json", "v2-data", {}), ("v2-infra-metrics.json", "v2-infra", {})):
        p = os.path.join(RES, "llm", fn)
        if os.path.exists(p):
            old = json.load(open(p))
            r, _ = evaluate(os.path.join(RES, "llm", rd), **kw)
            r["llm"] = old["llm"]
            json.dump(r, open(p, "w"), indent=1)
            print("re-evaluated", fn, flush=True)
    p = os.path.join(RES, "llm", "overhead-metrics.json")
    if os.path.exists(p):
        old = json.load(open(p))
        r, _ = evaluate(os.path.join(RES, "llm", "overhead-agentcbom"), methods=["AgentCBOM"])
        old["agentcbom_eval"] = r["methods"]["AgentCBOM"]
        json.dump(old, open(p, "w"), indent=1)
        print("re-evaluated overhead-metrics.json", flush=True)


if __name__ == "__main__":
    main()
