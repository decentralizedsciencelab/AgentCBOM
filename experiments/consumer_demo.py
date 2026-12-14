"""Inventory-consumer demonstration.

1. Emit the execution-scoped CBOMs of a run (AgentCBOM + declared boundary).
2. Answer five readiness questions from those documents and the build's static
   CBOM/SBOM only (agentcbom/consumer.py).
3. For comparison, answer the same questions from TLS-enriched trace data
   (spans with OpenTelemetry tls.* attributes plus intermediaries' span-like hop
   records), i.e. what an ordinary tracing backend holds.

Usage: python experiments/consumer_demo.py <run_dir> [<run_dir> ...]
"""
import json
import os
import sys
import time
from collections import defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "agentcbom"))
sys.path.insert(0, os.path.join(ROOT, "testbed"))
import consumer  # noqa: E402
from baselines import correlator_method  # noqa: E402
from cbom import execution_cbom, validate  # noqa: E402
from correlate import CLASSICAL, RunData  # noqa: E402
from evaluate import RESOLVE  # noqa: E402
from topology import BOUNDARY, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY  # noqa: E402

STATIC = os.path.join(ROOT, "results", "static")


def emit(run_dir, out_dir):
    inv = json.load(open(os.path.join(STATIC, "static_inventory.json")))
    os.makedirs(out_dir, exist_ok=True)
    ex, _ = correlator_method("AgentCBOM", RunData.load(run_dir), DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE,
                              boundary=BOUNDARY)
    invalid = 0
    for i, e in enumerate(ex):
        bom = execution_cbom(e, set(inv["declared_services"]), inv["cbom_serial"], BOUNDARY)
        if i < 30:
            invalid += validate(bom) is not None
        json.dump(bom, open(os.path.join(out_dir, f"{e['execution_id']}.cdx.json"), "w"), separators=(",", ":"))
    return len(ex), invalid


def tracing_answers(run_dir):
    """What a tracing backend with TLS attributes can answer on its own."""
    data = RunData.load(run_dir)
    exec_of = {s["trace_id"]: s["attrs"]["agentcbom.execution.id"] for s in data.spans
               if s["parent_id"] is None and s["attrs"].get("agentcbom.execution.id")}
    qv = defaultdict(set)
    seen_group = 0
    for s in data.spans:
        a = s["attrs"]
        e = exec_of.get(s["trace_id"])
        if e is None or s["kind"] != "CLIENT" or "url.full" not in a:
            continue
        g = a.get("tls.curve")
        seen_group += g is not None
        if g in CLASSICAL or a["url.full"].startswith("http://"):
            qv[e].add(a["server.address"])
    for r in data.evidence:  # proxies traced with the same TLS attributes
        e = exec_of.get(r.get("trace_id"))
        if e and r.get("group") in CLASSICAL:
            qv[e].add(r["upstream_host"])
    return {e: sorted(v) for e, v in qv.items()}, seen_group


def main(*runs):
    out = {}
    for rd in runs:
        name = os.path.basename(rd.rstrip("/"))
        cdir = os.path.join(ROOT, "results", "cboms", name)
        n, invalid = emit(rd, cdir)
        t0 = time.perf_counter()
        ans = consumer.answer(consumer.load(cdir), json.load(open(os.path.join(STATIC, "agent-static-cbom.cdx.json"))),
                              json.load(open(os.path.join(STATIC, "agent-sbom.cdx.json"))))
        ans["seconds"] = round(time.perf_counter() - t0, 3)
        ans["input_bytes"] = sum(os.path.getsize(os.path.join(cdir, f)) for f in os.listdir(cdir))
        tr, groups_seen = tracing_answers(rd)
        cb = set(json.load(open(os.path.join(cdir, f)))["metadata"]["properties"][0]["value"]
                 for f in os.listdir(cdir)
                 if any(p["name"] == "agentcbom:execution:exposure" and p["value"] == "exposed"
                        for p in json.load(open(os.path.join(cdir, f)))["metadata"]["properties"]))
        q1_cbom_all = set()
        for f in os.listdir(cdir):
            b = json.load(open(os.path.join(cdir, f)))
            if any(p["name"] == "agentcbom:segment:exposure" and p["value"] in consumer.QV for s in b["services"] for p in s.get("properties", [])):
                q1_cbom_all.add(consumer.props(b["metadata"])["agentcbom:execution:id"])
        agree = len(q1_cbom_all & set(tr)) / len(q1_cbom_all | set(tr)) if q1_cbom_all | set(tr) else 1.0
        out[name] = {"cboms": n, "schema_invalid_of_30": invalid, "consumer": ans,
                     "tracing_comparison": {"q1_tracing_count": len(tr), "q1_cbom_count": len(q1_cbom_all),
                                            "q1_jaccard": round(agree, 4), "spans_with_tls_group": groups_seen,
                                            "answerable_from_traces": {"Q1": groups_seen > 0, "Q4": groups_seen > 0, "Q2": False,
                                                                       "Q3": False, "Q5": False}},
                     "exposed_label_count": len(cb)}
        print(name, json.dumps(out[name]["tracing_comparison"]), ans["Q1_executions_with_quantum_vulnerable_dependencies"]["count"],
              ans["Q3_executions_with_incomplete_evidence"]["by_aggregate"], ans["Q5_traceability_to_baseline"]["traced_share"])
    json.dump(out, open(os.path.join(ROOT, "results", "consumer.json"), "w"), indent=1)


if __name__ == "__main__":
    main(*sys.argv[1:])
