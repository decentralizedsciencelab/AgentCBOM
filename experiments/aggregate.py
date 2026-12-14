"""Aggregate per-run metrics into results/summary.json (mean, sd, 95% CI over seeds)."""
import glob
import json
import math
import os
import statistics
from collections import defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RES = os.path.join(ROOT, "results")
T95 = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}
KEYS = ("classification_accuracy", "classification_errors", "evidence_completeness", "correct_completeness",
        "exposure_precision", "exposure_recall", "false_pq_claims", "pq_claims", "pq_claim_recall", "false_ready_claims",
        "ready_claims", "ready_claim_recall", "unverified_share", "boundary_complete_claims", "boundary_complete_precision",
        "low_confidence_segments", "low_confidence_carriage_correct", "exposed_low_basis", "executions_output",
        "orphan_traces", "unmatched_instances")


def ms(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    m = statistics.mean(xs)
    sd = statistics.stdev(xs) if len(xs) > 1 else 0.0
    return {"mean": m, "sd": sd, "ci95": T95.get(len(xs), 1.96) * sd / math.sqrt(len(xs)) if len(xs) > 1 else 0.0,
            "n": len(xs), "min": min(xs), "max": max(xs)}


def main():
    by = defaultdict(list)
    for p in sorted(glob.glob(os.path.join(RES, "runs", "*", "metrics.json"))):
        m = json.load(open(p))
        by[m["name"]].append(m)
    out = {}
    for name, runs in sorted(by.items()):
        s = {"runs": len(runs), "n": runs[0]["n"], "concurrency": runs[0]["concurrency"],
             "latency_mean_ms": ms([r["latency"]["mean_ms"] for r in runs if r["latency"]]),
             "latency_p95_ms": ms([r["latency"]["p95_ms"] for r in runs if r["latency"]]),
             "errors": ms([r["latency"]["errors"] for r in runs if r["latency"]]),
             "sensor_cpu_s": ms([r["sensor_cpu_s"] for r in runs]), "wall_s": ms([r["wall_s"] for r in runs]),
             "spans_bytes_per_exec": ms([r["telemetry_bytes"]["spans"] / r["n"] for r in runs]),
             "sensor_bytes_per_exec": ms([r["telemetry_bytes"]["sensor"] / r["n"] for r in runs]),
             "evidence_bytes_per_exec": ms([r["telemetry_bytes"]["evidence"] / r["n"] for r in runs])}
        if "instances" in runs[0].get("eval", {}):
            s["instances"] = {k: ms([r["eval"]["instances"][k] for r in runs]) for k in runs[0]["eval"]["instances"]}
        if runs[0].get("port_reuse"):
            s["port_reuse"] = ms([r["port_reuse"]["reused_4tuples"] for r in runs])
            s["handshakes"] = ms([r["port_reuse"]["handshakes"] for r in runs])
        if "eval" in runs[0]:
            w = [r["eval"]["workload"] for r in runs]
            s["workload"] = {"exposed_share": ms([x["exposed_share"] for x in w]), "distinct_profiles": ms([x["distinct_profiles"] for x in w]),
                             "executions": ms([x["executions"] for x in w])}
            cats = defaultdict(list)
            for x in w:
                for k, v in x["segment_categories"].items():
                    cats[k].append(v)
            s["workload"]["segments"] = {k: ms(v) for k, v in cats.items()}
            s["methods"] = {}
            for meth in runs[0]["eval"]["methods"]:
                rs = [r["eval"]["methods"][meth] for r in runs if meth in r["eval"]["methods"]]
                d = {k: ms([x.get(k) for x in rs]) for k in KEYS}
                for part in ("attribution_all", "attribution_first_hop", "attribution_downstream"):
                    d[part] = {k: ms([x[part][k] for x in rs]) for k in ("precision", "recall", "f1", "gt", "tp")}
                for part in ("request_first_hop", "request_downstream"):
                    d[part] = None if rs[0].get(part) is None else \
                        {k: ms([x[part][k] for x in rs]) for k in ("precision", "recall", "recall_correct_class", "gt")}
                s["methods"][meth] = d
            det = [r["eval"].get("agentcbom_detail", {}) for r in runs]
            reasons = defaultdict(list)
            for dd in det:
                for k, v in dd.get("unknown_reasons", {}).items():
                    reasons[k].append(v)
            s["agentcbom_unknown_reasons"] = {k: sum(v) / len(runs) for k, v in reasons.items()}
            s["agentcbom_not_transmitted"] = ms([dd.get("not_transmitted_segments") for dd in det])
        if "cbom" in runs[0]:
            s["cbom"] = {k: ms([r["cbom"][k] for r in runs]) for k in ("emit_ms_mean", "validate_ms_mean", "bytes_mean", "bytes_p95", "schema_invalid", "validated")}
            s["correlate_ms_per_exec"] = ms([r.get("correlate_ms_per_exec") for r in runs])
        out[name] = s
    json.dump(out, open(os.path.join(RES, "summary.json"), "w"), indent=1)
    print(f"{len(out)} configurations aggregated")


if __name__ == "__main__":
    main()
