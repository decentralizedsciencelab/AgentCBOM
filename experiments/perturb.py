"""Post-hoc evidence-loss stress tests on recorded runs.

Deterministically removes a share of one evidence type from a recorded run and
re-scores the methods: client spans (lost or sampled-out telemetry), handshake
records (sensor loss), intermediary evidence records, and execution root spans.
The oracle is unchanged, so the question is whether lost evidence turns into
false post-quantum claims or into 'unverified'.
"""
import copy
import glob
import json
import os
import random
import statistics
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "agentcbom"))
from correlate import RunData  # noqa: E402
from evaluate import evaluate  # noqa: E402

METHODS = ["AgentCBOM", "A5-ungated", "A6-no-missing-span-check", "B3+"]


def perturb(data, kind, p, seed):
    d = copy.copy(data)
    rnd = random.Random(f"{kind}|{p}|{seed}")
    if kind == "client-spans":
        d.spans = [s for s in data.spans if not (s["kind"] == "CLIENT" and rnd.random() < p)]
    elif kind == "root-spans":
        d.spans = [s for s in data.spans if not (s["parent_id"] is None and rnd.random() < p)]
    elif kind == "handshakes":
        d.sensor = [r for r in data.sensor if not (r.get("ev") == "hs" and rnd.random() < p)]
    elif kind == "intermediary-evidence":
        d.evidence = [r for r in data.evidence if rnd.random() >= p]
    return d


def main(pattern="exp1-pooled-c16-s*"):
    runs = sorted(glob.glob(os.path.join(ROOT, "results", "runs", pattern)))
    out = {}
    for kind in ("client-spans", "handshakes", "intermediary-evidence", "root-spans"):
        for p in (0.05, 0.20):
            acc = {m: [] for m in METHODS}
            for rd in runs:
                base = RunData.load(rd)
                r, _ = evaluate(rd, methods=METHODS, data=perturb(base, kind, p, os.path.basename(rd)))
                for m in METHODS:
                    acc[m].append(r["methods"][m])
            out[f"{kind}@{p}"] = {m: {k: statistics.mean([x[k] for x in v if x[k] is not None]) if any(x[k] is not None for x in v) else None
                                      for k in ("false_pq_claims", "pq_claims", "false_ready_claims", "ready_claims",
                                                "exposure_recall", "exposure_precision", "unverified_share",
                                                "evidence_completeness", "correct_completeness", "executions_output")}
                                  for m, v in acc.items()}
            print(kind, p, {m: (round(v["false_pq_claims"], 2), round(v["unverified_share"], 3)) for m, v in out[f"{kind}@{p}"].items()})
    json.dump({"runs": [os.path.basename(r) for r in runs], "results": out},
              open(os.path.join(ROOT, "results", "perturbation.json"), "w"), indent=1)


if __name__ == "__main__":
    main(*sys.argv[1:])
