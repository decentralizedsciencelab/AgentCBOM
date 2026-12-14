"""Compare a clean-container reproduction (deploy/reproduce.sh, REPS=1) with the reported runs, seed by seed.

    python experiments/compare_repro.py <results-repro-dir> > results/container-repro-compare.json
"""
import glob
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def main(repro):
    out = []
    for d in sorted(glob.glob(os.path.join(repro, "runs", "*-s*"))):
        name = os.path.basename(d)
        host = os.path.join(ROOT, "results", "runs", name, "metrics.json")
        if not (os.path.exists(host) and os.path.exists(os.path.join(d, "metrics.json"))):
            continue
        c, h = json.load(open(os.path.join(d, "metrics.json")))["eval"], json.load(open(host))["eval"]
        row = {"run": name, "oracle_labels_identical": c["workload"]["label_counts"] == h["workload"]["label_counts"]}
        if "AgentCBOM" in c["methods"] and "AgentCBOM" in h["methods"]:
            ca, ha = c["methods"]["AgentCBOM"], h["methods"]["AgentCBOM"]
            row.update(agentcbom_labels_identical=ca["label_confusion"] == ha["label_confusion"],
                       first_hop_f1_container=ca["attribution_first_hop"]["f1"], first_hop_f1_reported=ha["attribution_first_hop"]["f1"],
                       false_pq_container=ca["false_pq_claims"], false_pq_reported=ha["false_pq_claims"])
        out.append(row)
    summary = {"runs_compared": len(out), "oracle_labels_identical": sum(r["oracle_labels_identical"] for r in out),
               "agentcbom_labels_identical": sum(r.get("agentcbom_labels_identical", False) for r in out),
               "agentcbom_runs": sum("agentcbom_labels_identical" in r for r in out)}
    print(json.dumps({"summary": summary, "runs": out}, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
