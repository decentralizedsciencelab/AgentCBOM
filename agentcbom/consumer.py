"""A lightweight inventory consumer that reads only CycloneDX documents.

It answers post-quantum readiness questions from a directory of execution-scoped
AgentCBOMs plus the build's static CBOM and SBOM. It never touches spans, packet
captures, or hop logs: everything it uses is in the BOMs, so the same questions can
be answered by any party that receives the files.

    python agentcbom/consumer.py <dir-with-execution-cboms> <static-cbom.json> [<sbom.json>]
"""
import glob
import json
import os
import sys
import time
from collections import Counter, defaultdict

QV = {"classical-qv", "unencrypted"}


def props(obj):
    return {p["name"]: p["value"] for p in obj.get("properties", [])}


def serial_of(link):
    """urn:cdx:<uuid>/<version>#<ref> -> (uuid, ref)"""
    body = link.split("urn:cdx:", 1)[1]
    uuid, _, rest = body.partition("/")
    return uuid, rest.partition("#")[2] or None


def load(dirpath):
    boms = []
    for p in sorted(glob.glob(os.path.join(dirpath, "*.cdx.json"))):
        with open(p) as f:
            boms.append(json.load(f))
    return boms


def answer(boms, baseline, sbom=None):
    base_refs = {c["bom-ref"] for c in baseline.get("components", [])} | {s["bom-ref"] for s in baseline.get("services", [])}
    base_uuid = baseline["serialNumber"].split(":")[-1]
    sbom_uuid = sbom["serialNumber"].split(":")[-1] if sbom else None
    base_to_sbom = any(serial_of(x["url"])[0] == sbom_uuid for x in baseline.get("externalReferences", [])
                       if x.get("type") == "bom") if sbom else None
    q1, q3, labels = {}, {}, Counter()
    q2_endpoints, q4 = Counter(), defaultdict(Counter)
    traced = untraced = 0
    untraced_items = Counter()
    linked = 0
    for b in boms:
        m = props(b["metadata"])
        ex = m["agentcbom:execution:id"]
        labels[m["agentcbom:execution:exposure"]] += 1
        # Q1: quantum-vulnerable dependencies exercised by this execution
        bad = sorted(s["name"] for s in b.get("services", [])
                     if {p["value"] for p in s.get("properties", []) if p["name"] == "agentcbom:segment:exposure"} & QV)
        if bad:
            q1[ex] = bad
        # Q2: dependencies absent from the declared build inventory
        for s in b.get("services", []):
            if props(s).get("agentcbom:dependency:category") == "observed-undeclared":
                q2_endpoints[s["name"]] += 1
        # Q3: incomplete evidence (native compositions + the boundary claim's reasoning)
        agg = next((c["aggregate"] for c in b.get("compositions", []) if c.get("dependencies") == ["agent"]), "not_specified")
        if agg != "complete":
            claim = {c["bom-ref"]: c for c in b.get("declarations", {}).get("claims", [])}.get("claim:boundary-completeness", {})
            q3[ex] = {"aggregate": agg, "why": claim.get("reasoning", "")[:160],
                      "unknown": sorted(d for c in b.get("compositions", []) if c["aggregate"] == "unknown" for d in c["dependencies"])}
        # Q4: endpoints that introduce classical key establishment
        for s in b.get("services", []):
            cls = {p["value"] for p in s.get("properties", []) if p["name"] == "agentcbom:segment:exposure"}
            for c in cls & QV:
                q4[s["name"]][c] += 1
        # Q5: traceability of execution dependencies to the baseline via BOM-Link
        if any(x.get("type") == "bom" and serial_of(x["url"])[0] == base_uuid for x in b.get("externalReferences", [])):
            linked += 1
        for item in [s["bom-ref"] for s in b.get("services", [])
                     if not s["name"].startswith("unobserved") and props(s).get("agentcbom:dependency:category") != "declared-unobserved"] + \
                    [c["bom-ref"] for c in b.get("components", []) if c["bom-ref"].startswith("alg:")]:
            if item in base_refs:
                traced += 1
            else:
                untraced += 1
                untraced_items[item] += 1
    n = len(boms)
    return {
        "executions": n, "labels": dict(labels),
        "Q1_executions_with_quantum_vulnerable_dependencies": {"count": len(q1), "share": round(len(q1) / n, 4) if n else None,
                                                                "examples": dict(list(sorted(q1.items()))[:3])},
        "Q2_dependencies_absent_from_build_inventory": {"endpoints": dict(q2_endpoints.most_common()),
                                                        "executions_affected": sum(1 for b in boms if any(
                                                            props(s).get("agentcbom:dependency:category") == "observed-undeclared"
                                                            for s in b.get("services", [])))},
        "Q3_executions_with_incomplete_evidence": {"count": len(q3), "by_aggregate": dict(Counter(v["aggregate"] for v in q3.values())),
                                                   "examples": dict(list(sorted(q3.items()))[:2])},
        "Q4_endpoints_introducing_classical_key_establishment": {h: dict(c) for h, c in sorted(q4.items(), key=lambda kv: -sum(kv[1].values()))},
        "Q5_traceability_to_baseline": {"executions_linked_by_bom_link": linked, "baseline_linked_to_sbom": base_to_sbom,
                                        "dependencies_traced": traced, "dependencies_untraced": untraced,
                                        "traced_share": round(traced / (traced + untraced), 4) if traced + untraced else None,
                                        "untraced": dict(untraced_items.most_common())},
        "readiness_gate": {"policy": "every execution pq-boundary-complete",
                           "passes": labels.get("pq-boundary-complete", 0) == n and n > 0,
                           "blocking_executions": n - labels.get("pq-boundary-complete", 0)},
    }


def main(dirpath, static_cbom, sbom=None):
    t0 = time.perf_counter()
    boms = load(dirpath)
    base = json.load(open(static_cbom))
    sb = json.load(open(sbom)) if sbom else None
    out = answer(boms, base, sb)
    out["input_bytes"] = sum(os.path.getsize(p) for p in glob.glob(os.path.join(dirpath, "*.cdx.json")))
    out["seconds"] = round(time.perf_counter() - t0, 3)
    print(json.dumps(out, indent=1))
    return out


if __name__ == "__main__":
    main(*sys.argv[1:])
