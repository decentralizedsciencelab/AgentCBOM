"""Analyse the live PQC migration trials (results/migration/<variant>-s<seed>) into results/migration.json.

Per trial, executions are assigned to phases by start time relative to the upgrade (t_up) and drain (t_drain):
P1 before t_up, P3 between t_up and t_drain (to the end without drain), P4 after t_drain. "Affected" executions
are those whose oracle segments include an upgraded endpoint. Readiness assessments compared:
  configuration  the servers' configured policy: after t_up every upgraded endpoint is configured hybrid
  endpoint scan  latest scanner probe of each upgraded endpoint before the execution started (fresh handshake)
  B4b            TLS-enriched tracing (CPython 3.15 agent, spans carry the negotiated group); no boundary concept
  AgentCBOM      execution label; a readiness claim is pq-boundary-complete
All times are measured; nothing is interpolated. Residual exposure per endpoint is the time from t_up to the last
request the endpoint served over a connection it had accepted under the classical policy.
"""
import glob
import json
import os
import statistics
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path[:0] = [os.path.dirname(__file__), os.path.join(ROOT, "agentcbom"), os.path.join(ROOT, "testbed")]
from evaluate import Truth  # noqa: E402

RES = os.path.join(ROOT, "results")
PQ = {"pq-observed", "pq-boundary-complete"}


def jl(p):
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


def host_conns(rd, host):
    conns, order = {}, []
    for r in jl(os.path.join(rd, "gt", f"{host}.jsonl")):
        if r["ev"] == "conn":
            conns[r["conn"] + f"@{r['t']:.6f}"] = c = dict(t=r["t"], group=r.get("group"), gen=r.get("gen"), reqs=[], close=None)
            order.append((r["conn"], c))
        elif r["ev"] == "req":
            c = next((c for k, c in reversed(order) if k == r["conn"] and c["t"] <= r["t"]), None)
            if c is not None:
                c["reqs"].append(r["t"])
        elif r["ev"] == "close":
            c = next((c for k, c in reversed(order) if k == r["conn"] and c["close"] is None), None)
            if c is not None:
                c["close"] = r["t"]
    return [c for _, c in order]


def trial(rd):
    sch = json.load(open(os.path.join(rd, "schedule.json")))
    ev = {e["what"]: e["t"] for e in sch["events"]}
    t_up, t_drain = ev["upgrade"], ev.get("drain")
    execs = {e["exec"]: e for e in jl(os.path.join(rd, "executions.jsonl"))}
    T = Truth(rd)
    labels = json.load(open(os.path.join(rd, "labels.json")))
    upgraded = set(sch["upgraded"])
    scan = sorted(jl(os.path.join(rd, "scan.jsonl")), key=lambda r: r["t"])

    def phase(e):
        t = execs[e]["t_start"]
        return "P1" if t < t_up else ("P3" if (t_drain is None or t < t_drain) else "P4")

    def scan_ready(t):
        last = {}
        for r in scan:
            if r["t"] > t:
                break
            last[r["host"]] = r["group"]
        return all(last.get(h) == "X25519MLKEM768" for h in upgraded)

    affected = [e for e, segs in T.gt.items() if e in execs and any(s["host"] in upgraded for s in segs)]
    out = {"variant": sch["variant"], "seed": sch["seed"], "executions": len(execs), "affected": len(affected), "phases": {}}
    for P in ("P1", "P3", "P4"):
        ids = [e for e in affected if phase(e) == P]
        if not ids:
            continue
        truth_exp = {e for e in ids if T.labels[e] == "exposed"}
        claims = {
            "configuration": {e for e in ids if P != "P1"},
            "endpoint-scan": {e for e in ids if scan_ready(execs[e]["t_start"])},
            "B4b-tls-tracing": {e for e in ids if labels["B4b-otel-tls"].get(e) in PQ},
            "AgentCBOM": {e for e in ids if labels["AgentCBOM"].get(e) == "pq-boundary-complete"},
        }
        ac_exp = {e for e in ids if labels["AgentCBOM"].get(e) == "exposed"}
        out["phases"][P] = {
            "affected": len(ids), "truth_exposed": len(truth_exp),
            "false_ready": {m: len(c & truth_exp) for m, c in claims.items()},
            "missed_ready": {m: len((set(ids) - truth_exp) - c) for m, c in claims.items()},
            "agentcbom_exposed_tp": len(ac_exp & truth_exp), "agentcbom_exposed_fp": len(ac_exp - truth_exp),
            "agentcbom_labels": {l: sum(1 for e in ids if labels["AgentCBOM"].get(e) == l)
                                 for l in sorted({labels["AgentCBOM"].get(e) for e in ids}, key=str)},
        }
    post = [e for e in affected if execs[e]["t_start"] >= t_up]
    exp_post = [e for e in post if T.labels[e] == "exposed"]
    not_ready_ac = [e for e in post if labels["AgentCBOM"].get(e) != "pq-boundary-complete"]
    not_pq_b4b = [e for e in post if labels["B4b-otel-tls"].get(e) not in PQ]
    end = lambda L: max((execs[e]["t_end"] for e in L), default=t_up) - t_up  # noqa: E731
    first_scan = next((r["t"] for r in scan if r["t"] >= t_up and scan_ready(r["t"] + 1e-6)), None)
    out["after_upgrade"] = {
        "affected": len(post), "exposed": len(exp_post),
        "exposure_ends_s": end(exp_post),                         # truth: last exposed affected execution ends
        "agentcbom_confirms_s": end(not_ready_ac),                # last affected execution not boundary-complete
        "b4b_confirms_s": end(not_pq_b4b),
        "endpoint_scan_ready_s": (first_scan - t_up) if first_scan else None,
        "configuration_ready_s": 0.0,
        "trial_end_s": max(e["t_end"] for e in execs.values()) - t_up,
        "drain_s": (t_drain - t_up) if t_drain else None,
    }
    hosts = {}
    for h in sorted(upgraded):
        cs = [c for c in host_conns(rd, h) if c["reqs"]]
        cl = [c for c in cs if c["group"] != "X25519MLKEM768"]
        open_at_up = [c for c in cl if c["t"] < t_up and (c["close"] is None or c["close"] > t_up)]
        new_after = [c for c in cs if c["t"] >= t_up]
        last_classical = max((t for c in cl for t in c["reqs"] if t >= t_up), default=None)
        hosts[h] = {
            "classical_open_at_upgrade": len(open_at_up),
            "classical_closed_within_1s_of_upgrade": sum(1 for c in open_at_up if c["close"] and c["close"] - t_up < 1.0),
            "classical_used_after_upgrade": sum(1 for c in open_at_up if any(t >= t_up for t in c["reqs"])),
            "requests_on_classical_after_upgrade": sum(1 for c in cl for t in c["reqs"] if t >= t_up),
            "new_conns_after_upgrade": len(new_after),
            "new_conns_after_upgrade_hybrid": sum(1 for c in new_after if c["group"] == "X25519MLKEM768"),
            "residual_exposure_s": (last_classical - t_up) if last_classical else 0.0,
            "classical_lifetime_s": [round((c["close"] or c["reqs"][-1]) - c["t"], 3) for c in cl],
        }
    out["hosts"] = hosts
    # every execution of the trial (not only affected ones), so all methods are scored on the same set
    allx = [e for e in T.labels if e in execs]
    up_hosts = lambda e: any(s["host"] in upgraded for s in T.gt[e])  # noqa: E731
    ready = {
        "configuration": {e for e in allx if not up_hosts(e) or execs[e]["t_start"] >= t_up},
        "endpoint-scan": {e for e in allx if not up_hosts(e) or scan_ready(execs[e]["t_start"])},
        "AgentCBOM": {e for e in allx if labels["AgentCBOM"].get(e) == "pq-boundary-complete"},
    }
    exposed_pred = {m: set(allx) - r for m, r in ready.items()}
    exposed_pred["AgentCBOM"] = {e for e in allx if labels["AgentCBOM"].get(e) == "exposed"}
    exposed_pred["B4b-tls-tracing"] = {e for e in allx if labels["B4b-otel-tls"].get(e) == "exposed"}
    texp = {e for e in allx if T.labels[e] == "exposed"}
    out["all"] = {"executions": len(allx), "truth_exposed": len(texp),
                  "exposed_tp": {m: len(p & texp) for m, p in exposed_pred.items()},
                  "exposed_pred": {m: len(p) for m, p in exposed_pred.items()},
                  "false_ready": {m: len(r & texp) for m, r in ready.items()},
                  "false_pq_b4b": sum(1 for e in texp if labels["B4b-otel-tls"].get(e) in PQ)}
    return out


def summarize(trials):
    def stat(xs):
        xs = [x for x in xs if x is not None]
        return {"mean": statistics.mean(xs), "min": min(xs), "max": max(xs), "n": len(xs)} if xs else None
    S = {}
    for v in sorted({t["variant"] for t in trials}):
        tv = [t for t in trials if t["variant"] == v]
        s = {"trials": len(tv), "executions": sum(t["executions"] for t in tv), "affected": sum(t["affected"] for t in tv)}
        for P in ("P1", "P3", "P4"):
            ph = [t["phases"][P] for t in tv if P in t["phases"]]
            if not ph:
                continue
            s[P] = {"affected": sum(p["affected"] for p in ph), "truth_exposed": sum(p["truth_exposed"] for p in ph),
                    "false_ready": {m: sum(p["false_ready"][m] for p in ph) for m in ph[0]["false_ready"]},
                    "missed_ready": {m: sum(p["missed_ready"][m] for p in ph) for m in ph[0]["missed_ready"]},
                    "agentcbom_exposed_tp": sum(p["agentcbom_exposed_tp"] for p in ph),
                    "agentcbom_exposed_fp": sum(p["agentcbom_exposed_fp"] for p in ph)}
        a = [t["after_upgrade"] for t in tv]
        s["after_upgrade"] = {k: stat([x[k] for x in a]) for k in a[0] if k not in ()}
        s["after_upgrade"]["verification_error_s"] = stat([abs(x["agentcbom_confirms_s"] - x["exposure_ends_s"]) for x in a])
        s["hosts"] = {}
        for h in tv[0]["hosts"]:
            H = [t["hosts"][h] for t in tv]
            s["hosts"][h] = {k: (stat([x[k] for x in H]) if not isinstance(H[0][k], list)
                                 else stat([y for x in H for y in x[k]])) for k in H[0]}
        A = [t["all"] for t in tv]
        s["all"] = {"executions": sum(a["executions"] for a in A), "truth_exposed": sum(a["truth_exposed"] for a in A),
                    "exposed_tp": {m: sum(a["exposed_tp"][m] for a in A) for m in A[0]["exposed_tp"]},
                    "exposed_pred": {m: sum(a["exposed_pred"][m] for a in A) for m in A[0]["exposed_pred"]},
                    "false_ready": {m: sum(a["false_ready"][m] for a in A) for m in A[0]["false_ready"]},
                    "false_pq_b4b": sum(a["false_pq_b4b"] for a in A)}
        S[v] = s
    return S


def main():
    trials = [trial(rd) for rd in sorted(glob.glob(os.path.join(RES, "migration", "*-s*")))
              if os.path.exists(os.path.join(rd, "metrics.json"))]
    out = {"trials": trials, "summary": summarize(trials)}
    json.dump(out, open(os.path.join(RES, "migration.json"), "w"), indent=1)
    print(json.dumps(out["summary"], indent=1)[:6000])


if __name__ == "__main__":
    main()
