"""Pooled analysis of the real-framework-agent study: results/realagent/realagent.json.

Reads only the raw runs under results/realagent/runs/main-s*/ (spans, sensor records, hop evidence, server and
public ground truth) and re-derives everything; nothing is taken from the per-seed metrics.json except the
schema-validation counts of the CBOMs that were emitted during the run.

Intervals
  attribution F1   95% percentile bootstrap over executions (2,000 resamples of the pooled executions), plus the
                   project's convention (mean and 95% t-interval over seeds)
  rates            95% Wilson interval; for 0 events the exact one-sided 95% upper bound 1-0.05^(1/n) is added

Usage: python experiments/realagent_summary.py [--name main]
"""
import argparse
import copy
import glob
import json
import math
import os
import random
import statistics
import sys
from collections import Counter, defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path[:0] = [os.path.dirname(__file__), os.path.join(ROOT, "agentcbom"), os.path.join(ROOT, "testbed")]
from baselines import correlator_method  # noqa: E402
from correlate import RunData, load_jsonl  # noqa: E402
from evaluate import FIRST_HOP, PQ_CLAIMS, READY_CLAIMS, RESOLVE, Truth, method_pairs  # noqa: E402
from topology import BOUNDARY, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY  # noqa: E402

RES = os.path.join(ROOT, "results", "realagent")
METHODS = ["AgentCBOM", "B4b-otel-tls", "A1-first-hop", "A3-no-sensor", "B3", "B3+"]
CATS = ["first_hop", "first_hop_testbed", "first_hop_public", "downstream", "downstream_subagent", "downstream_proxy", "all"]
T95 = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p, d = k / n, 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    out = {"k": k, "n": n, "rate": round(p, 4), "ci95": [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]}
    if k == 0:
        out["upper95_one_sided_exact"] = round(1 - 0.05 ** (1 / n), 4)
    return out


def f1(tp, pred, gt):
    p, r = (tp / pred if pred else None), (tp / gt if gt else None)
    return (2 * p * r / (p + r) if p and r else 0.0), p, r


def cats_of(conn, origin):
    if conn.startswith(FIRST_HOP):
        return ["all", "first_hop", "first_hop_public" if conn.split("->")[1].startswith("127.0.3.") else "first_hop_testbed"]
    o = origin.get(conn)
    sub = "downstream_subagent" if o == "delegate.lab" else "downstream_proxy" if o else None
    return ["all", "downstream"] + ([sub] if sub else [])


def attribution(per_exec, cat, rnd, B=2000):
    """per_exec: {exec: {cat: [tp, pred, gt]}} -> pooled F1 with bootstrap CI."""
    ids = sorted(per_exec)
    rows = [per_exec[e].get(cat, (0, 0, 0)) for e in ids]
    tot = [sum(r[i] for r in rows) for i in range(3)]
    f, p, r = f1(*tot)
    boots = []
    for _ in range(B):
        s = [0, 0, 0]
        for _ in range(len(rows)):
            x = rows[rnd.randrange(len(rows))]
            s[0] += x[0]
            s[1] += x[1]
            s[2] += x[2]
        boots.append(f1(*s)[0])
    boots.sort()
    return {"tp": tot[0], "pred": tot[1], "gt": tot[2], "precision": round(p, 4) if p is not None else None,
            "recall": round(r, 4) if r is not None else None, "f1": round(f, 4),
            "f1_ci95_bootstrap": [round(boots[int(0.025 * B)], 4), round(boots[int(0.975 * B) - 1], 4)],
            "executions_with_pairs": sum(1 for x in rows if x[2] or x[1])}


def over_seeds(vals):
    vals = [v for v in vals if v is not None]
    if len(vals) < 2:
        return {"mean": vals[0] if vals else None, "n": len(vals)}
    m, sd = statistics.mean(vals), statistics.stdev(vals)
    h = T95.get(len(vals), 1.96) * sd / math.sqrt(len(vals))
    return {"mean": round(m, 4), "sd": round(sd, 4), "ci95_t": [round(m - h, 4), round(min(1.0, m + h), 4)], "min": round(min(vals), 4),
            "n": len(vals)}


def normalise_urls(data):
    """A copy of the run data in which url.full of default-port requests carries the real port.
    agent/agent.py formats the port from url.port, which is None for https://host/ URLs ('https://host:None/')."""
    d = copy.copy(data)
    d.spans = []
    for s in data.spans:
        u = s["attrs"].get("url.full")
        if u and ":None" in u:
            s = {**s, "attrs": {**s["attrs"], "url.full": u.replace(":None", f":{s['attrs'].get('server.port', 443)}", 1)}}
        d.spans.append(s)
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="main")
    ap.add_argument("--res", default="realagent", help="results subdirectory (realagent, realagent_crewai)")
    a = ap.parse_args()
    global RES
    RES = os.path.join(ROOT, "results", a.res)
    runs = sorted(d for d in glob.glob(os.path.join(RES, "runs", f"{a.name}-s*")) if os.path.exists(os.path.join(d, "metrics.json"))
                  and "_failedrun_" not in d and not d.endswith("_old"))
    rnd = random.Random(20261207)
    static_inv = json.load(open(os.path.join(ROOT, "results", "static", "static_inventory.json")))
    per = {m: {} for m in METHODS}             # method -> exec -> cat -> [tp, pred, gt]
    seed_f1 = {m: defaultdict(list) for m in METHODS}
    labels = {m: {} for m in METHODS}
    truth, execs, extra, seg_notes = {}, {}, [], defaultdict(list)
    pub_class = Counter()
    metrics = []
    ac_segments = {}
    url_fix = {"validated": 0, "schema_invalid": 0}
    for rd in runs:
        m = json.load(open(os.path.join(rd, "metrics.json")))
        metrics.append(m)
        T = Truth(rd)
        data = RunData.load(rd)
        truth.update(T.labels)
        for e in load_jsonl(os.path.join(rd, "executions.jsonl")):
            execs[e["exec"]] = e
        origin = {}
        for p in glob.glob(os.path.join(rd, "gt", "*.jsonl")):
            for r in load_jsonl(p):
                if r.get("ev") == "upconn":
                    origin[r["upconn"]] = r["host"]
        for meth in METHODS:
            ex, _ = correlator_method(meth, data, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE, boundary=BOUNDARY)
            pred, _ = method_pairs(ex, T)
            run_per = defaultdict(lambda: defaultdict(lambda: [0, 0, 0]))
            for k in pred:
                for c in cats_of(k[1], origin):
                    run_per[k[0]][c][1] += 1
                    run_per[k[0]][c][0] += k in T.pairs
            for k in T.pairs:
                for c in cats_of(k[1], origin):
                    run_per[k[0]][c][2] += 1
            for e in T.labels:
                run_per[e]  # executions without any pair still count in the resampling
            for e, v in run_per.items():
                per[meth][e] = {c: tuple(x) for c, x in v.items()}
            for c in CATS:
                tot = [sum(v.get(c, (0, 0, 0))[i] for v in run_per.values()) for i in range(3)]
                seed_f1[meth][c].append(f1(*tot)[0] if tot[2] else None)
            for e in ex:
                labels[meth][e["execution_id"]] = e["label"]
            if meth == "AgentCBOM":
                for e in ex:
                    ac_segments[e["execution_id"]] = e
                    for s in e["segments"]:
                        if s.get("conn") and s.get("transmitted", True):
                            k = (e["execution_id"],) + T.map_instance(s["conn"], s.get("t0"))
                            if k not in T.pairs and s["conn"].startswith(FIRST_HOP):
                                extra.append({"exec": k[0], "service": s.get("service"), "request_status": s.get("request_status"),
                                              "instance_matched": k[2] is not None, "sources": s.get("sources")})
                            if k in T.pairs and s["conn"].split("->")[1].startswith("127.0.3."):
                                pub_class[f"{s.get('service')}|oracle={T.pairs[k]}|agentcbom={s['cls']}"] += 1
                    for n in e["notes"]:
                        seg_notes[n].append(e["execution_id"])
                # CBOMs once more with the default-port URL bug normalised, to isolate its effect on validity
                from cbom import execution_cbom, validate
                exn, _ = correlator_method("AgentCBOM", normalise_urls(data), DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE,
                                           boundary=BOUNDARY)
                for e in exn:
                    bom = json.loads(json.dumps(execution_cbom(e, set(static_inv["declared_services"]), static_inv["cbom_serial"], BOUNDARY)))
                    url_fix["validated"] += 1
                    url_fix["schema_invalid"] += validate(bom) is not None

    n = len(truth)
    tools = lambda e: [t for turn in e["turns"] for t in turn]  # noqa: E731
    out = {"runs": [os.path.basename(r) for r in runs], "executions": n,
           "oracle_labels": dict(Counter(truth.values())),
           "attribution": {m: {c: {**attribution(per[m], c, rnd), "over_seeds": over_seeds(seed_f1[m][c])} for c in CATS} for m in METHODS}}

    # ---- labels: claims the oracle contradicts ----
    lab = {}
    for m in METHODS:
        pl = {e: labels[m].get(e, "unverified") for e in truth}
        pq = [e for e in truth if pl[e] in PQ_CLAIMS]
        ready = [e for e in truth if pl[e] in READY_CLAIMS]
        exp_t = [e for e in truth if truth[e] == "exposed"]
        exp_p = [e for e in truth if pl[e] == "exposed"]
        lab[m] = {"confusion": dict(Counter(f"{truth[e]}->{pl[e]}" for e in truth)),
                  "false_pq_claims": wilson(sum(truth[e] != "pq" for e in pq), n), "pq_claims": len(pq),
                  "false_ready_claims": wilson(sum(truth[e] != "pq" for e in ready), n), "ready_claims": len(ready),
                  "exposure_recall": wilson(sum(pl[e] == "exposed" for e in exp_t), len(exp_t)),
                  "exposure_precision": wilson(sum(truth[e] == "exposed" for e in exp_p), len(exp_p)),
                  "unverified": wilson(sum(pl[e] == "unverified" for e in truth), n)}
    out["labels"] = lab

    # ---- AgentCBOM vs TLS-enriched tracing (B4b) on the same executions ----
    ac, b4 = labels["AgentCBOM"], labels["B4b-otel-tls"]
    tier = lambda l: "pq" if l in PQ_CLAIMS else l  # noqa: E731  (B4b has no boundary tier: compare exposed / pq / unverified)
    diff = [e for e in truth if tier(ac.get(e, "unverified")) != tier(b4.get(e, "unverified"))]
    why = Counter()
    rows = []
    for e in diff:
        segs = ac_segments[e]["segments"] if e in ac_segments else []
        cause = []
        if any("handshake-sensor" in (s.get("sources") or []) and "tool-span" in (s.get("sources") or []) for s in segs):
            cause.append("uninstrumented client seen only by the sensor (fallback F)")
        if any((s.get("reason") or "").startswith("undeclared intermediary") for s in segs):
            cause.append("Via names an undeclared intermediary")
        if any((s.get("reason") or "").startswith("uninstrumented client") for s in segs):
            cause.append("uninstrumented client, no evidence")
        if any("span is missing" in (s.get("reason") or "") for s in segs):
            cause.append("request counted but span missing")
        if any("resum" in (s.get("reason") or "") for s in segs):
            cause.append("resumption")
        if any("no handshake evidence" in (s.get("reason") or "") for s in segs):
            cause.append("no handshake evidence")
        cause = " + ".join(cause) or "other"
        key = f"oracle={truth[e]} | AgentCBOM={ac.get(e)} | B4b={b4.get(e)} | {cause}"
        why[key] += 1
        rows.append({"exec": e, "task_id": execs[e]["task_id"], "oracle": truth[e], "agentcbom": ac.get(e), "b4b": b4.get(e), "cause": cause})
    no_legacy = [e for e in truth if "price_quote" not in tools(execs[e])]
    out["vs_tls_enriched_tracing"] = {
        "executions": n, "labels_differ": len(diff), "labels_differ_breakdown": dict(why),
        "agentcbom_right_b4b_wrong": sum(1 for e in diff if (truth[e] == "exposed") == (ac.get(e) == "exposed") and
                                         (truth[e] == "exposed") != (b4.get(e) == "exposed")),
        "b4b_false_pq_claims": lab["B4b-otel-tls"]["false_pq_claims"], "agentcbom_false_pq_claims": lab["AgentCBOM"]["false_pq_claims"],
        "b4b_exposure_recall": lab["B4b-otel-tls"]["exposure_recall"], "agentcbom_exposure_recall": lab["AgentCBOM"]["exposure_recall"],
        "without_uninstrumented_tool": {
            "executions": len(no_legacy),
            "labels_differ": sum(1 for e in diff if e in set(no_legacy)),
            "b4b_false_pq_claims": wilson(sum(1 for e in no_legacy if b4.get(e) in PQ_CLAIMS and truth[e] != "pq"), len(no_legacy)),
            "agentcbom_false_pq_claims": wilson(sum(1 for e in no_legacy if ac.get(e) in PQ_CLAIMS and truth[e] != "pq"), len(no_legacy)),
            "b4b_missed_exposed": sum(1 for e in no_legacy if truth[e] == "exposed" and b4.get(e) != "exposed"),
            "agentcbom_missed_exposed": sum(1 for e in no_legacy if truth[e] == "exposed" and ac.get(e) != "exposed")},
        "readiness_tier": {"agentcbom_boundary_complete": sum(1 for e in truth if ac.get(e) == "pq-boundary-complete"),
                           "agentcbom_pq_observed_only": sum(1 for e in truth if ac.get(e) == "pq-observed"),
                           "b4b_pq_observed": sum(1 for e in truth if b4.get(e) == "pq-observed"),
                           "b4b_pq_observed_with_terminal_outside_boundary": sum(
                               1 for e in truth if b4.get(e) == "pq-observed" and e in ac_segments
                               and ac_segments[e]["assurance"]["terminals_outside_boundary"])},
        "differing_executions": rows[:200]}

    # ---- first-hop pairs the oracle does not have ----
    out["first_hop_extra_pairs"] = {"count": len(extra), "by_request_status": dict(Counter(str(x["request_status"]) for x in extra)),
                                    "by_service": dict(Counter(str(x["service"]) for x in extra)),
                                    "instance_unmatched": sum(1 for x in extra if not x["instance_matched"])}

    # ---- CBOMs ----
    emitted = sum(m["cbom"]["emitted"] for m in metrics)
    invalid = sum(m["cbom"]["schema_invalid"] for m in metrics)
    reasons = Counter()
    for m in metrics:
        for _, err in m["cbom"]["errors"]:
            reasons["default-port URL rendered as ':None' (not an IRI reference)" if ":None" in err else err[:80]] += 1
    out["cbom"] = {"emitted": emitted, "validated": sum(m["cbom"]["validated"] for m in metrics), "schema_invalid": wilson(invalid, emitted),
                   "invalid_reasons_sampled": dict(reasons),
                   "with_default_port_url_normalised": {"validated": url_fix["validated"], "schema_invalid": url_fix["schema_invalid"]},
                   "bytes_mean": round(statistics.mean(m["cbom"]["bytes_mean"] for m in metrics))}

    # ---- what the model did ----
    E = list(execs.values())
    need_d = [e for e in E if e["needs_delegation"]]
    need_p = [e for e in E if e["needs_public_fetch"]]
    sub = defaultdict(int)
    for m in metrics:
        for k in ("delegated_requests", "errors", "no_tool_call"):
            sub[k] += m["subagent"][k]
    out["behaviour"] = {
        "executions": len(E), "errors": wilson(sum(e["status"] != "ok" for e in E), len(E)),
        "error_kinds": dict(Counter(e["status"] for e in E if e["status"] != "ok")),
        "no_tool_call": wilson(sum(1 for e in E if not tools(e)), len(E)),
        "delegation_required_not_delegated": wilson(sum(1 for e in need_d if "ask_research_agent" not in tools(e)), len(need_d)),
        "delegated_executions": sum(1 for e in E if "ask_research_agent" in tools(e)),
        "delegated_without_being_required": sum(1 for e in E if not e["needs_delegation"] and "ask_research_agent" in tools(e)),
        "public_fetch_required_not_fetched": wilson(sum(1 for e in need_p if "fetch_public_page" not in tools(e)), len(need_p)),
        "subagent_tasks": sub["delegated_requests"], "subagent_errors": wilson(sub["errors"], sub["delegated_requests"]),
        "subagent_no_tool_call": wilson(sub["no_tool_call"], sub["delegated_requests"]),
        "model_calls_supervisor": sum(len(e["turns"]) for e in E),
        "model_calls_per_execution_mean": round(sum(len(e["turns"]) for e in E) / len(E), 2),
        "model_turns_without_tool_call_before_last": sum(1 for e in E for t in e["turns"][:-1] if not t),
        "requests_counted_per_execution_mean": round(sum(e["requests_counted"] for e in E) / len(E), 2),
        "tokens_in_per_execution_mean": round(sum(e["tokens_in"] for e in E) / len(E)),
        "tokens_out_per_execution_mean": round(sum(e["tokens_out"] for e in E) / len(E)), "tool_calls": sum(len(tools(e)) for e in E),
        "tool_call_counts": dict(Counter(t for e in E for t in tools(e))),
        "distinct_tool_paths": len({json.dumps(e["turns"]) for e in E}),
        "tool_errors": dict(Counter(k[0] + ":" + k[1] for e in E for k in e["tool_errors"])),
        "fallback_executions": sum(e["fallbacks"] > 0 for e in E),
        "per_task": {str(t): {"executions": sum(1 for e in E if e["task_id"] == t),
                              "no_tool_call": sum(1 for e in E if e["task_id"] == t and not tools(e)),
                              "delegated": sum(1 for e in E if e["task_id"] == t and "ask_research_agent" in tools(e)),
                              "needs_delegation": any(e["needs_delegation"] for e in E if e["task_id"] == t),
                              "oracle_labels": dict(Counter(truth.get(e["exec"], "none") for e in E if e["task_id"] == t)),
                              "distinct_tool_paths": len({json.dumps(e["turns"]) for e in E if e["task_id"] == t})}
                     for t in sorted({e["task_id"] for e in E})},
        "latency_s_mean": round(statistics.mean(e["t_end"] - e["t_start"] for e in E), 1),
        "wall_s_total": round(sum(m["wall_s"] for m in metrics))}

    # ---- public endpoints ----
    groups, hdr, uas, pr, pc = Counter(), set(), set(), 0, 0
    statuses = Counter()
    for rd, m in zip(runs, metrics):
        for k, v in m["public_gt"]["groups"].items():
            groups[k] += v
        hdr |= set(m["public_gt"]["header_names_sent_to_public_hosts"])
        uas |= set(m["public_gt"]["user_agents_sent"])
        pr += m["public_gt"]["requests"]
        pc += m["public_gt"]["connections"]
        for r in load_jsonl(os.path.join(rd, "pubgt", "requests.jsonl")):
            statuses[f"{r['host']}|{r['status']}"] += 1
    out["public_endpoints"] = {"requests": pr, "connections": pc, "oracle_group_per_connection": dict(groups),
                               "class_oracle_vs_agentcbom_on_attributed_pairs": dict(pub_class),
                               "http_status": dict(statuses), "header_names_sent": sorted(hdr), "user_agents_sent": sorted(uas),
                               "via_undeclared_notes": {k: len(v) for k, v in seg_notes.items()}}
    out["evidence"] = {"sensor": [m["eval"]["sensor_stats"] for m in metrics],
                       "agentcbom_unknown_reasons": dict(sum((Counter(m["eval"]["agentcbom_detail"]["unknown_reasons"]) for m in metrics), Counter())),
                       "outside_boundary_terminals": dict(sum((Counter(m["eval"]["agentcbom_detail"]["outside_boundary"]) for m in metrics), Counter())),
                       "agentcbom_labels": dict(sum((Counter(m["eval"]["agentcbom_detail"]["labels"]) for m in metrics), Counter())),
                       "request_level": {k: over_seeds([m["eval"]["methods"]["AgentCBOM"][k]["recall"] for m in metrics])
                                         for k in ("request_first_hop", "request_downstream")},
                       "classification_errors": sum(m["eval"]["methods"]["AgentCBOM"]["classification_errors"] for m in metrics),
                       "boundary_complete_precision": [m["eval"]["methods"]["AgentCBOM"].get("boundary_complete_precision") for m in metrics]}
    outp = os.path.join(RES, "realagent.json" if a.name == "main" else f"realagent-{a.name}.json")
    if os.path.exists(outp):   # never overwrite a results file: keep the previous one
        os.rename(outp, outp[:-5] + "_old.json" if not os.path.exists(outp[:-5] + "_old.json") else outp[:-5] + f"_old_{int(os.path.getmtime(outp))}.json")
    json.dump(out, open(outp, "w"), indent=1)
    brief = {m: {c: (out["attribution"][m][c]["f1"], out["attribution"][m][c]["f1_ci95_bootstrap"]) for c in CATS} for m in ("AgentCBOM", "B4b-otel-tls")}
    print(json.dumps({"executions": n, "attribution": brief, "cbom": out["cbom"]["schema_invalid"],
                      "false_ready": out["labels"]["AgentCBOM"]["false_ready_claims"],
                      "vs_b4b": {k: v for k, v in out["vs_tls_enriched_tracing"].items() if k != "differing_executions"}}, indent=1))


if __name__ == "__main__":
    main()
