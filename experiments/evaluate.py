"""Metrics for one run: every method against the independent oracle.

Units
  connection instance   (4-tuple, establishment time). Ephemeral ports are reused,
                        so a 4-tuple alone can name several connections; the oracle
                        dates each instance by the server's accept time, methods by
                        handshake (sensor), client connect time (span), or upstream
                        connect time (hop evidence). A method instance is matched to
                        the oracle instance with the same 4-tuple whose establishment
                        time is nearest and within MATCH_S.
  request               one HTTP request received by a server (oracle) / one request
                        segment of a method (client span, hop evidence record, or
                        fallback tool span) with its time interval.

Quantities kept separate
  execution-to-connection attribution  (execution, instance) pairs: P/R/F1, first hop
                        and downstream
  request-level attribution  share of oracle requests that a method assigns to the
                        right execution AND the right instance (recall), and share of
                        method request segments that match an oracle request (precision)
  classification        on correctly attributed pairs with a known class: class correct?
  completeness          oracle instances with a correct pair and a KNOWN class, and
                        with a CORRECT class (reported separately)
  execution labels      exposure precision/recall; post-quantum claims (observed tier)
                        and readiness claims (boundary-complete tier) that the oracle
                        contradicts; share left unverified
Workload properties (exposed share, distinct endpoint x mechanism profiles) belong to
the synthetic workload, not to any method.
"""
import bisect
import json
import os
import sys
from collections import Counter, defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "testbed"))
sys.path.insert(0, os.path.join(ROOT, "agentcbom"))
sys.path.insert(0, os.path.dirname(__file__))
import oracle  # noqa: E402
from topology import AGENT_IP, BOUNDARY, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, SERVICES  # noqa: E402
from correlate import RunData, host_scoped  # noqa: E402
from baselines import b1_static, b2, correlator_method  # noqa: E402

CAT_TO_CLASS = {"pq-hybrid": "hybrid-pq", "pq-pure": "pure-pq", "pq-obsolete": "pq-nonstandard",
                "quantum-vulnerable": "classical-qv", "cleartext": "unencrypted", "unknown": "unknown"}
RESOLVE = {h: s["ip"] for h, s in SERVICES.items()}
FIRST_HOP = AGENT_IP + ":"
MATCH_S = 0.5       # instances of one 4-tuple are >= 1 s apart (TIME_WAIT reuse needs an older socket)
REQ_EPS = 0.05
PQ_CLAIMS = {"pq-observed", "pq-boundary-complete", "pq-ready-static"}
READY_CLAIMS = {"pq-boundary-complete", "pq-ready-static"}


class Truth:
    def __init__(self, run_dir):
        self.gt = oracle.ground_truth(run_dir)
        self.labels = {e: oracle.execution_truth(s) for e, s in self.gt.items()}
        self.inst = defaultdict(set)          # conn -> {t0}
        self.pairs = {}                       # (exec, conn, t0) -> class
        self.requests = []                    # (exec, conn, t0, t, class)
        for e, segs in self.gt.items():
            for s in segs:
                cls = CAT_TO_CLASS[s["category"]]
                self.inst[s["conn"]].add(s["t0"])
                self.pairs[(e, s["conn"], s["t0"])] = cls
                self.requests.append((e, s["conn"], s["t0"], s["t"], cls))
        self.inst_sorted = {c: sorted(x for x in v if x is not None) for c, v in self.inst.items()}

    def restrict(self, ids):
        """A copy limited to the executions in ids (instance index unchanged)."""
        import copy
        T = copy.copy(self)
        T.gt = {e: v for e, v in self.gt.items() if e in ids}
        T.labels = {e: v for e, v in self.labels.items() if e in ids}
        T.pairs = {k: v for k, v in self.pairs.items() if k[0] in ids}
        T.requests = [r for r in self.requests if r[0] in ids]
        return T

    def map_instance(self, conn, t0):
        """Oracle instance (conn, t0') for a method's (conn, t0), or (conn, None) if none matches."""
        cands = self.inst_sorted.get(conn, [])
        if t0 is None or not cands:
            return (conn, None)
        i = bisect.bisect_left(cands, t0)
        best = min((c for c in cands[max(0, i - 1):i + 1]), key=lambda c: abs(c - t0), default=None)
        return (conn, best) if best is not None and abs(best - t0) <= MATCH_S else (conn, None)


def truth(run_dir):
    """Back-compatible helper: (gt, pairs, labels)."""
    T = Truth(run_dir)
    return T.gt, T.pairs, T.labels


def method_pairs(execs, T):
    pairs, reqs = {}, []
    for e in execs:
        for s in e["segments"]:
            if not (s.get("conn") and s.get("transmitted", True)):
                continue
            conn, t0 = T.map_instance(s["conn"], s.get("t0"))
            k = (e["execution_id"], conn, t0)
            if pairs.get(k, "unknown") == "unknown":
                pairs[k] = s["cls"]
            if s.get("req_start") is not None:
                reqs.append((e["execution_id"], conn, t0, s["req_start"], s["req_end"], s["cls"]))
    return pairs, reqs


def prf(pred, gt):
    tp = set(pred) & set(gt)
    p = len(tp) / len(pred) if pred else None
    r = len(tp) / len(gt) if gt else None
    f = 2 * p * r / (p + r) if p and r else 0.0
    return {"pred": len(pred), "gt": len(gt), "tp": len(tp), "precision": _r(p), "recall": _r(r), "f1": _r(f)}


def _r(x):
    return None if x is None else round(x, 4)


def request_level(mreqs, T, first):
    """Request-level attribution for first-hop (first=True) or downstream requests."""
    gt = [r for r in T.requests if r[1].startswith(FIRST_HOP) == first]
    mr = [m for m in mreqs if m[1].startswith(FIRST_HOP) == first]
    by_key = defaultdict(list)
    for m in mr:
        by_key[(m[0], m[1], m[2])].append(m)
    hit = hit_cls = 0
    used = set()
    for e, conn, t0, t, cls in gt:
        ms = [m for m in by_key.get((e, conn, t0), []) if t0 is not None and m[3] - REQ_EPS <= t <= m[4] + REQ_EPS]
        if ms:
            hit += 1
            hit_cls += any(m[5] == cls for m in ms)
            used.update(id(m) for m in ms)
    return {"gt": len(gt), "pred": len(mr), "recall": _r(hit / len(gt)) if gt else None,
            "precision": _r(len(used) / len(mr)) if mr else None, "recall_correct_class": _r(hit_cls / len(gt)) if gt else None}


def score(execs, T, request_capable=True):
    pred, mreqs = method_pairs(execs, T)
    gt_pairs, gt_labels = T.pairs, T.labels
    split = lambda d, first: {k: v for k, v in d.items() if k[1].startswith(FIRST_HOP) == first}  # noqa: E731
    tp = set(pred) & set(gt_pairs)
    known_tp = [k for k in tp if pred[k] != "unknown"]
    correct_tp = [k for k in known_tp if pred[k] == gt_pairs[k]]
    labels = {e["execution_id"]: e["label"] for e in execs}
    n = len(gt_labels)
    gl = Counter(gt_labels.values())
    pl = {e: labels.get(e, "unverified") for e in gt_labels}  # executions with no output stay unverified
    exp_tp = sum(1 for e in gt_labels if gt_labels[e] == "exposed" and pl[e] == "exposed")
    exp_pred = sum(1 for e in gt_labels if pl[e] == "exposed")
    pq_pred = [e for e in gt_labels if pl[e] in PQ_CLAIMS]
    ready_pred = [e for e in gt_labels if pl[e] in READY_CLAIMS]
    out = {
        "attribution_all": prf(pred, gt_pairs),
        "attribution_first_hop": prf(split(pred, True), split(gt_pairs, True)),
        "attribution_downstream": prf(split(pred, False), split(gt_pairs, False)),
        "request_first_hop": request_level(mreqs, T, True) if request_capable else None,
        "request_downstream": request_level(mreqs, T, False) if request_capable else None,
        "unmatched_instances": sum(1 for k in pred if k[2] is None),
        "classification_accuracy": _r(len(correct_tp) / len(known_tp)) if known_tp else None,
        "classification_errors": len(known_tp) - len(correct_tp),
        "evidence_completeness": _r(len(known_tp) / len(gt_pairs)) if gt_pairs else None,
        "correct_completeness": _r(len(correct_tp) / len(gt_pairs)) if gt_pairs else None,
        "executions_gt": n, "executions_output": sum(1 for e in gt_labels if e in labels),
        "exposure_precision": _r(exp_tp / exp_pred) if exp_pred else None,
        "exposure_recall": _r(exp_tp / gl["exposed"]) if gl["exposed"] else None,
        "false_pq_claims": sum(1 for e in pq_pred if gt_labels[e] != "pq"),
        "pq_claims": len(pq_pred),
        "pq_claim_recall": _r(sum(1 for e in pq_pred if gt_labels[e] == "pq") / gl["pq"]) if gl["pq"] else None,
        "false_ready_claims": sum(1 for e in ready_pred if gt_labels[e] != "pq"),
        "ready_claims": len(ready_pred),
        "ready_claim_recall": _r(sum(1 for e in ready_pred if gt_labels[e] == "pq") / gl["pq"]) if gl["pq"] else None,
        "unverified_share": _r(sum(1 for e in gt_labels if pl[e] == "unverified") / n) if n else None,
        "label_confusion": dict(Counter(f"{gt_labels[e]}->{pl[e]}" for e in gt_labels)),
    }
    if execs and "path_complete" in execs[0]:
        comp = [e for e in execs if e.get("assurance", {}).get("boundary_complete") and e["execution_id"] in gt_labels]
        ok = 0
        for e in comp:
            mine = {T.map_instance(s["conn"], s.get("t0")) for s in e["segments"] if s.get("conn") and s["cls"] != "unknown"}
            need = {(k[1], k[2]) for k in gt_pairs if k[0] == e["execution_id"]}
            ok += need <= mine
        out["boundary_complete_claims"] = len(comp)
        out["boundary_complete_precision"] = _r(ok / len(comp)) if comp else None
        low = [(e["execution_id"], s) for e in execs for s in e["segments"] if 0 < s.get("confidence", 1) < 0.9 and s.get("conn")]
        out["low_confidence_segments"] = len(low)
        out["low_confidence_carriage_correct"] = sum(1 for eid, s in low if (eid,) + T.map_instance(s["conn"], s.get("t0")) in gt_pairs)
        out["exposed_low_basis"] = sum(1 for e in execs if e.get("exposure_basis") == "low")
    return out


METHODS_SPANS = ["AgentCBOM", "A1-first-hop", "A2-no-transport-id", "A3-no-sensor", "A5-ungated", "B3", "B3+"]


def evaluate(run_dir, static_inv=None, methods=None, data=None, stock=False, boundary=BOUNDARY):
    """Score all applicable methods on one run (data may be a perturbed copy)."""
    T = Truth(run_dir)
    data = data or RunData.load(run_dir)
    res = {"workload": workload(T.gt, T.labels), "methods": {}}
    ex_by = {}
    names = methods or (["B4a-stock-otel"] if stock else METHODS_SPANS)
    for m in names:
        ex, c = correlator_method(m, data, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE, boundary=boundary)
        ex_by[m] = ex
        res["methods"][m] = score(ex, T)
        res["methods"][m]["orphan_traces"] = c.orphan_traces
    has_curve = any(s["attrs"].get("tls.curve") for s in data.spans[:400])
    if has_curve and not stock and methods is None:
        ex, c = correlator_method("B4b-otel-tls", data, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE)
        ex_by["B4b-otel-tls"] = ex
        res["methods"]["B4b-otel-tls"] = score(ex, T)
    if methods is None:
        for nm, kw in (("B2a", {}), ("B2b", {"alive": True}), ("B2a+", {"with_evidence": True}),
                       ("B2b+", {"alive": True, "with_evidence": True})):
            res["methods"][nm] = score(b2(data, DECLARED_INTERMEDIARIES, RESOLVE, **kw), T, request_capable=False)
        if "AgentCBOM" in ex_by:
            hs = host_scoped(ex_by["AgentCBOM"])
            res["methods"]["A4-host-scoped"] = score([{"execution_id": e, "segments": [], "label": l} for e, l in hs.items()], T,
                                                     request_capable=False)
        if static_inv:
            for nm, opt in (("B1-static-optimistic", True), ("B1-static-conservative", False)):
                res["methods"][nm] = score(b1_static(data, static_inv, opt), T, request_capable=False)
    if "AgentCBOM" in ex_by:
        ac = ex_by["AgentCBOM"]
        res["agentcbom_detail"] = {
            "unknown_reasons": dict(Counter(_reason(s) for e in ac for s in e["segments"] if s["cls"] == "unknown")),
            "notes": dict(Counter(n.split(":")[0] for e in ac for n in e["notes"])),
            "observed_coverage_mean": _r(sum(e["observed_coverage"] for e in ac) / len(ac)) if ac else None,
            "not_transmitted_segments": sum(1 for e in ac for s in e["segments"] if not s["transmitted"]),
            "labels": dict(Counter(e["label"] for e in ac)),
            "outside_boundary": dict(Counter(h for e in ac for h in e["assurance"]["terminals_outside_boundary"])),
        }
    res["sensor_stats"] = next((r for r in data.sensor if r.get("ev") == "stats"), None)
    res["instances"] = {"gt_instances": sum(len(v) for v in T.inst.values()), "gt_4tuples": len(T.inst),
                        "gt_requests": len(T.requests)}
    return res, ex_by


def _reason(s):
    r = s.get("reason", "")
    for key in ("undeclared intermediary", "beyond declared", "span is missing", "no handshake evidence", "uninstrumented",
                "resum", "disagree", "ambiguous"):
        if key in r:
            return key
    return r[:40]


def workload(gt, gt_labels):
    cats = Counter(s["category"] for segs in gt.values() for s in segs)
    return {"executions": len(gt), "label_counts": dict(Counter(gt_labels.values())),
            "exposed_share": _r(sum(1 for v in gt_labels.values() if v == "exposed") / len(gt_labels)) if gt_labels else None,
            "segment_categories": dict(cats),
            "distinct_profiles": len({oracle.exposure_profile(s) for s in gt.values()})}


if __name__ == "__main__":
    inv_path = os.path.join(ROOT, "results", "static", "static_inventory.json")
    inv = json.load(open(inv_path)) if os.path.exists(inv_path) else None
    r, _ = evaluate(sys.argv[1], inv, stock="--stock" in sys.argv)
    print(json.dumps(r, indent=1))
