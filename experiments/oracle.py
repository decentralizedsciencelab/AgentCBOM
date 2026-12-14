"""Evaluation oracle: ground truth built only from the servers' own records.

Independence from AgentCBOM
  * reads only gt/*.jsonl, written by each server from its own TLS stack
    (CPython 3.15 SSLSocket.group()) plus X-GT-* request headers that the
    correlator never reads;
  * classifies groups with its own hand-transcribed IANA table
    (oracle_data/iana_tls_groups.json), not with agentcbom/correlate.py;
  * imports nothing from agentcbom/ or testbed/.

Output: per execution, one record per request received by a server
  {host, conn, t0, t, group, category, status}
where conn is the client->server 4-tuple of the TCP connection that carried the
request into `host` and t0 is when the server accepted that connection, so that
(conn, t0) identifies one connection instance even when 4-tuples are reused. Service-internal hops behind a TLS terminator (MCP sidecar
to backend, model gateway to model server) are out of scope.
"""
import glob
import json
import os
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
EXPOSED = {"quantum-vulnerable", "cleartext"}
PQ = {"pq-hybrid", "pq-pure"}


def _jsonl(path):
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


class GroupTable:
    def __init__(self, path=os.path.join(HERE, "oracle_data", "iana_tls_groups.json")):
        doc = json.load(open(path))
        self.by_name, self.by_value = {}, {}
        for g in doc["groups"]:
            self.by_value[g["value"]] = g
            for n in [g["name"]] + g["aliases"]:
                self.by_name[n.lower()] = g

    def category(self, tls, group):
        if not tls:
            return "cleartext"
        if group is None:
            return "unknown"
        g = self.by_name.get(str(group).lower())
        if g is None and str(group).lower().startswith("0x"):
            g = self.by_value.get(int(group, 16))
        return g["category"] if g else "unknown"


class _Conns:
    def __init__(self):
        self.rows = defaultdict(list)  # conn -> [[t_open, t_close, rec]]

    def open(self, rec):
        self.rows[rec["conn"]].append([rec["t"], float("inf"), rec])

    def close(self, conn, t):
        for row in reversed(self.rows.get(conn, [])):
            if row[1] == float("inf"):
                row[1] = t
                return

    def at(self, conn, t, eps=0.05):
        hit = None
        for t0, t1, rec in self.rows.get(conn, []):
            if t0 <= t + eps and t <= t1 + eps:
                hit = rec
        return hit


def ground_truth(run_dir, table=None):
    table = table or GroupTable()
    gtdir = os.path.join(run_dir, "gt")
    segs = defaultdict(list)
    for path in sorted(glob.glob(os.path.join(gtdir, "*.jsonl"))):
        if path.endswith(".app.jsonl"):
            continue
        host = os.path.basename(path)[:-len(".jsonl")]
        recs = _jsonl(path)
        conns, by_backend = _Conns(), defaultdict(list)
        for r in recs:
            if r["ev"] == "conn":
                conns.open(r)
                if "backend_local_port" in r:
                    by_backend[r["backend_local_port"]].append(r)
            elif r["ev"] == "close":
                conns.close(r["conn"], r["t"])
        reqs = [r for r in recs if r["ev"] == "req" and r.get("gt_exec")]
        app = path[:-len(".jsonl")] + ".app.jsonl"
        if os.path.exists(app):  # MCP backend behind a TLS sidecar
            for r in _jsonl(app):
                if not r.get("gt_exec"):
                    continue
                cands = [c for c in by_backend.get(r["backend_peer_port"], []) if c["t"] <= r["t"] + 0.05]
                if cands:
                    reqs.append({**r, "conn": cands[-1]["conn"], "status": "ok"})
        for r in reqs:
            facts = conns.at(r["conn"], r["t"])
            tls, group = (facts.get("tls"), facts.get("group")) if facts else (None, None)
            cat = table.category(tls, group) if facts else "unknown"
            if facts and facts.get("resumed") and cat not in PQ:
                cat = "unknown"  # resumed without a fresh PQ share: depends on the original session
            segs[r["gt_exec"]].append({"host": host, "conn": r["conn"], "t0": facts["t"] if facts else None, "t": r["t"],
                                       "group": group if tls else None, "category": cat, "status": r.get("status"),
                                       "call": r.get("gt_call")})
    return dict(segs)


def execution_truth(segments):
    cats = {s["category"] for s in segments}
    if cats & EXPOSED:
        return "exposed"
    if cats and cats <= PQ:
        return "pq"
    return "indeterminate"


def exposure_profile(segments):
    """Endpoint x key-establishment mechanism combinations used by one execution."""
    return frozenset((s["host"], s["group"] or "cleartext") for s in segments)


if __name__ == "__main__":
    import sys
    gt = ground_truth(sys.argv[1])
    labels = defaultdict(int)
    for e, s in gt.items():
        labels[execution_truth(s)] += 1
    print(json.dumps({"executions": len(gt), "labels": labels,
                      "distinct_profiles": len({exposure_profile(s) for s in gt.values()})}, indent=1))
