"""Comparison methods that see the same operational evidence as AgentCBOM.

B1  static inventory (SBOM/CBOM of the build): one posture for every execution
B2a execution-window: handshakes that began inside the execution's time window
B2b alive-window: every agent-host connection open at any time during the window
    '+' variants also receive intermediary evidence observed inside the window
B3  destination-aware temporal attribution: per request (from spans), the
    handshake to that request's destination that began while the request was
    open, else the connection(s) to that destination alive when it began
    -> Correlator(transport_identity=False, gate=False, ...)
B4a stock OpenTelemetry tracing + sensor (no connection identity on spans),
    downstream via the trace context the stock instrumentation propagates
B4b tracing enriched with OpenTelemetry TLS attributes (tls.curve etc.) on a
    runtime that exposes the negotiated group; no sensor
All non-AgentCBOM methods use the naive label: exposed if any observed
segment is exposed, unverified if anything is unknown or nothing was observed,
otherwise post-quantum.
"""
import bisect

from correlate import EXPOSED_CLASSES, PQ_CLASSES, Correlator, SensorIndex, group_class, hs_class


def naive_label(segs):
    cls = [s["cls"] for s in segs if s.get("transmitted", True)]
    if any(c in EXPOSED_CLASSES for c in cls):
        return "exposed"
    if not cls or any(c not in PQ_CLASSES for c in cls):
        return "unverified"
    return "pq-observed"


def _window_method(data, intermediaries, resolve, alive, with_evidence):
    sensor = SensorIndex(data.sensor)
    ip_to_host = {v: k for k, v in resolve.items()}
    hs = []
    for conn, lst in sensor.hs.items():
        for t_syn, r in lst:
            hs.append((t_syn, sensor.closed_at(conn, t_syn), r))
    hs.sort(key=lambda x: x[0])
    starts = [h[0] for h in hs]
    ev = sorted(data.evidence, key=lambda r: r["observed_at"])
    ev_t = [r["observed_at"] for r in ev]
    out = []
    for e in data.executions:
        t0, t1 = e["t_start"], e["t_end"]
        if alive:
            picked = [r for ts, tc, r in hs if ts <= t1 and tc >= t0]
        else:
            picked = [r for _, _, r in hs[bisect.bisect_left(starts, t0):bisect.bisect_right(starts, t1)]]
        segs = [{"hop": 0, "conn": r["conn"], "t0": r["t_syn"], "cls": hs_class(r), "group": r.get("group"), "confidence": 1.0,
                 "transmitted": True, "service": ip_to_host.get(r["conn"].split("->")[1].split(":")[0])} for r in picked]
        evs = ev[bisect.bisect_left(ev_t, t0):bisect.bisect_right(ev_t, t1)] if with_evidence else []
        seen_hops = {r["hop_host"] for r in evs}
        for r in evs:
            segs.append({"hop": 1, "conn": r.get("upstream_conn"), "t0": r.get("upstream_conn_established"),
                         "cls": group_class(r.get("group")) if r.get("tls_version") else "unknown", "confidence": 1.0, "transmitted": True,
                         "service": r["upstream_host"]})
        for s in list(segs):
            if s["hop"] == 0 and s["service"] in intermediaries and s["service"] not in seen_hops:
                segs.append({"hop": 1, "conn": None, "cls": "unknown", "confidence": 0.0, "transmitted": True, "service": None})
        out.append({"execution_id": e["exec"], "segments": segs, "label": naive_label(segs)})
    return out


def b2(data, intermediaries, resolve, alive=False, with_evidence=False):
    return _window_method(data, intermediaries, resolve, alive, with_evidence)


def b1_static(data, static_inventory, optimistic=True):
    lab = static_inventory["posture_optimistic" if optimistic else "posture_conservative"]
    lab = {"ready": "pq-ready-static", "pq-protected": "pq-ready-static"}.get(lab, lab)  # a build-level readiness claim
    return [{"execution_id": e["exec"], "segments": [], "label": lab} for e in data.executions]


def correlator_method(name, data, intermediaries, registry, resolve, boundary=None):
    """The correlator configurations used for AgentCBOM, its ablations, and B3/B4."""
    full = dict(use_sensor=True, transport_identity=True, span_tls=True, evidence_join="trace", fallback=True,
                detect_missing=True, detect_via=True, gate=True)
    naive = dict(gate=False, detect_missing=False, detect_via=False)
    cfg = {
        "AgentCBOM": full,
        "A1-first-hop": {**full, "evidence_join": None},
        "A2-no-transport-id": {**full, "transport_identity": False},
        "A3-no-sensor": {**full, "use_sensor": False},
        "A5-ungated": {**full, "gate": False},
        "A6-no-missing-span-check": {**full, "detect_missing": False},
        "B3": {**full, **naive, "transport_identity": False, "span_tls": False, "evidence_join": None},
        "B3+": {**full, **naive, "transport_identity": False, "span_tls": False, "evidence_join": "time"},
        "B4a-stock-otel": {**full, **naive, "transport_identity": False, "span_tls": False, "evidence_join": "trace"},
        "B4b-otel-tls": {**full, **naive, "use_sensor": False, "fallback": False, "evidence_join": "trace"},
    }[name]
    c = Correlator(data, intermediaries, registry, resolve, boundary=boundary if not name.startswith("B") else None, **cfg)
    ex = c.executions()
    if name.startswith("B"):
        for e in ex:
            e["label"] = naive_label(e["segments"])
    return ex, c
