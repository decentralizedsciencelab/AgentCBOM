"""AgentCBOM correlator: execution-scoped attribution of observed key establishment.

Inputs (operational data only; never the testbed's ground-truth logs)
  spans.jsonl               OpenTelemetry spans exported by the agent
  sensor/handshakes.jsonl   passive TLS handshake records (agent host)
  evidence/*.jsonl          evidence exported by declared intermediaries/delegates
  intermediaries            declared hosts that terminate and re-originate TLS
  registry                  declared tool registry (for uninstrumented clients)

Joins
  J1 request -> connection   transport 4-tuple captured when the request bytes
                             were written (kept for failed requests)
  J2 connection -> handshake same 4-tuple; latest handshake that began before the
                             request ended on a connection not closed before it began
  J3 request -> next hop     W3C trace context: the intermediary's evidence names
                             the span ID of the request it forwarded; applied
                             recursively along chains of declared intermediaries
  F  fallback                uninstrumented client: tool span + declared destination
                             + time window. A unique temporal candidate does not
                             show that this connection carried the request, so F
                             yields low confidence and can never support a
                             post-quantum claim.

Scope of the claims (threat model): passive recording of traffic now, decryption
later with a cryptographically relevant quantum computer (HNDL). The label covers
observed key establishment of transmitted request/response segments only.
Authentication algorithms are reported separately (not an HNDL property).

Execution labels (three levels of claim, never end-to-end protection)
  exposed               a transmitted segment used quantum-vulnerable key
                        establishment or none (cleartext); exposure_basis says
                        whether that evidence is high- or low-grade
  pq-observed           every OBSERVED segment negotiated a standardized PQ or hybrid
                        group with high-grade evidence and no gap is known (no
                        missing span, no unobserved hop behind a declared
                        intermediary, no undeclared hop named by Via). This is a
                        statement about observed segments only: the absence of a
                        known gap is not evidence that the path is complete.
  pq-boundary-complete  pq-observed AND the path is positively complete within the
                        declared observation boundary: every path ends at an
                        endpoint the operator declared as an origin. This is the
                        only label that supports a readiness claim, and only under
                        the boundary's stated trust assumptions.
  unverified            anything else
End-to-end post-quantum protection is never asserted: segments beyond what the
boundary covers cannot be observed. A missing Via header is not evidence that no
intermediary exists.

Evidence grades (confidence) are ordinal heuristics chosen per evidence source;
they are not statistically calibrated probabilities.
"""
import bisect
import glob
import json
import os
from collections import defaultdict
from urllib.parse import urlsplit

HYBRID = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
PURE = {"MLKEM512", "MLKEM768", "MLKEM1024"}
NONSTANDARD_PQ = {"X25519Kyber768Draft00", "SecP256r1Kyber768Draft00", "0x6399", "0x639a"}
CLASSICAL = {"x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "prime256v1",
             "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"}

CLASSES = ("hybrid-pq", "pure-pq", "pq-nonstandard", "classical-qv", "unencrypted", "unknown")
PQ_CLASSES = {"hybrid-pq", "pure-pq"}
PQ_LABELS = {"pq-observed", "pq-boundary-complete"}
EXPOSED_CLASSES = {"classical-qv", "unencrypted"}
HIGH_CONF = 0.9

CONF = {"J1J2": 1.0, "span-tls": 0.95, "url-scheme": 0.9, "intermediary": 0.9,
        "F-unique": 0.5, "F-consistent": 0.4, "T-unique": 0.5, "T-consistent": 0.4}


def group_class(g):
    if g in HYBRID:
        return "hybrid-pq"
    if g in PURE:
        return "pure-pq"
    if g in NONSTANDARD_PQ:
        return "pq-nonstandard"
    if g in CLASSICAL:
        return "classical-qv"
    return "unknown"


def load_jsonl(path):
    out = []
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    return out


class RunData:
    """Operational inputs of one run; copies can be perturbed for stress tests."""

    def __init__(self, spans, sensor, evidence, executions=None):
        self.spans, self.sensor, self.evidence, self.executions = spans, sensor, evidence, executions or []

    @classmethod
    def load(cls, run_dir):
        ev = []
        for p in sorted(glob.glob(os.path.join(run_dir, "evidence", "*.jsonl"))):
            ev.extend(load_jsonl(p))
        return cls(load_jsonl(os.path.join(run_dir, "spans.jsonl")),
                   load_jsonl(os.path.join(run_dir, "sensor", "handshakes.jsonl")), ev,
                   load_jsonl(os.path.join(run_dir, "executions.jsonl")))


class SensorIndex:
    def __init__(self, records):
        self.hs = defaultdict(list)       # conn -> [(t_syn, rec)]
        self.close = defaultdict(list)    # conn -> [t_close]
        self.by_dest = defaultdict(list)  # "ip:port" -> [(t_syn, rec)]
        self.stats = None
        for r in records:
            if r["ev"] == "hs":
                self.hs[r["conn"]].append((r["t_syn"], r))
                self.by_dest[r["conn"].split("->")[1]].append((r["t_syn"], r))
            elif r["ev"] == "close":
                self.close[r["conn"]].append(r["t"])
            elif r["ev"] == "stats":
                self.stats = r
        for d in (self.hs, self.by_dest):
            for v in d.values():
                v.sort(key=lambda x: x[0])
        for v in self.close.values():
            v.sort()

    def closed_at(self, conn, t_syn):
        c = [x for x in self.close.get(conn, []) if x >= t_syn]
        return c[0] if c else float("inf")

    def lookup(self, conn, t_start, t_end=None, slack=0.002):
        """J2: handshake of connection `conn` that carried a request issued in [t_start, t_end]."""
        t_end = t_start if t_end is None else t_end
        cands = self.hs.get(conn)
        if not cands:
            return None
        i = bisect.bisect_right([c[0] for c in cands], t_end + slack) - 1
        if i < 0:
            return None
        t_syn, rec = cands[i]
        if self.closed_at(conn, t_syn) < t_start - slack:
            return None  # that connection had closed before the request
        return rec

    def started_in(self, dest, t0, t1):
        return [r for t, r in self.by_dest.get(dest, []) if t0 <= t <= t1]

    def alive_at(self, dest, t):
        return [r for ts, r in self.by_dest.get(dest, []) if ts <= t <= self.closed_at(r["conn"], ts)]


def hs_class(rec):
    if rec is None or rec.get("incomplete"):
        return "unknown"
    if rec.get("cleartext"):
        return "unencrypted"
    return group_class(rec.get("group"))


def parse_via(v):
    hosts = []
    for part in (v or "").split(","):
        bits = part.strip().split()
        if len(bits) >= 2:
            hosts.append(bits[1].split(":")[0])
    return hosts


def resumption_check(seg, resumed, group):
    """TLS 1.3 resumption: a fresh PQ (EC)DHE share protects the session keys; a
    classical share or psk_ke makes protection depend on the original session,
    which passive and client-span evidence do not link."""
    if not resumed:
        return
    if group is None:
        seg.update(cls="unknown", reason="psk_ke resumption; depends on unlinked original session")
    elif seg["cls"] == "classical-qv":
        seg.update(cls="unknown", reason="resumed with classical (EC)DHE; depends on unlinked original session")


class Correlator:
    """Configurable so that ablations and baselines run the same code path.

    use_sensor             J2 passive handshake evidence
    transport_identity     J1; if False, requests are joined to handshakes by
                           destination and time (as a temporal baseline would)
    span_tls               use TLS facts recorded on the client span (tls.curve)
    evidence_join          'trace' (J3), 'time' (evidence observed while the request
                           was open at that hop), or None (first hop only)
    fallback               F for uninstrumented clients
    detect_missing         compare the execution's request counter with its spans
    detect_via             treat Via hosts that are not declared as unobserved hops
    gate                   confidence gating; False = every attribution counts as certain
    """

    def __init__(self, data, intermediaries, registry=None, resolve=None, use_sensor=True, transport_identity=True,
                 span_tls=True, evidence_join="trace", fallback=True, detect_missing=True, detect_via=True, gate=True,
                 boundary=None):
        self.data = data
        self.sensor = SensorIndex(data.sensor if use_sensor else [])
        self.ev_by_parent = defaultdict(list)
        self.ev_by_hop = defaultdict(list)
        for r in data.evidence:
            if r.get("trace_id"):
                self.ev_by_parent[(r["trace_id"], r.get("parent_span_id"))].append(r)
            self.ev_by_hop[r["hop_host"]].append(r)
        for v in self.ev_by_hop.values():
            v.sort(key=lambda r: r["observed_at"])
        self.intermediaries = dict(intermediaries)
        self.boundary = boundary or {"origins": [], "intermediaries": dict(intermediaries)}
        self.origins = set(self.boundary.get("origins", []))
        self.registry = registry or {}
        self.resolve = resolve or {}
        self.cfg = dict(use_sensor=use_sensor, transport_identity=transport_identity, span_tls=span_tls,
                        evidence_join=evidence_join, fallback=fallback, detect_missing=detect_missing,
                        detect_via=detect_via, gate=gate)

    # -------------------------------------------------------------- driver --
    @staticmethod
    def normalize(s):
        """Map older OpenTelemetry HTTP conventions (http.url, used by the stock
        instrumentation by default) onto the stable ones used here."""
        a = s["attrs"]
        if s["kind"] == "CLIENT" and "url.full" not in a and "http.url" in a:
            u = urlsplit(a["http.url"])
            a = {**a, "url.full": a["http.url"], "server.address": u.hostname,
                 "server.port": u.port or (443 if u.scheme == "https" else 80)}
            if "http.status_code" in a:
                a["http.response.status_code"] = a["http.status_code"]
            return {**s, "attrs": a}
        return s

    def executions(self):
        by_trace = defaultdict(list)
        for s in map(self.normalize, self.data.spans):
            by_trace[s["trace_id"]].append(s)
        out, orphans = [], 0
        for tid, spans in by_trace.items():
            roots = [s for s in spans if s["parent_id"] is None and s["attrs"].get("agentcbom.execution.id")]
            if roots:
                out.append(self._execution(tid, roots[0], spans))
            elif any(s["kind"] == "CLIENT" for s in spans):
                orphans += 1  # spans whose execution root was lost: cannot be scoped
        self.orphan_traces = orphans
        return out

    # ---------------------------------------------------------- first hop --
    def _dest(self, a):
        host = a.get("server.address")
        port = a.get("server.port") or 443
        ip = a.get("network.peer.address")
        if not ip or not ip[0].isdigit():
            ip = self.resolve.get(host, host)
        return f"{ip}:{a.get('network.peer.port') or port}"

    def _temporal(self, dest, t0, t1, kind):
        """Destination + time join: a new connection opened while the request was
        open, otherwise any connection to that destination alive when it began."""
        cands = self.sensor.started_in(dest, t0, t1) or self.sensor.alive_at(dest, t0)
        if not cands:
            return None, [], 0.0
        classes = {hs_class(r) for r in cands}
        if len(cands) == 1:
            return cands[0], cands, CONF[f"{kind}-unique"]
        if len(classes) == 1:
            return cands[-1], cands, CONF[f"{kind}-consistent"]
        return None, cands, 0.0

    def _first_hop(self, sp):
        a = sp["attrs"]
        conn = a.get("agentcbom.connection.id") if self.cfg["transport_identity"] else None
        seg = {"hop": 0, "span_id": sp["span_id"], "t": sp["start"], "req_start": sp["start"], "req_end": sp["end"],
               "service": a.get("server.address"), "url": a.get("url.full"), "conn": conn,
               "t0": a.get("agentcbom.connection.established") if conn else None, "sources": ["client-span"],
               "confidence": 0.0, "transmitted": True, "request_status": "error" if sp.get("status") == "ERROR" else "ok"}
        for k in ("agentcbom.tls.server.cert.signature_algorithm", "agentcbom.tls.server.cert.public_key"):
            if k in a:
                seg[k.split(".")[-1]] = a[k]
        cleartext_url = (a.get("url.full") or "").startswith("http://")
        span_group = a.get("tls.curve") if self.cfg["span_tls"] else None

        if self.cfg["transport_identity"] and conn is None and seg["request_status"] == "error":
            seg.update(cls="none", transmitted=False, confidence=1.0, reason="no request bytes written (connection failed)")
            return seg
        rec, conf, cands = None, 0.0, []
        if self.cfg["use_sensor"]:
            if self.cfg["transport_identity"] and conn:
                rec = self.sensor.lookup(conn, sp["start"], sp["end"])
                conf = CONF["J1J2"] if rec else 0.0
            elif not self.cfg["transport_identity"]:
                rec, cands, conf = self._temporal(self._dest(a), sp["start"], sp["end"], "T")
                if rec is not None:
                    seg["conn"], seg["t0"] = rec["conn"], rec["t_syn"]
                    seg["candidates"] = len(cands)
        if rec is not None:
            seg.update(cls=hs_class(rec), group=rec.get("group"), version=rec.get("version"), cipher=rec.get("cipher"),
                       hrr=rec.get("hrr"), resumed=rec.get("resumed"), t_handshake=rec.get("t_syn"), t0=rec.get("t_syn"),
                       sni=rec.get("sni"),
                       confidence=conf, sources=["client-span", "handshake-sensor"] + ([] if conn else ["destination-time-window"]))
            if span_group and not rec.get("cleartext") and rec.get("group") and span_group != rec.get("group"):
                seg.update(cls="unknown", confidence=0.0, reason="client-span and sensor disagree on negotiated group")
            resumption_check(seg, rec.get("resumed"), rec.get("group"))
        elif span_group:
            seg.update(cls=group_class(span_group), group=span_group, version=a.get("tls.protocol.version"),
                       cipher=a.get("tls.cipher"), resumed=a.get("tls.resumed"), confidence=CONF["span-tls"],
                       sources=["client-span", "client-span-tls"])
            if a.get("network.local.port") and not seg["conn"]:
                seg["conn"] = f"{a['network.local.address']}:{a['network.local.port']}->{a['network.peer.address']}:{a['network.peer.port']}"
                seg["t0"] = a.get("agentcbom.connection.established")
            resumption_check(seg, a.get("tls.resumed"), span_group)
        elif cleartext_url:
            seg.update(cls="unencrypted", confidence=CONF["url-scheme"], reason="http:// URL; no TLS")
        else:
            why = "ambiguous destination/time candidates" if cands else (
                "no handshake evidence for connection (opened before observation, or record lost)")
            seg.update(cls="unknown", reason=why)
        return seg

    # --------------------------------------------------------- downstream --
    def _evidence_for(self, tid, parent_span, hop_host, t0, t1):
        if self.cfg["evidence_join"] == "trace":
            return [e for e in self.ev_by_parent.get((tid, parent_span), []) if e["hop_host"] == hop_host], CONF["intermediary"]
        if self.cfg["evidence_join"] == "time":
            lst = self.ev_by_hop.get(hop_host, [])
            ts = [e["observed_at"] for e in lst]
            hit = lst[bisect.bisect_left(ts, t0 - 0.002):bisect.bisect_right(ts, t1 + 0.002)]
            return hit, (CONF["T-unique"] if len(hit) == 1 else CONF["T-consistent"])
        return [], 0.0

    def _chain(self, tid, parent_span, hop_host, hop, t0, t1, path, out, depth=0):
        evs, conf = self._evidence_for(tid, parent_span, hop_host, t0, t1)
        if not evs or depth > 8:
            out.append({"hop": hop, "span_id": parent_span, "t": t0, "req_start": t0, "req_end": t1, "service": None,
                        "via": hop_host, "path": path, "conn": None, "cls": "unknown", "confidence": 0.0, "sources": [],
                        "transmitted": True,
                        "reason": f"segment beyond declared {self.intermediaries.get(hop_host, 'intermediary')} {hop_host} not observed"})
            return
        for e in evs:
            g = e.get("group")
            cls = group_class(g) if e.get("tls_version") else ("unencrypted" if e.get("cleartext") else "unknown")
            seg = {"hop": hop, "span_id": parent_span, "t": e["observed_at"], "req_start": t0, "req_end": t1,
                   "service": e["upstream_host"], "via": hop_host, "path": path + [e["upstream_host"]],
                   "conn": e.get("upstream_conn"), "t0": e.get("upstream_conn_established"), "cls": cls, "group": g,
                   "version": (e.get("tls_version") or "").replace("TLSv", ""), "cipher": e.get("cipher"),
                   "resumed": e.get("resumed"), "sources": [e.get("source", "intermediary-evidence")],
                   "confidence": conf, "transmitted": True}
            resumption_check(seg, e.get("resumed"), g)
            out.append(seg)
            if e["upstream_host"] in self.intermediaries:
                self._chain(tid, e.get("span_id"), e["upstream_host"], hop + 1, t0, t1, seg["path"], out, depth + 1)

    # ---------------------------------------------------------- execution --
    def _execution(self, tid, root, spans):
        children = defaultdict(list)
        for s in spans:
            children[s["parent_id"]].append(s)
        segments, notes = [], []
        http_spans = sorted([s for s in spans if s["kind"] == "CLIENT" and "url.full" in s["attrs"]], key=lambda s: s["start"])
        for sp in http_spans:
            seg = self._first_hop(sp)
            seg["path"] = [seg["service"]]
            segments.append(seg)
            if not seg["transmitted"]:
                continue
            host = seg["service"]
            if host in self.intermediaries and self.cfg["evidence_join"]:
                self._chain(tid, sp["span_id"], host, 1, sp["start"], sp["end"], [host], segments)
            elif host in self.intermediaries:
                segments.append({"hop": 1, "span_id": sp["span_id"], "t": sp["start"], "service": None, "via": host, "path": [host],
                                 "conn": None, "cls": "unknown", "confidence": 0.0, "sources": [], "transmitted": True,
                                 "reason": f"segment beyond declared intermediary {host} not observed (first-hop-only)"})
            if self.cfg["detect_via"]:
                undeclared = [h for h in parse_via(sp["attrs"].get("agentcbom.http.via")) if h not in self.intermediaries]
                for h in undeclared:
                    segments.append({"hop": 1, "span_id": sp["span_id"], "t": sp["start"], "service": None, "via": h, "path": [host],
                                     "conn": None, "cls": "unknown", "confidence": 0.0, "sources": ["client-span-via"],
                                     "transmitted": True, "reason": f"undeclared intermediary {h} (Via); next segment not observed"})
                    notes.append(f"undeclared-intermediary:{h}")
        if self.cfg["fallback"]:
            for ts in spans:
                name = ts["attrs"].get("gen_ai.tool.name")
                if ts["attrs"].get("gen_ai.operation.name") != "execute_tool" or not name or self._has_client_descendant(ts, children):
                    continue
                segments.append(self._fallback(ts, name))
        missing = 0
        if self.cfg["detect_missing"]:
            counted = root["attrs"].get("agentcbom.execution.requests")
            if counted is not None and counted > len(http_spans):
                missing = counted - len(http_spans)
                for _ in range(missing):
                    segments.append({"hop": 0, "span_id": None, "t": root["start"], "service": None, "path": [], "conn": None,
                                     "cls": "unknown", "confidence": 0.0, "sources": ["execution-request-counter"],
                                     "transmitted": True, "reason": "request counted by the runtime but its span is missing"})
                notes.append(f"missing-spans:{missing}")
        return self._summarize(tid, root, segments, notes, missing)

    def _fallback(self, ts, name):
        seg = {"hop": 0, "span_id": ts["span_id"], "t": ts["start"], "req_start": ts["start"], "req_end": ts["end"],
               "service": None, "conn": None, "tool": name, "path": [], "sources": ["tool-span"], "confidence": 0.0,
               "transmitted": True}
        url = self.registry.get(name)
        if not url:
            seg.update(cls="unknown", reason="uninstrumented client; endpoint not declared")
            return seg
        u = urlsplit(url)
        seg["service"], seg["url"], seg["path"] = u.hostname, url, [u.hostname]
        dest = f"{self.resolve.get(u.hostname, u.hostname)}:{u.port or (443 if u.scheme == 'https' else 80)}"
        rec, cands, conf = self._temporal(dest, ts["start"], ts["end"], "F")
        if rec is not None:
            seg.update(cls=hs_class(rec), conn=rec["conn"], t0=rec["t_syn"], group=rec.get("group"), confidence=conf,
                       candidates=len(cands),
                       sources=["tool-span", "handshake-sensor", "destination-time-window"],
                       reason="fallback: temporal candidate; carriage not proven")
        else:
            seg.update(cls="unknown", candidates=len(cands),
                       reason="uninstrumented client; no unique evidence (connection may predate the call)")
        return seg

    def _summarize(self, tid, root, segments, notes, missing):
        tx = [s for s in segments if s["transmitted"]]
        conf = (lambda s: 1.0) if not self.cfg["gate"] else (lambda s: s["confidence"])
        exposed = [s for s in tx if s["cls"] in EXPOSED_CLASSES]
        unknown = [s for s in tx if s["cls"] not in PQ_CLASSES | EXPOSED_CLASSES]
        gaps_known = bool(unknown) or missing > 0
        # Where each observed path ends: segments not forwarded further by a declared intermediary.
        terminals = sorted({s["service"] for s in tx if s.get("service") and s["service"] not in self.intermediaries})
        outside = [h for h in terminals if h not in self.origins]
        high = all(conf(s) >= HIGH_CONF for s in tx)
        # Completeness is asserted only on positive, high-grade evidence: a fallback (temporal) attribution does not
        # prove which connection carried the request, so an execution containing one is never boundary-complete.
        boundary_complete = not gaps_known and not outside and bool(tx) and high
        observed_pq = bool(tx) and not exposed and not gaps_known and high
        if exposed:
            label = "exposed"
        elif observed_pq:
            label = "pq-boundary-complete" if boundary_complete else "pq-observed"
        else:
            label = "unverified"
        known = len(tx) - len(unknown)
        auth = sorted({s.get("signature_algorithm") for s in segments if s.get("signature_algorithm")})
        return {"execution_id": root["attrs"]["agentcbom.execution.id"], "trace_id": tid, "t_start": root["start"],
                "t_end": root["end"], "segments": segments, "label": label,
                "exposure_basis": (None if not exposed else ("high" if any(conf(s) >= HIGH_CONF for s in exposed) else "low")),
                "path_complete": not gaps_known,  # kept for compatibility: means "no known gap", not completeness
                "assurance": {"observed_segments_pq": observed_pq, "known_gaps": gaps_known,
                              "boundary_complete": boundary_complete, "terminals": terminals,
                              "terminals_outside_boundary": outside},
                "observed_coverage": round(known / len(tx), 4) if tx else 1.0,
                "min_confidence": round(min((conf(s) for s in tx), default=1.0), 3),
                "classes": {c: sum(1 for s in tx if s["cls"] == c) for c in CLASSES if any(s["cls"] == c for s in tx)},
                "authentication": auth, "notes": notes}

    @staticmethod
    def _has_client_descendant(span, children):
        stack = [span["span_id"]]
        while stack:
            sid = stack.pop()
            for c in children.get(sid, []):
                if c["kind"] == "CLIENT":
                    return True
                stack.append(c["span_id"])
        return False


def host_scoped(execs):
    """Ablation A4: one host-level inventory applied to every execution."""
    allseg = [s for e in execs for s in e["segments"]]
    tx = [s for s in allseg if s["transmitted"]]
    if any(s["cls"] in EXPOSED_CLASSES for s in tx):
        lab = "exposed"
    elif tx and all(s["cls"] in PQ_CLASSES and s["confidence"] >= HIGH_CONF for s in tx):
        lab = "pq-observed"  # host-level union: never a boundary-complete claim
    else:
        lab = "unverified"
    return {e["execution_id"]: lab for e in execs}
