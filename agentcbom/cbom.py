"""CycloneDX 1.7 emission for AgentCBOM (execution-scoped) and the static baseline.

Native CycloneDX constructs used
  metadata.lifecycles = operations          execution-scoped (runtime) BOM
  cryptographic-asset: algorithm / protocol negotiated groups, TLS sessions
  services                                  endpoints contacted by the execution
  dependencies                              agent -> service -> TLS session -> algorithm
  evidence.identity (technique, confidence) how each asset was established
  evidence.occurrences                      connection on which it was observed
  compositions (complete/incomplete/unknown) completeness, asserted conservatively
  services[].trustZone                      declared-origin / declared-intermediary /
                                            outside-boundary / unobserved
  declarations (evidence, claims)           observation boundary + trust assumptions,
                                            and the two claims the label rests on
  externalReferences type=bom (BOM-Link)    link to the baseline static BOM
Proposed extension (namespaced properties, CycloneDX property taxonomy)
  agentcbom:execution:id, agentcbom:trace:id, agentcbom:span:id,
  agentcbom:connection:id, agentcbom:segment:hop, agentcbom:segment:exposure,
  agentcbom:dependency:category, agentcbom:observed:at,
  agentcbom:execution:exposure (exposed | unverified | pq-observed | pq-boundary-complete),
  agentcbom:execution:coverage (observed-segment coverage; path completeness is
  carried by the native compositions aggregate)
"""
import datetime as dt
import json
import uuid

TOOL = {"type": "application", "name": "agentcbom-correlator", "version": "0.1.0"}

ALG = {
    "X25519MLKEM768": dict(primitive="combiner", parameterSetIdentifier="768", nistQuantumSecurityLevel=3, classicalSecurityLevel=128,
                           parts=["ML-KEM-768", "X25519"]),
    "SecP256r1MLKEM768": dict(primitive="combiner", parameterSetIdentifier="768", nistQuantumSecurityLevel=3, classicalSecurityLevel=128,
                              parts=["ML-KEM-768", "ECDH-secp256r1"]),
    "SecP384r1MLKEM1024": dict(primitive="combiner", parameterSetIdentifier="1024", nistQuantumSecurityLevel=5, classicalSecurityLevel=192,
                               parts=["ML-KEM-1024", "ECDH-secp384r1"]),
    "X25519Kyber768Draft00": dict(primitive="combiner", parts=["Kyber768-draft00", "X25519"]),
    "Kyber768-draft00": dict(primitive="kem"),
    "MLKEM512": dict(alias="ML-KEM-512"),
    "ML-KEM-512": dict(primitive="kem", algorithmFamily="ML-KEM", parameterSetIdentifier="512", nistQuantumSecurityLevel=1,
                       cryptoFunctions=["keygen", "encapsulate", "decapsulate"]),
    "MLKEM1024": dict(alias="ML-KEM-1024"),
    "ML-KEM-1024": dict(primitive="kem", algorithmFamily="ML-KEM", parameterSetIdentifier="1024", nistQuantumSecurityLevel=5,
                        cryptoFunctions=["keygen", "encapsulate", "decapsulate"]),
    "secp384r1": dict(alias="ECDH-secp384r1"),
    "ECDH-secp384r1": dict(primitive="key-agree", algorithmFamily="ECDH", ellipticCurve="secg/secp384r1", nistQuantumSecurityLevel=0,
                           classicalSecurityLevel=192, cryptoFunctions=["keygen", "keyderive"]),
    "MLKEM768": dict(alias="ML-KEM-768"),
    "ML-KEM-768": dict(primitive="kem", algorithmFamily="ML-KEM", parameterSetIdentifier="768", nistQuantumSecurityLevel=3,
                       cryptoFunctions=["keygen", "encapsulate", "decapsulate"]),
    "x25519": dict(alias="X25519"),
    "X25519": dict(primitive="key-agree", algorithmFamily="ECDH", ellipticCurve="other/Curve25519", nistQuantumSecurityLevel=0,
                   classicalSecurityLevel=128, cryptoFunctions=["keygen", "keyderive"]),
    "secp256r1": dict(alias="ECDH-secp256r1"),
    "ECDH-secp256r1": dict(primitive="key-agree", algorithmFamily="ECDH", ellipticCurve="secg/secp256r1", nistQuantumSecurityLevel=0,
                           classicalSecurityLevel=128, cryptoFunctions=["keygen", "keyderive"]),
    "ecdsa-with-SHA256": dict(alias="ECDSA-P256-SHA256"),
    "ECDSA-P256-SHA256": dict(primitive="signature", algorithmFamily="ECDSA", ellipticCurve="nist/P-256", nistQuantumSecurityLevel=0,
                              classicalSecurityLevel=128, cryptoFunctions=["sign", "verify"]),
    "AES-256-GCM": dict(primitive="ae", algorithmFamily="AES", parameterSetIdentifier="256", mode="gcm", nistQuantumSecurityLevel=5,
                        cryptoFunctions=["encrypt", "decrypt"]),
    "SHA-384": dict(primitive="hash", algorithmFamily="SHA-2", parameterSetIdentifier="384", nistQuantumSecurityLevel=4,
                    cryptoFunctions=["digest"]),
}
SUITE_ALGS = {"TLS_AES_256_GCM_SHA384": (["AES-256-GCM", "SHA-384"], ["0x13", "0x02"])}


def canon(name):
    while name in ALG and "alias" in ALG[name]:
        name = ALG[name]["alias"]
    return name


def bom_link(serial, ref=None, version=1):
    """CycloneDX BOM-Link: urn:cdx:<serial-uuid>/<version>[#<bom-ref>]."""
    u = serial.split(":")[-1]
    return f"urn:cdx:{u}/{version}" + (f"#{ref}" if ref else "")


def prop(name, value):
    return {"name": name, "value": str(value)}


class Bom:
    def __init__(self, lifecycle):
        self.components, self.services, self.deps, self.comps = {}, {}, {}, []
        self.lifecycle = lifecycle

    def alg(self, name):
        name = canon(name)
        ref = f"alg:{name}"
        if ref in self.components:
            return ref
        spec = {k: v for k, v in ALG.get(name, {"primitive": "unknown"}).items() if k not in ("parts", "alias")}
        self.components[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": spec}}
        for p in ALG.get(name, {}).get("parts", []):
            self.dep(ref, self.alg(p))
        return ref

    def dep(self, ref, on):
        self.deps.setdefault(ref, [])
        if on is not None and on not in self.deps[ref]:
            self.deps[ref].append(on)
        if on is not None:
            self.deps.setdefault(on, [])

    def doc(self, metadata_component, properties, external=None):
        bom = {
            "bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                         "lifecycles": [{"phase": self.lifecycle}], "tools": {"components": [TOOL]},
                         "component": metadata_component},
            "components": list(self.components.values()),
            "services": list(self.services.values()),
            "dependencies": [{"ref": r, "dependsOn": d} for r, d in self.deps.items()],
        }
        if properties:
            bom["metadata"]["properties"] = properties
        if self.comps:
            bom["compositions"] = self.comps
        if external:
            bom["externalReferences"] = external
        return bom


AGENT = {"type": "application", "bom-ref": "agent", "name": "agentcbom-demo-agent", "version": "1.0.0"}


ZONE = {"origin": "declared-origin", "intermediary": "declared-intermediary", "outside": "outside-boundary",
        "unobserved": "unobserved"}
PREDICATE = {
    "exposed": "At least one observed segment used quantum-vulnerable key establishment or none.",
    "pq-observed": "Every observed segment negotiated a standardized post-quantum or hybrid group with high-grade "
                   "evidence and no gap is known; path completeness is not established.",
    "pq-boundary-complete": "Every observed segment negotiated a standardized post-quantum or hybrid group with high-grade "
                            "evidence, and every path ends at a declared origin within the observation boundary.",
    "unverified": "The evidence does not support a statement about the key establishment of every segment.",
}


def execution_cbom(ex, declared_hosts, baseline_serial=None, boundary=None):
    """Execution-scoped CBOM for one agent execution (output of Correlator).

    Completeness is asserted conservatively: the agent's composition is 'complete'
    only when the path is complete within the declared boundary, 'incomplete' when a
    gap is known, and 'unknown' otherwise. The boundary manifest and its trust
    assumptions travel with the BOM as a CycloneDX declarations evidence item.
    """
    boundary = boundary or {"origins": [], "intermediaries": {}}
    origins, inter = set(boundary.get("origins", [])), set(boundary.get("intermediaries", {}))
    b = Bom("operations")
    b.dep("agent", None)
    observed_hosts = set()
    incomplete, unknown = [], []
    for s in ex["segments"]:
        host = s.get("service") or f"unobserved-beyond-{s.get('via') or 'agent'}"
        svc_ref = f"svc:{host}"
        observed_hosts.add(host)
        if svc_ref not in b.services:
            cat = ("declared-observed" if host in declared_hosts else
                   "unobserved" if not s.get("service") else "observed-undeclared")
            zone = (ZONE["unobserved"] if not s.get("service") else ZONE["origin"] if host in origins else
                    ZONE["intermediary"] if host in inter else ZONE["outside"])
            b.services[svc_ref] = {"bom-ref": svc_ref, "name": host, "x-trust-boundary": True, "trustZone": zone,
                                   "properties": [prop("agentcbom:dependency:category", cat)]}
            if s.get("url"):
                b.services[svc_ref]["endpoints"] = [s["url"]]
            if s.get("reason"):
                b.services[svc_ref]["description"] = s["reason"]
            if zone == ZONE["outside"]:
                unknown.append(svc_ref)  # what lies behind an endpoint outside the boundary is unknown
        # An unobserved placeholder hangs off the last observed hop of its path: a Via host the agent never
        # contacted directly (an undeclared intermediary) has no service node of its own to depend from.
        parent = ("agent" if s["hop"] == 0 or not s.get("via") else
                  f"svc:{s['path'][-1]}" if not s.get("service") else f"svc:{s['via']}")
        b.dep(parent, svc_ref)
        ep = prop("agentcbom:segment:exposure", s["cls"])
        if ep not in b.services[svc_ref]["properties"]:
            b.services[svc_ref]["properties"].append(ep)
        if s["cls"] == "unknown":
            (unknown if s.get("conn") is None else incomplete).append(svc_ref)
        if s.get("group") and s.get("conn"):
            ref = f"tls:{s['conn']}@{s.get('t0') or 0:.3f}"
            if ref not in b.components:
                crefs = [b.alg(s["group"])]
                if s.get("signature_algorithm"):
                    crefs.append(b.alg(s["signature_algorithm"]))
                suites = []
                if s.get("cipher") in SUITE_ALGS:
                    algs, ids = SUITE_ALGS[s["cipher"]]
                    # One protocol asset per observed session, so tlsGroups holds exactly the negotiated group.
                    suites = [{"name": s["cipher"], "algorithms": [b.alg(a) for a in algs], "identifiers": ids, "tlsGroups": [s["group"]]}]
                methods = []
                for src in s["sources"]:
                    tech = {"handshake-sensor": "dynamic-analysis", "client-span": "instrumentation", "client-span-tls": "instrumentation",
                            "proxy-tls-stack": "instrumentation", "delegate-tls-stack": "instrumentation",
                            "intermediary-evidence": "instrumentation", "tool-span": "instrumentation",
                            "destination-time-window": "other"}.get(src, "other")
                    methods.append({"technique": tech, "confidence": s["confidence"], "value": src})
                b.components[ref] = {
                    "type": "cryptographic-asset", "bom-ref": ref, "name": f"TLS {s.get('version') or '?'} session to {host}",
                    "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                        "type": "tls", "version": s.get("version") or "unknown", "cipherSuites": suites, "cryptoRefArray": crefs}},
                    "evidence": {"identity": [{"field": "name", "confidence": s["confidence"], "methods": methods}],
                                 "occurrences": []},
                    "properties": [prop("agentcbom:connection:id", s["conn"]), prop("agentcbom:segment:hop", s["hop"]),
                                   prop("agentcbom:segment:exposure", s["cls"]),
                                   prop("agentcbom:observed:at", dt.datetime.fromtimestamp(s.get("t0") or s.get("t_handshake") or s["t"], dt.timezone.utc).isoformat())],
                }
            occ = b.components[ref]["evidence"]["occurrences"]
            o = {"location": f"conn:{s['conn']}", "additionalContext": f"span:{s.get('span_id')}"}
            if o not in occ:
                occ.append(o)
            sp = prop("agentcbom:span:id", s.get("span_id"))
            if sp not in b.components[ref]["properties"]:
                b.components[ref]["properties"].append(sp)
            b.dep(svc_ref, ref)
            for c in b.components[ref]["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]:
                b.dep(ref, c)
    for h in sorted(declared_hosts - observed_hosts):
        ref = f"svc:{h}"
        zone = ZONE["origin"] if h in origins else ZONE["intermediary"] if h in inter else ZONE["outside"]
        b.services[ref] = {"bom-ref": ref, "name": h, "trustZone": zone,
                           "properties": [prop("agentcbom:dependency:category", "declared-unobserved")]}
        b.dep(ref, None)
    for ref in b.services:
        b.dep(ref, None)
    a = ex.get("assurance", {})
    if unknown:
        b.comps.append({"aggregate": "unknown", "dependencies": sorted(set(unknown))})
    if incomplete:
        b.comps.append({"aggregate": "incomplete", "dependencies": sorted(set(incomplete))})
    agg = "complete" if a.get("boundary_complete") else "incomplete" if a.get("known_gaps") else "unknown"
    b.comps.append({"aggregate": agg, "dependencies": ["agent"]})
    props = [prop("agentcbom:execution:id", ex["execution_id"]), prop("agentcbom:trace:id", ex["trace_id"]),
             prop("agentcbom:execution:exposure", ex["label"]), prop("agentcbom:execution:coverage", ex["observed_coverage"])]
    ext = [{"type": "bom", "url": bom_link(baseline_serial, "agent"), "comment": "baseline static CBOM (BOM-Link)"}] if baseline_serial else None
    doc = b.doc(AGENT, props, ext)
    now = doc["metadata"]["timestamp"]
    outside = a.get("terminals_outside_boundary", [])
    why_not = ("known gaps in the observed path" if a.get("known_gaps") else
               f"paths end outside the boundary at {', '.join(outside)}" if outside else "no segments observed")
    doc["declarations"] = {
        "evidence": [{"bom-ref": "evidence:boundary", "propertyName": "observation-boundary",
                      "description": "Observation boundary and trust assumptions under which this BOM's claims hold.",
                      "data": [{"name": "boundary manifest", "contents": {"attachment": {
                          "contentType": "application/json", "content": json.dumps(boundary, sort_keys=True)}}}],
                      "created": now}],
        "claims": [
            {"bom-ref": "claim:observed-key-establishment", "target": "agent", "predicate": PREDICATE[ex["label"]],
             "evidence": ["evidence:boundary"],
             "reasoning": "Derived from the TLS session assets and their evidence; grades are ordinal, not calibrated probabilities."},
            {"bom-ref": "claim:boundary-completeness", "target": "agent",
             "predicate": "The execution's communication path is complete within the declared observation boundary.",
             **({"evidence": ["evidence:boundary"], "reasoning": "Established: no known gap and every path ends at a declared origin. "
                 "Holds only under the boundary's trust assumptions; end-to-end protection is not asserted."}
                if a.get("boundary_complete") else
                {"counterEvidence": ["evidence:boundary"], "reasoning": f"Not established: {why_not}. "
                 "The absence of a Via header is not evidence that no intermediary exists."})},
        ],
    }
    return doc


def static_cbom(groups_offered, ca_sig_alg, registry, sbom_serial=None):
    """Baseline 1: what static/config inventory can state about the agent."""
    b = Bom("build")
    b.dep("agent", None)
    ref = "tls:client-config"
    crefs = [b.alg(g) for g in groups_offered] + [b.alg(ca_sig_alg)]
    algs, ids = SUITE_ALGS["TLS_AES_256_GCM_SHA384"]
    # Static view: tlsGroups lists the groups the client *supports*; nothing is known about negotiation.
    suites = [{"name": "TLS_AES_256_GCM_SHA384", "algorithms": [b.alg(a) for a in algs], "identifiers": ids, "tlsGroups": list(groups_offered)}]
    b.components[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": "TLS 1.3 client configuration",
                         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3", "cipherSuites": suites, "cryptoRefArray": crefs}},
                         "evidence": {"identity": [{"field": "name", "confidence": 0.8, "methods": [{"technique": "manifest-analysis", "confidence": 0.8, "value": "openssl-agent.cnf Groups"}]}]}}
    b.dep("agent", ref)
    for c in crefs:
        b.dep(ref, c)
    for name, url in registry.items():
        host = url.split("//")[1].split(":")[0].split("/")[0]
        sref = f"svc:{host}"
        b.services.setdefault(sref, {"bom-ref": sref, "name": host, "endpoints": [], "properties": [prop("agentcbom:dependency:category", "declared")]})
        b.services[sref]["endpoints"].append(url)
        b.dep("agent", sref)
        b.dep(sref, None)
    ext = [{"type": "bom", "url": bom_link(sbom_serial), "comment": "software SBOM (cyclonedx-py)"}] if sbom_serial else None
    return b.doc(AGENT, [], ext)


def validate(bom):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    err = JsonStrictValidator(SchemaVersion.V1_7).validate_str(json.dumps(bom))
    return None if err is None else str(err)
