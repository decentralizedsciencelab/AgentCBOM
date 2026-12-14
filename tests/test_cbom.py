"""CycloneDX 1.7 output: schema validity and semantic correctness."""
import json

from cbom import bom_link, execution_cbom, validate
from correlate import Correlator
from helpers import client, data, ev, hs, root

INT = {"egress.lab": "proxy", "edge2.internal": "proxy"}
NS = {"agentcbom:execution:id", "agentcbom:trace:id", "agentcbom:span:id", "agentcbom:connection:id", "agentcbom:segment:hop",
      "agentcbom:segment:exposure", "agentcbom:dependency:category", "agentcbom:observed:at", "agentcbom:execution:exposure",
      "agentcbom:execution:coverage"}


BOUNDARY = {"origins": ["inference.lab", "translate.internal"], "intermediaries": INT, "trust_assumptions": ["test"]}


def build(evidence=True, via=None, boundary=None):
    r = root("t1", "e1", requests=2)
    a = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000,
               **{"agentcbom.tls.server.cert.signature_algorithm": "ecdsa-with-SHA256"})
    extra = {"agentcbom.http.via": via} if via else {}
    b = client("t1", r, "egress.lab", "127.0.1.20", 2.0, 2.1, port=41001, **extra)
    e = [ev("t1", b["span_id"], "egress.lab", "translate.internal", "x25519", 2.05)] if evidence else []
    ex = Correlator(data([r, a, b], [hs("127.0.1.1", 41000, 0.99), hs("127.0.1.20", 41001, 1.99)], e), INT,
                    resolve={"inference.lab": "127.0.1.1"}, boundary=boundary).executions()[0]
    return ex, execution_cbom(ex, {"inference.lab", "egress.lab", "search.lab"}, "urn:uuid:77619e01-df51-4ef9-91b9-c56df9b88629",
                              boundary)


def props(obj):
    return {p["name"]: p["value"] for p in obj.get("properties", [])}


def test_schema_valid():
    for kw in ({}, {"evidence": False}, {"via": "1.1 maps.lab"}, {"boundary": BOUNDARY}):
        assert validate(build(**kw)[1]) is None


def test_negotiated_group_only_and_hybrid_as_combiner():
    ex, bom = build()
    tls = [c for c in bom["components"] if c["bom-ref"].startswith("tls:127.0.0.10:41000->")][0]
    suites = tls["cryptoProperties"]["protocolProperties"]["cipherSuites"]
    assert suites[0]["tlsGroups"] == ["X25519MLKEM768"]
    deps = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert set(deps["alg:X25519MLKEM768"]) == {"alg:ML-KEM-768", "alg:X25519"}
    alg = [c for c in bom["components"] if c["bom-ref"] == "alg:X25519MLKEM768"][0]
    assert alg["cryptoProperties"]["algorithmProperties"]["primitive"] == "combiner"


def test_exposure_completeness_and_properties():
    ex, bom = build()
    meta = props(bom["metadata"])
    assert meta["agentcbom:execution:exposure"] == ex["label"] == "exposed"
    assert bom["compositions"][-1] == {"aggregate": "unknown", "dependencies": ["agent"]}  # no boundary: not asserted
    ex2, bom2 = build(boundary=BOUNDARY)
    assert bom2["compositions"][-1] == {"aggregate": "complete", "dependencies": ["agent"]}
    svc = {s["name"]: s for s in bom["services"]}
    assert props(svc["translate.internal"])["agentcbom:segment:exposure"] == "classical-qv"
    assert props(svc["search.lab"])["agentcbom:dependency:category"] == "declared-unobserved"
    names = {p["name"] for obj in [bom["metadata"]] + bom["components"] + bom["services"] for p in obj.get("properties", [])}
    assert names <= NS


def test_unobserved_segment_is_unknown_composition():
    ex, bom = build(evidence=False, boundary=BOUNDARY)
    assert ex["label"] == "unverified"
    comp = {c["aggregate"]: c["dependencies"] for c in bom["compositions"]}
    assert comp["incomplete"] == ["agent"] and comp["unknown"] == ["svc:unobserved-beyond-egress.lab"]


def test_dependency_refs_resolve_and_evidence_is_recorded():
    ex, bom = build()
    refs = {"agent"} | {c["bom-ref"] for c in bom["components"]} | {s["bom-ref"] for s in bom["services"]}
    for d in bom["dependencies"]:
        assert d["ref"] in refs and set(d.get("dependsOn", [])) <= refs
    tls = [c for c in bom["components"] if c["bom-ref"].startswith("tls:")]
    for c in tls:
        idn = c["evidence"]["identity"][0]
        assert 0 < idn["confidence"] <= 1 and idn["methods"]
        assert c["evidence"]["occurrences"][0]["location"].startswith("conn:")


def test_bom_link_format():
    assert bom_link("urn:uuid:77619e01-df51-4ef9-91b9-c56df9b88629", "agent") == "urn:cdx:77619e01-df51-4ef9-91b9-c56df9b88629/1#agent"
    ex, bom = build()
    assert bom["externalReferences"][0]["url"].startswith("urn:cdx:")
    json.dumps(bom)


def test_boundary_and_trust_assumptions_are_machine_readable():
    ex, bom = build(boundary=BOUNDARY)
    ev = bom["declarations"]["evidence"][0]
    assert json.loads(ev["data"][0]["contents"]["attachment"]["content"])["trust_assumptions"] == ["test"]
    claims = {c["bom-ref"]: c for c in bom["declarations"]["claims"]}
    assert "evidence" in claims["claim:boundary-completeness"]
    zones = {s["name"]: s.get("trustZone") for s in bom["services"]}
    assert zones["inference.lab"] == "declared-origin" and zones["egress.lab"] == "declared-intermediary"
    ex3, bom3 = build(via="1.1 maps.lab", boundary=BOUNDARY)
    c3 = {c["bom-ref"]: c for c in bom3["declarations"]["claims"]}["claim:boundary-completeness"]
    assert "counterEvidence" in c3 and "Via" in c3["reasoning"]


def test_undeclared_via_chain_keeps_dependency_refs_resolvable():
    """A Via host that is not the first-hop server has no service node of its own: the unobserved
    placeholder behind it must hang off the last observed hop, never off a dangling bom-ref."""
    ex, bom = build(via="1.1 maps.lab, 1.1 hidden.internal")
    refs = {"agent"} | {c["bom-ref"] for c in bom["components"]} | {s["bom-ref"] for s in bom["services"]}
    deps = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert set(deps) <= refs and all(set(on) <= refs for on in deps.values()), set(deps) - refs
    assert "svc:unobserved-beyond-hidden.internal" in deps["svc:egress.lab"]
