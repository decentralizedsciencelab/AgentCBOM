"""The inventory consumer answers readiness questions from CycloneDX files alone."""
import json

from cbom import bom_link, execution_cbom, static_cbom
from consumer import answer, serial_of
from correlate import Correlator
from helpers import client, data, ev, hs, root

INT = {"egress.lab": "proxy"}
BOUNDARY = {"origins": ["inference.lab", "translate.internal", "search.lab"], "intermediaries": INT, "trust_assumptions": ["test"]}
REGISTRY = {"model": "https://inference.lab:8443/v1", "search": "https://search.lab:8443/q", "proxy": "https://egress.lab:8443/"}


def _baseline():
    return static_cbom(["X25519MLKEM768", "X25519"], "ecdsa-with-SHA256", REGISTRY,
                       sbom_serial="urn:uuid:11111111-2222-3333-4444-555555555555")


def _bom(trace, exec_id, exposed, base_serial):
    r = root(trace, exec_id, requests=2)
    a = client(trace, r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    b = client(trace, r, "egress.lab", "127.0.1.20", 2.0, 2.1, port=41001)
    group = "x25519" if exposed else "X25519MLKEM768"
    e = [ev(trace, b["span_id"], "egress.lab", "translate.internal", group, 2.05)]
    ex = Correlator(data([r, a, b], [hs("127.0.1.1", 41000, 0.99), hs("127.0.1.20", 41001, 1.99)], e), INT,
                    resolve={"inference.lab": "127.0.1.1"}, boundary=BOUNDARY).executions()[0]
    return ex, execution_cbom(ex, {"inference.lab", "egress.lab", "search.lab"}, base_serial, BOUNDARY)


def test_consumer_answers_from_boms_only():
    base = _baseline()
    sbom = {"serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555"}
    ex1, b1 = _bom("t1", "e1", True, base["serialNumber"])
    ex2, b2 = _bom("t2", "e2", False, base["serialNumber"])
    assert ex1["label"] == "exposed" and ex2["label"] == "pq-boundary-complete"
    # round-trip through JSON: the consumer sees exactly what a recipient of the files would see
    boms = [json.loads(json.dumps(b)) for b in (b1, b2)]
    out = answer(boms, json.loads(json.dumps(base)), sbom)
    assert out["Q1_executions_with_quantum_vulnerable_dependencies"]["count"] == 1
    assert out["Q2_dependencies_absent_from_build_inventory"]["endpoints"] == {"translate.internal": 2}
    assert out["Q3_executions_with_incomplete_evidence"]["count"] == 0
    assert out["Q4_endpoints_introducing_classical_key_establishment"] == {"translate.internal": {"classical-qv": 1}}
    q5 = out["Q5_traceability_to_baseline"]
    assert q5["executions_linked_by_bom_link"] == 2 and q5["baseline_linked_to_sbom"] is True
    assert "svc:translate.internal" in q5["untraced"] and "svc:inference.lab" not in q5["untraced"]
    gate = out["readiness_gate"]
    assert gate["passes"] is False and gate["blocking_executions"] == 1


def test_bom_link_parsing():
    link = bom_link("urn:uuid:77619e01-df51-4ef9-91b9-c56df9b88629")
    assert serial_of(link)[0] == "77619e01-df51-4ef9-91b9-c56df9b88629"
