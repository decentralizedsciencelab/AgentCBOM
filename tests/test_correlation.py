"""Unit tests: joins, missing evidence, gating, intermediaries, resumption."""
from correlate import Correlator, group_class
from helpers import client, close, data, ev, hs, root, tool

INT = {"egress.lab": "proxy", "edge2.internal": "proxy", "delegate.lab": "delegate"}
REG = {"legacy_quote": "http://legacy.lab:8080/quote", "pqvendor": "https://pqv.lab:8443/x"}
RES = {"inference.lab": "127.0.1.1", "egress.lab": "127.0.1.20", "legacy.lab": "127.0.1.9", "pqv.lab": "127.0.1.30",
       "weather.lab": "127.0.1.5", "maps.lab": "127.0.1.21"}


BOUNDARY = {"origins": ["inference.lab", "weather.lab", "kb.internal", "translate.internal", "legacy.lab", "pqv.lab"],
            "intermediaries": INT}


def run(spans, sensor=(), evidence=(), **cfg):
    ex = Correlator(data(spans, sensor, evidence), INT, REG, RES, **cfg).executions()
    assert len(ex) == 1
    return ex[0]


def test_j1_j2_exact_join_pq():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    e = run([r, c], [hs("127.0.1.1", 41000, 0.99)])
    s = e["segments"][0]
    assert (s["cls"], s["confidence"], s["conn"]) == ("hybrid-pq", 1.0, "127.0.0.10:41000->127.0.1.1:8443")
    assert e["label"] == "pq-observed" and e["path_complete"]


def test_port_reuse_picks_handshake_of_the_carrying_connection():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 5.0, 5.1, port=41000)
    sensor = [hs("127.0.1.1", 41000, 1.0, group="x25519"), close("127.0.1.1", 41000, 2.0),
              hs("127.0.1.1", 41000, 4.9, group="X25519MLKEM768")]
    assert run([r, c], sensor)["segments"][0]["group"] == "X25519MLKEM768"


def test_connection_closed_before_request_is_not_used():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 5.0, 5.1, port=41000)
    e = run([r, c], [hs("127.0.1.1", 41000, 1.0), close("127.0.1.1", 41000, 2.0)])
    assert e["segments"][0]["cls"] == "unknown" and e["label"] == "unverified"


def test_missing_handshake_never_yields_pq_claim():
    r = root("t1", "e1", requests=2)
    a = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    b = client("t1", r, "inference.lab", "127.0.1.1", 2.0, 2.1, port=41001)
    e = run([r, a, b], [hs("127.0.1.1", 41000, 0.99)])
    assert e["label"] == "unverified" and not e["path_complete"] and e["observed_coverage"] == 0.5


def test_exposure_wins_over_unknown():
    r = root("t1", "e1", requests=2)
    a = client("t1", r, "weather.lab", "127.0.1.5", 1.0, 1.1, port=41000)
    b = client("t1", r, "inference.lab", "127.0.1.1", 2.0, 2.1, port=41001)
    e = run([r, a, b], [hs("127.0.1.5", 41000, 0.99, group="x25519")])
    assert e["label"] == "exposed" and e["exposure_basis"] == "high"


def test_cleartext_from_sensor_and_from_url():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "legacy.lab", "127.0.1.9", 1.0, 1.1, port=41000, scheme="http")
    s1 = run([r, c], [{"ev": "hs", "conn": "127.0.0.10:41000->127.0.1.9:8080", "t_syn": 0.99, "cleartext": True}])["segments"][0]
    s2 = run([r, c])["segments"][0]
    assert s1["cls"] == s2["cls"] == "unencrypted" and s1["confidence"] > s2["confidence"]


def test_span_sensor_disagreement_is_unknown():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000, **{"tls.curve": "x25519"})
    e = run([r, c], [hs("127.0.1.1", 41000, 0.99)])
    assert e["segments"][0]["cls"] == "unknown" and e["label"] == "unverified"


def test_span_tls_used_when_no_handshake_record():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000, **{"tls.curve": "X25519MLKEM768"})
    e = run([r, c], [])
    assert e["segments"][0]["cls"] == "hybrid-pq" and e["label"] == "pq-observed"


def test_failed_request_written_counts_unwritten_does_not():
    r = root("t1", "e1", requests=3)
    ok = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    dropped = client("t1", r, "weather.lab", "127.0.1.5", 2.0, 2.1, port=41001, status="ERROR")
    refused = client("t1", r, "weather.lab", "127.0.1.5", 3.0, 3.1, conn=False, status="ERROR")
    e = run([r, ok, dropped, refused], [hs("127.0.1.1", 41000, 0.99), hs("127.0.1.5", 41001, 1.99, group="x25519")])
    segs = {s["span_id"]: s for s in e["segments"]}
    assert segs[dropped["span_id"]]["transmitted"] and segs[dropped["span_id"]]["cls"] == "classical-qv"
    assert not segs[refused["span_id"]]["transmitted"] and e["label"] == "exposed"


def test_missing_span_detected_by_request_counter():
    r = root("t1", "e1", requests=2)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    e = run([r, c], [hs("127.0.1.1", 41000, 0.99)])
    assert e["label"] == "unverified" and "missing-spans:1" in e["notes"]
    assert run([r, c], [hs("127.0.1.1", 41000, 0.99)], detect_missing=False)["label"] == "pq-observed"


def test_declared_intermediary_without_evidence_is_incomplete():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "egress.lab", "127.0.1.20", 1.0, 1.1, port=41000)
    e = run([r, c], [hs("127.0.1.20", 41000, 0.99)])
    assert e["label"] == "unverified" and not e["path_complete"]


def test_two_hop_chain_followed_by_trace_context():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "egress.lab", "127.0.1.20", 1.0, 1.1, port=41000)
    e1 = ev("t1", c["span_id"], "egress.lab", "edge2.internal", "X25519MLKEM768", 1.05, span_id="aaaa000000000001")
    e2 = ev("t1", "aaaa000000000001", "edge2.internal", "translate.internal", "x25519", 1.06)
    e = run([r, c], [hs("127.0.1.20", 41000, 0.99)], [e1, e2])
    assert [s["service"] for s in e["segments"]] == ["egress.lab", "edge2.internal", "translate.internal"]
    assert e["label"] == "exposed"
    e2pq = ev("t1", "aaaa000000000001", "edge2.internal", "kb.internal", "X25519MLKEM768", 1.06)
    assert run([r, c], [hs("127.0.1.20", 41000, 0.99)], [e1, e2pq])["label"] == "pq-observed"
    assert run([r, c], [hs("127.0.1.20", 41000, 0.99)], [e1])["label"] == "unverified"  # second hop missing


def test_evidence_of_other_trace_is_not_used():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "egress.lab", "127.0.1.20", 1.0, 1.1, port=41000)
    other = ev("t2", c["span_id"], "egress.lab", "kb.internal", "X25519MLKEM768", 1.05)
    assert run([r, c], [hs("127.0.1.20", 41000, 0.99)], [other])["label"] == "unverified"


def test_undeclared_intermediary_via_header():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "maps.lab", "127.0.1.21", 1.0, 1.1, port=41000, **{"agentcbom.http.via": "1.1 maps.lab"})
    e = run([r, c], [hs("127.0.1.21", 41000, 0.99)])
    assert e["label"] == "unverified" and any("undeclared" in n for n in e["notes"])
    # without Via the hop is invisible: the documented service-boundary limit
    c2 = client("t1", r, "maps.lab", "127.0.1.21", 1.0, 1.1, port=41000)
    assert run([r, c2], [hs("127.0.1.21", 41000, 0.99)])["label"] == "pq-observed"


def test_fallback_unique_pq_candidate_is_low_confidence_and_gated():
    r = root("t1", "e1", requests=0)
    t = tool("t1", r, "pqvendor", 1.0, 1.2)
    sensor = [hs("127.0.1.30", 41000, 1.05)]
    e = run([r, t], sensor)
    s = e["segments"][0]
    assert s["cls"] == "hybrid-pq" and s["confidence"] < 0.9 and e["label"] == "unverified"
    assert run([r, t], sensor, gate=False)["label"] == "pq-observed"  # what an ungated join would claim


def test_fallback_exposure_is_reported_with_low_basis():
    r = root("t1", "e1", requests=0)
    t = tool("t1", r, "legacy_quote", 1.0, 1.2)
    sensor = [{"ev": "hs", "conn": "127.0.0.10:41000->127.0.1.9:8080", "t_syn": 1.05, "cleartext": True}]
    e = run([r, t], sensor)
    assert e["label"] == "exposed" and e["exposure_basis"] == "low"


def test_fallback_without_unique_evidence_is_unknown():
    r = root("t1", "e1", requests=0)
    t = tool("t1", r, "pqvendor", 1.0, 1.2)
    sensor = [hs("127.0.1.30", 41000, 1.05), hs("127.0.1.30", 41001, 1.06, group="x25519")]
    assert run([r, t], sensor)["segments"][0]["cls"] == "unknown"


def test_resumption_rules():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    assert run([r, c], [hs("127.0.1.1", 41000, 0.99, resumed=True)])["label"] == "pq-observed"  # fresh hybrid share
    assert run([r, c], [hs("127.0.1.1", 41000, 0.99, group="x25519", resumed=True)])["segments"][0]["cls"] == "unknown"
    assert run([r, c], [hs("127.0.1.1", 41000, 0.99, group=None, resumed=True)])["segments"][0]["cls"] == "unknown"


def test_nonstandard_pq_group_is_not_ready():
    assert group_class("X25519Kyber768Draft00") == "pq-nonstandard"
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    assert run([r, c], [hs("127.0.1.1", 41000, 0.99, group="X25519Kyber768Draft00")])["label"] == "unverified"


def test_incomplete_handshake_record_is_unknown():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    rec = {"ev": "hs", "conn": "127.0.0.10:41000->127.0.1.1:8443", "t_syn": 0.99, "incomplete": True}
    assert run([r, c], [rec])["segments"][0]["cls"] == "unknown"


def test_temporal_baseline_mode_attributes_by_destination():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    e = run([r, c], [hs("127.0.1.1", 41000, 1.01), hs("127.0.1.1", 41002, 1.02, group="x25519")],
            transport_identity=False)
    assert e["segments"][0]["cls"] == "unknown"  # two candidates with different classes


def test_boundary_complete_only_when_paths_end_at_declared_origins():
    r = root("t1", "e1", requests=2)
    a = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    b = client("t1", r, "egress.lab", "127.0.1.20", 2.0, 2.1, port=41001)
    e1 = ev("t1", b["span_id"], "egress.lab", "kb.internal", "X25519MLKEM768", 2.05)
    sensor = [hs("127.0.1.1", 41000, 0.99), hs("127.0.1.20", 41001, 1.99)]
    e = run([r, a, b], sensor, [e1], boundary=BOUNDARY)
    assert e["label"] == "pq-boundary-complete" and e["assurance"]["terminals"] == ["inference.lab", "kb.internal"]
    assert run([r, a, b], sensor, [e1])["label"] == "pq-observed"  # no boundary declared: observed segments only


def test_endpoint_outside_boundary_never_supports_readiness():
    """A third-party endpoint may front a hidden TLS-terminating hop (no Via): only pq-observed."""
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "maps.lab", "127.0.1.21", 1.0, 1.1, port=41000)
    e = run([r, c], [hs("127.0.1.21", 41000, 0.99)], boundary=BOUNDARY)
    assert e["label"] == "pq-observed" and e["assurance"]["terminals_outside_boundary"] == ["maps.lab"]
    wrong = dict(BOUNDARY, origins=BOUNDARY["origins"] + ["maps.lab"])  # operator mis-declares it: the claim follows
    assert run([r, c], [hs("127.0.1.21", 41000, 0.99)], boundary=wrong)["label"] == "pq-boundary-complete"


def test_known_gap_blocks_both_claims_even_inside_boundary():
    r = root("t1", "e1", requests=2)
    c = client("t1", r, "inference.lab", "127.0.1.1", 1.0, 1.1, port=41000)
    e = run([r, c], [hs("127.0.1.1", 41000, 0.99)], boundary=BOUNDARY)
    assert e["label"] == "unverified" and e["assurance"]["known_gaps"]


def test_segments_carry_connection_instance_and_request_interval():
    r = root("t1", "e1", requests=1)
    c = client("t1", r, "inference.lab", "127.0.1.1", 5.0, 5.1, port=41000)
    sensor = [hs("127.0.1.1", 41000, 1.0, group="x25519"), close("127.0.1.1", 41000, 2.0), hs("127.0.1.1", 41000, 4.9)]
    s = run([r, c], sensor)["segments"][0]
    assert (s["t0"], s["req_start"], s["req_end"]) == (4.9, 5.0, 5.1)


def test_low_grade_fallback_never_asserts_completeness():
    """A temporal fallback does not prove carriage, so the CBOM must not assert a complete composition."""
    r = root("t1", "e1", requests=0)
    t = tool("t1", r, "legacy_quote", 1.0, 1.2)
    sensor = [{"ev": "hs", "conn": "127.0.0.10:41000->127.0.1.9:8080", "t_syn": 1.05, "cleartext": True}]
    e = run([r, t], sensor, boundary=BOUNDARY)
    assert e["label"] == "exposed" and not e["assurance"]["known_gaps"]
    assert e["assurance"]["boundary_complete"] is False
