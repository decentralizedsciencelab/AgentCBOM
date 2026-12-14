"""Evaluator audit: connection instances (reused 4-tuples) and request-level attribution."""
import json
import os

from evaluate import Truth, score

C = "127.0.0.10:41000->127.0.1.3:8443"


def write_run(tmp):
    os.makedirs(os.path.join(tmp, "gt"))
    recs = [  # the same 4-tuple carries two connection instances with different groups
        {"ev": "conn", "host": "search.lab", "conn": C, "t": 1.0, "tls": True, "group": "x25519"},
        {"ev": "req", "host": "search.lab", "conn": C, "t": 1.05, "gt_exec": "eA", "gt_call": "eA:1"},
        {"ev": "close", "host": "search.lab", "conn": C, "t": 1.5},
        {"ev": "conn", "host": "search.lab", "conn": C, "t": 3.0, "tls": True, "group": "X25519MLKEM768"},
        {"ev": "req", "host": "search.lab", "conn": C, "t": 3.05, "gt_exec": "eB", "gt_call": "eB:1"},
        {"ev": "req", "host": "search.lab", "conn": C, "t": 3.30, "gt_exec": "eB", "gt_call": "eB:2"},
    ]
    with open(os.path.join(tmp, "gt", "search.lab.jsonl"), "w") as f:
        f.write("\n".join(json.dumps(r) for r in recs) + "\n")


def seg(t0, start, end, cls):
    return {"conn": C, "t0": t0, "req_start": start, "req_end": end, "cls": cls, "transmitted": True, "hop": 0}


def test_instances_are_not_collapsed(tmp_path):
    write_run(str(tmp_path))
    T = Truth(str(tmp_path))
    assert len(T.pairs) == 2 and T.map_instance(C, 2.98) == (C, 3.0) and T.map_instance(C, 2.0) == (C, None)
    right = [{"execution_id": "eB", "label": "pq-observed", "segments": [seg(2.99, 3.0, 3.1, "hybrid-pq"), seg(2.99, 3.2, 3.4, "hybrid-pq")]},
             {"execution_id": "eA", "label": "exposed", "segments": [seg(0.99, 1.0, 1.1, "classical-qv")]}]
    m = score(right, T)
    assert m["attribution_all"]["f1"] == 1.0 and m["request_first_hop"]["recall"] == 1.0
    # eB attributed to the earlier instance of the same 4-tuple: a 4-tuple-only metric would count it as correct
    wrong = [{"execution_id": "eB", "label": "exposed", "segments": [seg(0.99, 3.0, 3.1, "classical-qv")]}]
    w = score(wrong, T)
    assert w["attribution_all"]["tp"] == 0 and w["request_first_hop"]["recall"] == 0.0


def test_request_level_needs_the_right_request(tmp_path):
    write_run(str(tmp_path))
    T = Truth(str(tmp_path))
    one = [{"execution_id": "eB", "label": "pq-observed", "segments": [seg(2.99, 3.0, 3.1, "hybrid-pq")]}]
    m = score(one, T)
    assert m["attribution_all"]["tp"] == 1          # the execution-to-connection pair is right ...
    assert m["request_first_hop"]["recall"] == 0.3333  # ... but only one of the three requests is covered


def test_known_versus_correct_completeness(tmp_path):
    write_run(str(tmp_path))
    T = Truth(str(tmp_path))
    ex = [{"execution_id": "eB", "label": "exposed", "segments": [seg(2.99, 3.0, 3.1, "classical-qv")]},
          {"execution_id": "eA", "label": "exposed", "segments": [seg(0.99, 1.0, 1.1, "classical-qv")]}]
    m = score(ex, T)
    assert m["evidence_completeness"] == 1.0 and m["correct_completeness"] == 0.5 and m["classification_errors"] == 1
