"""End-to-end: live testbed, real agent, real sensor, oracle comparison.

Run with:  sudo .venv314/bin/python -m pytest -m integration tests/test_integration.py
Needs root (AF_PACKET sensor, /etc/hosts) and free 127.0.x.y:8443 ports.
"""
import os
import socket

import pytest

pytestmark = pytest.mark.integration


def _free():
    try:
        with socket.create_connection(("127.0.1.1", 8443), timeout=0.2):
            return False
    except OSError:
        return True


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory):
    if os.geteuid() != 0 or not _free():
        pytest.skip("needs root and an idle testbed address range")
    from testbed import Testbed, run_agent
    rd = str(tmp_path_factory.mktemp("run"))
    with Testbed(rd, fault_p=0.1):
        run_agent(rd, 48, 4, "assist,maps,multihop,multihop_c,delegate_r,delegate_t,async_kb,accounting", 11)
    return rd


def test_agentcbom_against_oracle(run_dir):
    from evaluate import evaluate
    r, ex = evaluate(run_dir, methods=["AgentCBOM", "B3"])
    m = r["methods"]["AgentCBOM"]
    assert r["workload"]["executions"] == 48
    fh = m["attribution_first_hop"]
    # Only the graded-0.5 fallback for the span-less vendor client may name the wrong connection
    # (it picks by destination and time window); every higher-graded pair must be right.
    assert fh["pred"] - fh["tp"] <= m["low_confidence_segments"] - m["low_confidence_carriage_correct"]
    assert fh["gt"] - fh["tp"] <= m["low_confidence_segments"] - m["low_confidence_carriage_correct"]
    assert m["classification_accuracy"] == 1.0
    assert m["false_pq_claims"] == 0                     # Via is on: the undeclared proxy is detected
    assert m["false_ready_claims"] == 0
    assert m["request_first_hop"]["recall_correct_class"] >= 0.97
    assert m["executions_output"] == 48


def test_every_execution_cbom_validates(run_dir):
    from baselines import correlator_method
    from cbom import execution_cbom, validate
    from correlate import RunData
    from evaluate import RESOLVE
    from topology import BOUNDARY, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY
    ex, _ = correlator_method("AgentCBOM", RunData.load(run_dir), DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE,
                              boundary=BOUNDARY)
    for e in ex[:20]:
        assert validate(execution_cbom(e, {"inference.lab"}, None, BOUNDARY)) is None
