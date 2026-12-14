"""Live policy change (svc.py LivePolicy): an upgrade changes new handshakes, keeps established connections,
and a drain closes only connections accepted under the old policy.

Run with:  .venv314/bin/python -m pytest -m integration tests/test_migration.py   (needs CPython 3.15 in .venv315)
"""
import json
import os
import signal
import socket
import ssl
import subprocess
import time

import pytest

pytestmark = pytest.mark.integration
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PY315 = os.path.join(ROOT, ".venv315", "bin", "python")
IP, PORT, HOST = "127.0.1.5", 8443, "weather.lab"


def _conn():
    ctx = ssl.create_default_context(cafile=os.path.join(ROOT, "testbed", "certs", "ca.pem"))
    s = ctx.wrap_socket(socket.create_connection((IP, PORT), timeout=5), server_hostname=HOST)
    return s


def _get(s):
    body = b'{"seed": 1}'
    s.sendall(b"POST /forecast HTTP/1.1\r\nHost: weather.lab\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    data = b""
    while b"\r\n\r\n" not in data:
        data += s.recv(4096)
    head, rest = data.split(b"\r\n\r\n", 1)
    n = int([l.split(b":")[1] for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0])
    while len(rest) < n:
        rest += s.recv(4096)
    return head.decode()


@pytest.fixture()
def server(tmp_path):
    if not os.path.exists(PY315):
        pytest.skip("needs .venv315")
    try:
        with socket.create_connection((IP, PORT), timeout=0.2):
            pytest.skip("weather.lab address in use")
    except OSError:
        pass
    env = dict(os.environ, RUN_DIR=str(tmp_path), UPGRADE_TO="X25519MLKEM768")
    p = subprocess.Popen([PY315, os.path.join(ROOT, "testbed", "svc.py"), "tool", HOST], env=env, cwd=ROOT)
    t0 = time.time()
    while time.time() - t0 < 10:
        try:
            socket.create_connection((IP, PORT), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield p, tmp_path
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=5)


def test_upgrade_keeps_old_connections_and_drain_closes_them(server):
    p, rd = server
    old = _conn()
    assert "keep-alive" in _get(old)
    p.send_signal(signal.SIGUSR1)                       # upgrade: new handshakes hybrid
    time.sleep(0.3)
    assert "keep-alive" in _get(old)                     # the established classical connection still serves
    new = _conn()
    assert "keep-alive" in _get(new)
    p.send_signal(signal.SIGHUP)                         # drain connections of the old policy generation
    time.sleep(0.3)
    assert "Connection: close" in _get(old)
    assert "keep-alive" in _get(new)                     # the post-upgrade connection is not drained
    old.close()
    new.close()
    time.sleep(0.3)
    recs = [json.loads(l) for l in open(os.path.join(rd, "gt", f"{HOST}.jsonl"))]
    conns = [r for r in recs if r["ev"] == "conn"]
    groups = [(c["gen"], c["group"]) for c in conns]   # the fixture's bare TCP probe never completes TLS
    assert groups == [(0, "x25519"), (1, "X25519MLKEM768")]
    assert [r["groups"] for r in recs if r["ev"] == "policy"] == ["X25519:secp256r1", "X25519MLKEM768"]
    assert sum(1 for r in recs if r["ev"] == "req" and r.get("drained")) == 1
