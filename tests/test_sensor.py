"""Passive parser on real TLS 1.3 handshake bytes produced by OpenSSL 3.5 (in-memory)."""
import os
import ssl
import subprocess
import sys

import pytest

import sensor

CERTS = os.path.join(os.path.dirname(__file__), "..", "testbed", "certs")
needs_groups = pytest.mark.skipif(not hasattr(ssl.SSLContext, "set_groups"), reason="needs CPython >= 3.15 (SSLContext.set_groups)")


def handshake(client_groups, server_groups, session=None):
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(os.path.join(CERTS, "search.lab.pem"), os.path.join(CERTS, "search.lab.key"))
    sctx.set_groups(server_groups)
    cctx = ssl.create_default_context(cafile=os.path.join(CERTS, "ca.pem"))
    cctx.set_groups(client_groups)
    ci, co, si, so = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    c = cctx.wrap_bio(ci, co, server_hostname="search.lab", session=session)
    s = sctx.wrap_bio(si, so, server_side=True)
    cbytes, sbytes = b"", b""
    for _ in range(10):
        for obj in (c, s):
            try:
                obj.do_handshake()
            except ssl.SSLWantReadError:
                pass
        d = co.read()
        cbytes += d
        si.write(d)
        d = so.read()
        sbytes += d
        ci.write(d)
        if c.server_hostname and c.version() and s.version():
            pass
    return cbytes, sbytes, c, s


@needs_groups
@pytest.mark.parametrize("cg,sg,expect", [
    ("*X25519MLKEM768:*X25519:secp256r1:MLKEM768", "X25519MLKEM768", "X25519MLKEM768"),
    ("*X25519MLKEM768:*X25519:secp256r1:MLKEM768", "MLKEM768", "MLKEM768"),
    ("*X25519MLKEM768:*X25519:secp256r1:MLKEM768", "X25519:secp256r1", "x25519"),
])
def test_parser_matches_openssl(cg, sg, expect):
    cb, sb, c, s = handshake(cg, sg)
    msgs, _ = sensor.handshake_messages(cb)
    ch = sensor.parse_client_hello([b for t, b in msgs if t == 1][0])
    smsgs, _ = sensor.handshake_messages(sb)
    shs = [sensor.parse_server_hello(b) for t, b in smsgs if t == 2]
    final = [x for x in shs if not x["hrr"]][-1]
    assert ch["sni"] == "search.lab"
    assert ch["offered_groups"][:2] == ["X25519MLKEM768", "x25519"]
    assert final["group"] == expect == s.group()
    assert final["version"] == "1.3"


@needs_groups
def test_hello_retry_request_detected():
    # Client sends key shares only for X25519MLKEM768 and X25519; server insists on secp256r1 -> HRR
    cb, sb, c, s = handshake("*X25519MLKEM768:*X25519:secp256r1", "secp256r1")
    smsgs, _ = sensor.handshake_messages(sb)
    shs = [sensor.parse_server_hello(b) for t, b in smsgs if t == 2]
    assert any(x["hrr"] for x in shs) and [x for x in shs if not x["hrr"]][-1]["group"] == "secp256r1"


def test_parser_runs_under_315_when_this_runtime_cannot():
    if hasattr(ssl.SSLContext, "set_groups"):
        return
    py315 = os.path.join(os.path.dirname(__file__), "..", ".venv315", "bin", "python")
    if not os.path.exists(py315):
        pytest.skip("CPython 3.15 venv not present")
    r = subprocess.run([py315, "-m", "pytest", "-q", __file__], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:]
