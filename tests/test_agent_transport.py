"""Client-side instrumentation in agent/agent.py that can be checked without the testbed."""
import datetime as dt
import importlib.util
import os

import pytest

pytest.importorskip("mcp", reason="agent/agent.py needs the research environment (requirements-agent.lock.txt)")

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def load_agent():
    spec = importlib.util.spec_from_file_location("agent_under_test", os.path.join(ROOT, "agent", "agent.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def self_signed_der(curve):
    key = ec.generate_private_key(curve)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "peer")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(Encoding.DER)


class FakeSSLObject:
    def __init__(self, der):
        self.der = der

    def getpeercert(self, binary_form=False):
        assert binary_form
        return self.der


def test_cert_facts_follow_the_presented_certificate_not_the_object_identity():
    """CPython reuses id() once an SSLObject is freed, so a later connection to another server can share
    the identity of an earlier one; the facts must come from the certificate actually presented."""
    agent = load_agent()
    so = FakeSSLObject(self_signed_der(ec.SECP256R1()))
    assert agent.cert_facts(so)["agentcbom.tls.server.cert.public_key"].endswith("-secp256r1")
    so.der = self_signed_der(ec.SECP384R1())  # same object identity, different peer
    assert agent.cert_facts(so)["agentcbom.tls.server.cert.public_key"].endswith("-secp384r1")
