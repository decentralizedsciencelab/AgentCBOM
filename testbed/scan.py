"""Endpoint-level discovery baseline: a TLS scanner that probes endpoints with fresh handshakes.

It reports what a new client would negotiate with each endpoint right now, which is what endpoint scanners
and configuration audits see. It cannot see which established connections executions actually use.
Run with CPython >= 3.15 (SSLSocket.group). Source address 127.0.0.11, so the agent-host sensor ignores it.

    python testbed/scan.py <out.jsonl> <interval_s> <duration_s> host [host ...]
"""
import json
import os
import socket
import ssl
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from topology import SERVICES  # noqa: E402

CERTS = os.path.join(os.path.dirname(__file__), "certs")
SCANNER_IP = os.environ.get("SCANNER_IP", "127.0.0.11")
OFFER = "X25519MLKEM768:X25519:secp256r1:MLKEM768"   # same preference as the agent's OpenSSL configuration


def probe(host):
    s = SERVICES[host]
    ctx = ssl.create_default_context(cafile=os.path.join(CERTS, "ca.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups(OFFER)
    t = time.time()
    try:
        with socket.create_connection((s["ip"], s["port"]), timeout=2, source_address=(SCANNER_IP, 0)) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return {"t": t, "host": host, "group": tls.group(), "ok": True}
    except OSError as e:
        return {"t": t, "host": host, "group": None, "ok": False, "error": type(e).__name__}


def main():
    out, interval, duration, hosts = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4:]
    t0 = time.time()
    with open(out, "a", buffering=1) as f:
        while time.time() - t0 < duration:
            for h in hosts:
                f.write(json.dumps(probe(h)) + "\n")
            time.sleep(interval)


if __name__ == "__main__":
    main()
