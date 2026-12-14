"""One TLS handshake per candidate public host, offering the agent's groups; prints version and negotiated group.

Used once to pick the fixed public endpoint list of the real-framework-agent experiment
(experiments/realagent_endpoints.json). No HTTP request is sent. Run on CPython >= 3.15.
Usage: python experiments/realagent_probe.py host [host ...]
"""
import json
import socket
import ssl
import sys

GROUPS = "*X25519MLKEM768:*X25519:secp256r1:MLKEM768"   # agent/openssl-agent.cnf

for host in sys.argv[1:]:
    ctx = ssl.create_default_context()
    ctx.set_groups(GROUPS)
    try:
        with socket.create_connection((host, 443), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            print(json.dumps({"host": host, "version": t.version(), "group": t.group(), "cipher": t.cipher()[0]}))
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"host": host, "error": repr(e)[:120]}))
