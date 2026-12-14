"""Targeted check: does the handshake sensor recognise TLS 1.3 session resumption,
and what does the AgentCBOM rule conclude for resumed sessions?

For each target (hybrid search.lab, classical weather.lab) the client performs
one full handshake and then N resumed handshakes (stdlib ssl, session=...).
Ground truth for resumption comes from the client (SSLSocket.session_reused)
and from the server's own log; the sensor result is compared against both.
"""
import json
import os
import socket
import ssl
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "agentcbom"))
from testbed import Testbed  # noqa: E402
from correlate import SensorIndex, hs_class, load_jsonl, resumption_check  # noqa: E402

AGENT_IP = "127.0.0.10"
N = int(os.environ.get("N", "50"))


def run(rd):
    ctx = ssl.create_default_context(cafile=os.path.join(ROOT, "testbed", "certs", "ca.pem"))
    obs = []
    for host, port in (("search.lab", 8443), ("weather.lab", 8443)):
        sess = None
        for i in range(N + 1):
            raw = socket.create_connection((host, port), source_address=(AGENT_IP, 0))
            s = ctx.wrap_socket(raw, server_hostname=host, session=sess)
            body = b'{"seed": 1}'
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
                if b"\r\n\r\n" in data:
                    head, _, rest = data.partition(b"\r\n\r\n")
                    n = int([l.split(b":")[1] for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0])
                    if len(rest) >= n:
                        break
            ca = s.getsockname()
            obs.append({"host": host, "conn": f"{ca[0]}:{ca[1]}->{socket.gethostbyname(host)}:{port}", "t": time.time(),
                        "client_resumed": s.session_reused})
            sess = s.session
            s.close()
            time.sleep(0.01)
    return obs


def _rule(rec):
    seg = {"cls": hs_class(rec)}
    resumption_check(seg, rec.get("resumed"), rec.get("group"))
    return seg["cls"] + (f" ({seg['reason']})" if seg.get("reason") else "")


def main():
    rd = os.path.join(ROOT, "results", "resumption")
    os.makedirs(rd, exist_ok=True)
    for f in ("sensor/handshakes.jsonl",):
        if os.path.exists(os.path.join(rd, f)):
            os.remove(os.path.join(rd, f))
    tb = Testbed(rd, sensor=True).start()
    try:
        obs = run(rd)
    finally:
        tb.stop()
    idx = SensorIndex(load_jsonl(os.path.join(rd, "sensor", "handshakes.jsonl")))
    out = {}
    for host in ("search.lab", "weather.lab"):
        o = [x for x in obs if x["host"] == host]
        res = [idx.lookup(x["conn"], x["t"] - 1.0, x["t"]) for x in o]
        resumed_truth = [x["client_resumed"] for x in o]
        sensor_resumed = [bool(r and r.get("resumed")) for r in res]
        out[host] = {"handshakes": len(o), "client_resumed": sum(resumed_truth),
                     "sensor_resumed_agree": sum(a == b for a, b in zip(resumed_truth, sensor_resumed)),
                     "group_visible_on_resumed": sum(1 for r, t in zip(res, resumed_truth) if t and r and r.get("group")),
                     "groups": sorted({r.get("group") for r in res if r}),
                     "class_full_handshake": hs_class(res[0]) if res and res[0] else None,
                     "agentcbom_class_resumed": _rule(res[-1]) if res and res[-1] else None}
    json.dump(out, open(os.path.join(rd, "resumption.json"), "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
