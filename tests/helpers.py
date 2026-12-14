"""Builders for small synthetic RunData fixtures (spans, sensor records, evidence)."""
import itertools

from correlate import RunData

_ids = itertools.count(1)
AG = "127.0.0.10"


def sid():
    return f"{next(_ids):016x}"


def root(trace, exec_id, t0=0.0, t1=10.0, requests=None):
    a = {"agentcbom.execution.id": exec_id}
    if requests is not None:
        a["agentcbom.execution.requests"] = requests
    return {"name": "invoke_agent", "kind": "INTERNAL", "status": "UNSET", "trace_id": trace, "span_id": sid(),
            "parent_id": None, "start": t0, "end": t1, "attrs": a}


def client(trace, parent, host, ip, t0, t1, port=40000, conn=True, scheme="https", status="UNSET", **attrs):
    a = {"http.request.method": "POST", "server.address": host, "server.port": 8443 if scheme == "https" else 8080,
         "url.full": f"{scheme}://{host}:{8443 if scheme == 'https' else 8080}/x"}
    if conn:
        a["agentcbom.connection.id"] = f"{AG}:{port}->{ip}:{8443 if scheme == 'https' else 8080}"
    a.update(attrs)
    return {"name": f"POST {host}", "kind": "CLIENT", "status": status, "trace_id": trace, "span_id": sid(),
            "parent_id": parent["span_id"], "start": t0, "end": t1, "attrs": a}


def tool(trace, parent, name, t0, t1):
    return {"name": f"execute_tool {name}", "kind": "INTERNAL", "status": "UNSET", "trace_id": trace, "span_id": sid(),
            "parent_id": parent["span_id"], "start": t0, "end": t1,
            "attrs": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": name}}


def hs(ip, port, t_syn, group="X25519MLKEM768", dport=8443, **kw):
    r = {"ev": "hs", "conn": f"{AG}:{port}->{ip}:{dport}", "t_syn": t_syn, "t_obs": t_syn + 0.001, "cleartext": False,
         "version": "1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": group, "resumed": False, "hrr": False}
    r.update(kw)
    return r


def close(ip, port, t, dport=8443):
    return {"ev": "close", "conn": f"{AG}:{port}->{ip}:{dport}", "t": t}


def ev(trace, parent_span, hop, upstream, group, t, span_id=None, upconn=None, resumed=False):
    return {"trace_id": trace, "parent_span_id": parent_span, "span_id": span_id or sid(), "hop_host": hop,
            "observed_at": t, "upstream_host": upstream, "upstream_conn": upconn or f"127.0.0.1:5{next(_ids) % 9999:04d}->10.0.0.1:8443",
            "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": group, "resumed": resumed,
            "source": "proxy-tls-stack"}


def data(spans, sensor=(), evidence=()):
    return RunData(list(spans), list(sensor), list(evidence), [])
