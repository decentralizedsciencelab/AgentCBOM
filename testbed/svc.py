"""Testbed services. Run with CPython >= 3.15 (SSLContext.set_groups, SSLSocket.group).

Modes
  tool <host>        HTTPS (or cleartext) JSON tool server; FAULT_P drops requests
  inference <host>   planner stub that emulates a tool-calling model endpoint (synthetic runs)
  llmgw <host>       TLS gateway in front of a real llama.cpp server (real-LLM runs)
  sidecar <host>     TLS terminator in front of a plaintext MCP backend
  proxy <host>       TLS-terminating intermediary that re-originates TLS upstream
  delegate <host>    agent-to-agent endpoint that performs its own downstream calls

Every endpoint writes ground-truth records (gt/<host>.jsonl) from its own TLS
stack (SSLSocket.group()); the evaluation oracle reads them, AgentCBOM never
does. Intermediaries and the delegate may also write evidence records
(evidence/<host>.jsonl), which AgentCBOM is allowed to read.
"""
import asyncio
import hashlib
import json
import os
import random
import secrets
import ssl
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from topology import DELEGATE_SKILLS, PROXY_CLIENT_GROUPS, PROXY_ROUTES, SERVICES  # noqa: E402

CERTS = os.path.join(os.path.dirname(__file__), "certs")
RUN_DIR = os.environ.get("RUN_DIR", "/tmp/agentcbom-run")


class JsonlLog:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.f = open(path, "a", buffering=1)

    def write(self, rec):
        self.f.write(json.dumps(rec, separators=(",", ":")) + "\n")


def server_ctx(host):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(os.path.join(CERTS, f"{host}.pem"), os.path.join(CERTS, f"{host}.key"))
    ctx.set_groups(SERVICES[host]["groups"])
    return ctx


def client_ctx(groups):
    ctx = ssl.create_default_context(cafile=os.path.join(CERTS, "ca.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups(groups)
    return ctx


def tls_facts(sslobj):
    if sslobj is None:
        return {"tls": False}
    return {"tls": True, "version": sslobj.version(), "cipher": sslobj.cipher()[0],
            "group": sslobj.group(), "resumed": bool(sslobj.session_reused)}


# ---------------------------------------------------------------- HTTP/1.1 ----
def _headers(lines):
    h = {}
    for l in lines:
        if ":" in l:
            k, v = l.split(":", 1)
            h[k.strip().lower()] = v.strip()
    return h


async def read_request(reader):
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    method, path, _ = lines[0].split(" ", 2)
    headers = _headers(lines[1:])
    n = int(headers.get("content-length", "0") or 0)
    body = await reader.readexactly(n) if n else b""
    return method, path, headers, body


async def read_response(reader):
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    headers = _headers(lines[1:])
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = b""
        while True:
            size = int((await reader.readuntil(b"\r\n")).strip().split(b";")[0], 16)
            if size == 0:
                await reader.readuntil(b"\r\n")
                break
            body += await reader.readexactly(size)
            await reader.readexactly(2)
    else:
        n = int(headers.get("content-length", "0") or 0)
        body = await reader.readexactly(n) if n else b""
    return status, headers, body


def build_response(status, body: bytes, ctype="application/json", extra=None, close=False):
    reason = {200: "OK", 404: "Not Found", 502: "Bad Gateway", 503: "Service Unavailable"}.get(status, "OK")
    h = [f"HTTP/1.1 {status} {reason}", f"Content-Type: {ctype}", f"Content-Length: {len(body)}",
         "Connection: close" if close else "Connection: keep-alive"]
    h += [f"{k}: {v}" for k, v in (extra or {}).items()]
    return ("\r\n".join(h) + "\r\n\r\n").encode() + body


def conn_id(writer):
    peer, local = writer.get_extra_info("peername"), writer.get_extra_info("sockname")
    return f"{peer[0]}:{peer[1]}->{local[0]}:{local[1]}"


def parse_tp(tp):
    try:
        v, trace_id, parent_id, flags = tp.split("-")
        return trace_id, parent_id
    except (AttributeError, ValueError):
        return None, None


# ------------------------------------------------------------- tool logic ----
def tool_logic(host, path, req):
    seed = req.get("seed", 0)
    rnd = random.Random(f"{host}|{path}|{seed}")
    if host == "search.lab":
        return {"results": [f"doc-{rnd.randint(1, 999)}: synthetic result" for _ in range(3)]}
    if host in ("geo.lab", "maps-origin.internal"):
        return {"lat": round(rnd.uniform(-60, 60), 3), "lon": round(rnd.uniform(-180, 180), 3)}
    if host == "weather.lab":
        return {"forecast": rnd.choice(["sun", "rain", "wind"]), "temp_c": rnd.randint(-5, 35)}
    if host == "legacy.lab":
        return {"quote": round(rnd.uniform(10, 500), 2), "currency": "USD"}
    if host == "translate.internal":
        return {"translation": "synthetic-translation-" + hashlib.sha1(json.dumps(req, sort_keys=True).encode()).hexdigest()[:8]}
    if host == "kb.internal":
        return {"article": f"KB-{rnd.randint(1000, 9999)}", "summary": "synthetic knowledge-base article"}
    return {"ok": True}


# Planner stub for the synthetic workload (NOT a language model).
CHAINS = {
    "research": [["search"], ["docs"]],
    "travel": [["geocode"], ["weather"]],
    "translate": [["translate"]],
    "kb": [["kb"]],
    "accounting": [["ledger"], ["legacy_quote"]],
    "parallel": [["search", "geocode", "kb"]],
    # stress-test tasks
    "maps": [["maps"]],
    "multihop": [["kb2"]],
    "multihop_c": [["translate2"]],
    "delegate_r": [["delegate:research"]],
    "delegate_t": [["delegate:translate"]],
    "async_kb": [["async:kb"], ["search"]],
    "weather_only": [["weather"]],
    "search_only": [["search"]],
}
ASSIST_MIX = [("research", 0.30), ("travel", 0.25), ("translate", 0.15), ("kb", 0.15), ("accounting", 0.10), ("parallel", 0.05)]


def plan(task, seed, step, observations):
    if task == "assist":
        rnd = random.Random(f"assist|{seed}")
        x, acc = rnd.random(), 0.0
        for name, p in ASSIST_MIX:
            acc += p
            if x <= acc:
                task = name
                break
    chain = CHAINS.get(task, [])
    if task == "research" and step == len(chain):
        last = observations[-1] if observations else {}
        if isinstance(last, dict) and last.get("see_also"):
            return {"type": "tool_calls", "calls": [{"name": "archive", "args": {"ref": last["see_also"]}}], "resolved_task": task}
    if step < len(chain):
        calls = []
        for n in chain[step]:
            if ":" in n:
                kind, arg = n.split(":", 1)
                calls.append({"name": "delegate", "args": {"skill": arg}} if kind == "delegate" else {"name": arg, "args": {}, "detached": True})
            else:
                calls.append({"name": n, "args": {}})
        return {"type": "tool_calls", "calls": calls, "resolved_task": task}
    return {"type": "final", "text": "done", "resolved_task": task}


# ------------------------------------------------------------- servers -------
ALT_GROUPS = {"X25519MLKEM768": "X25519:secp256r1", "X25519:secp256r1": "X25519MLKEM768"}


class LivePolicy:
    """Server-side TLS group policy that an operator changes while the server runs (live PQC upgrade).

    SIGUSR1 switches the policy for NEW handshakes to `upgrade_to`; established connections keep the keys they
    negotiated (TLS 1.3 has no renegotiation). SIGUSR2 switches back (rollback). SIGHUP starts draining: every
    connection accepted under an earlier policy generation gets `Connection: close` on its next response.
    Each change is logged in gt/<host>.jsonl, the oracle's record of when the configuration changed."""

    def __init__(self, host, gt, upgrade_to):
        self.host, self.gt = host, gt
        self.ctxs = [server_ctx(host), server_ctx(host)]
        self.ctxs[1].set_groups(upgrade_to)
        self.groups = [SERVICES[host]["groups"], upgrade_to]
        self.gen, self.drain_below = 0, -1     # generation = index of policy changes; drained generations close
        self.cur = 0

    def install(self, loop):
        import signal
        loop.add_signal_handler(signal.SIGUSR1, self.switch, 1)
        loop.add_signal_handler(signal.SIGUSR2, self.switch, 0)
        loop.add_signal_handler(signal.SIGHUP, self.drain)

    def switch(self, which):
        self.cur, self.gen = which, self.gen + 1
        self.gt.write({"ev": "policy", "host": self.host, "t": time.time(), "gen": self.gen, "groups": self.groups[which]})

    def drain(self):
        self.drain_below = self.gen - 1   # connections accepted under any EARLIER policy generation
        self.gt.write({"ev": "drain", "host": self.host, "t": time.time(), "gen": self.gen})


async def serve_tool_like(host, mode, fail_p=0.0, fault_p=0.0, mixed_p=0.0, upgrade_to=None):
    """mixed_p > 0 emulates a rolling upgrade behind one address: each new
    connection is served by the current policy or, with probability mixed_p,
    by the other one (hybrid <-> classical). upgrade_to enables a live policy change (LivePolicy)."""
    svc = SERVICES[host]
    gt = JsonlLog(os.path.join(RUN_DIR, "gt", f"{host}.jsonl"))
    ctx = server_ctx(host) if svc["groups"] else None
    alt = None
    if ctx is not None and mixed_p > 0:
        alt = server_ctx(host)
        alt.set_groups(ALT_GROUPS[svc["groups"]])
    rnd_mix = random.Random(f"mix|{host}")
    live = LivePolicy(host, gt, upgrade_to) if (ctx is not None and upgrade_to) else None
    if live is not None:
        gt.write({"ev": "policy", "host": host, "t": time.time(), "gen": 0, "groups": live.groups[0]})

    async def handle(reader, writer):
        gen = None
        if live is not None:
            gen = live.gen
            try:
                await writer.start_tls(live.ctxs[live.cur])
            except (ConnectionError, ssl.SSLError, OSError):  # e.g. a bare TCP liveness probe
                writer.close()
                return
        elif alt is not None:
            await writer.start_tls(alt if rnd_mix.random() < mixed_p else ctx)
        cid = conn_id(writer)
        gt.write({"ev": "conn", "host": host, "conn": cid, "t": time.time(), "gen": gen, **tls_facts(writer.get_extra_info("ssl_object"))})
        try:
            while True:
                try:
                    method, path, headers, body = await read_request(reader)
                except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
                    break
                req = json.loads(body or b"{}")
                rec = {"ev": "req", "host": host, "conn": cid, "t": time.time(), "path": path,
                       "gt_exec": headers.get("x-gt-exec"), "gt_call": headers.get("x-gt-call"), "via": headers.get("x-gt-via")}
                if fault_p and random.Random(f"fault|{host}|{headers.get('x-gt-call')}|{headers.get('x-gt-attempt', '0')}").random() < fault_p:
                    rec["status"] = "dropped"  # request bytes were received; no response is sent
                    gt.write(rec)
                    break
                status, out = 200, {}
                if mode == "inference":
                    if fail_p and random.Random(f"fail|{req.get('seed')}|{req.get('step')}").random() < fail_p:
                        status, out = 503, {"error": "overloaded"}
                    else:
                        out = plan(req.get("task"), req.get("seed"), req.get("step", 0), req.get("observations", []))
                else:
                    out = tool_logic(host, path, req)
                rec["status"] = status
                closing = live is not None and gen is not None and gen <= live.drain_below
                if closing:
                    rec["drained"] = True
                gt.write(rec)
                writer.write(build_response(status, json.dumps(out).encode(), close=closing))
                await writer.drain()
                if closing:
                    break
        finally:
            gt.write({"ev": "close", "host": host, "conn": cid, "t": time.time()})
            writer.close()

    plain = alt is not None or live is not None
    srv = await asyncio.start_server(handle, svc["ip"], svc["port"], ssl=None if plain else ctx, backlog=512)
    if live is not None:
        live.install(asyncio.get_running_loop())
    async with srv:
        await srv.serve_forever()


async def serve_sidecar(host):
    """TLS terminator for MCP backends; one plaintext backend connection per TLS connection."""
    svc = SERVICES[host]
    gt = JsonlLog(os.path.join(RUN_DIR, "gt", f"{host}.jsonl"))
    ctx = server_ctx(host)

    async def pipe(r, w):
        try:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                w.write(data)
                await w.drain()
        except (ConnectionError, ssl.SSLError):
            pass
        finally:
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass

    async def handle(reader, writer):
        cid = conn_id(writer)
        facts = tls_facts(writer.get_extra_info("ssl_object"))
        br, bw = await asyncio.open_connection("127.0.0.1", svc["backend_port"])
        gt.write({"ev": "conn", "host": host, "conn": cid, "t": time.time(), "backend_local_port": bw.get_extra_info("sockname")[1], **facts})
        await asyncio.gather(pipe(reader, bw), pipe(br, writer))
        gt.write({"ev": "close", "host": host, "conn": cid, "t": time.time()})

    srv = await asyncio.start_server(handle, svc["ip"], svc["port"], ssl=ctx, backlog=512)
    async with srv:
        await srv.serve_forever()


async def serve_relay(host, kind, export_evidence, add_via, backend_port=None, fail_p=0.0):
    """Generic TLS-terminating relay.

    kind = proxy    : route by path prefix (PROXY_ROUTES), re-originate TLS upstream
           delegate : route by the 'skill' in the JSON body, call the upstream itself
           llmgw    : forward to a local plaintext model server (service-internal hop)
    Upstream connections are pooled per upstream host and shared by all
    downstream connections, so one upstream handshake can serve several executions.
    Proxies and the delegate create their own span ID and forward W3C trace context.
    """
    svc = SERVICES[host]
    gt = JsonlLog(os.path.join(RUN_DIR, "gt", f"{host}.jsonl"))
    ev = JsonlLog(os.path.join(RUN_DIR, "evidence", f"{host}.jsonl")) if export_evidence else None
    ctx = server_ctx(host)
    uctx = client_ctx(PROXY_CLIENT_GROUPS)
    pool, lock = {}, asyncio.Lock()

    async def get_upstream(uhost):
        async with lock:
            idle = pool.setdefault(uhost, [])
            if idle:
                return idle.pop()
        if kind == "llmgw":
            r, w = await asyncio.open_connection("127.0.0.1", backend_port)
            return (r, w, {"tls": False}, None)
        u = SERVICES[uhost]
        t_est = time.time()
        r, w = await asyncio.open_connection(u["ip"], u["port"], ssl=uctx, server_hostname=uhost)
        facts = dict(tls_facts(w.get_extra_info("ssl_object")), t_est=t_est)
        sn, pn = w.get_extra_info("sockname"), w.get_extra_info("peername")
        upconn = f"{sn[0]}:{sn[1]}->{pn[0]}:{pn[1]}"
        gt.write({"ev": "upconn", "host": host, "upstream": uhost, "upconn": upconn, "t": time.time(), **facts})
        return (r, w, facts, upconn)

    async def release(uhost, item):
        async with lock:
            pool.setdefault(uhost, []).append(item)

    async def handle(reader, writer):
        cid = conn_id(writer)
        gt.write({"ev": "conn", "host": host, "conn": cid, "t": time.time(), **tls_facts(writer.get_extra_info("ssl_object"))})
        try:
            while True:
                try:
                    method, path, headers, body = await read_request(reader)
                except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
                    break
                if kind == "llmgw":
                    uhost, upath = "model-backend", path
                    if fail_p and random.Random(f"llmfail|{headers.get('x-gt-call')}").random() < fail_p:
                        gt.write({"ev": "req", "host": host, "conn": cid, "t": time.time(), "path": path, "status": 503,
                                  "gt_exec": headers.get("x-gt-exec"), "gt_call": headers.get("x-gt-call")})
                        writer.write(build_response(503, b'{"error":"overloaded"}'))
                        await writer.drain()
                        continue
                elif kind == "delegate":
                    skill = json.loads(body or b"{}").get("skill", "research")
                    uhost = DELEGATE_SKILLS.get(skill, "kb.internal")
                    upath = "/" + skill
                else:
                    prefix = "/" + path.strip("/").split("/")[0]
                    uhost, upath = PROXY_ROUTES[host].get(prefix), path
                    if uhost is None:
                        writer.write(build_response(404, b"{}"))
                        await writer.drain()
                        continue
                trace_id, parent_id = parse_tp(headers.get("traceparent"))
                my_span = secrets.token_hex(8)
                fwd = {k: v for k, v in headers.items() if k.startswith("x-gt-") or k in ("content-type", "tracestate")}
                if kind != "llmgw":
                    fwd["x-gt-via"] = host
                    if trace_id:
                        fwd["traceparent"] = f"00-{trace_id}-{my_span}-01"
                else:
                    fwd.pop("x-gt-via", None)
                head = [f"{method} {upath} HTTP/1.1", f"Host: {uhost}", f"Content-Length: {len(body)}"]
                head += [f"{k}: {v}" for k, v in fwd.items()]
                raw = ("\r\n".join(head) + "\r\n\r\n").encode() + body
                for attempt in (0, 1):  # a pooled upstream connection may have been closed by the peer
                    item = await get_upstream(uhost)
                    ur, uw, ufacts, upconn = item
                    try:
                        uw.write(raw)
                        await uw.drain()
                        status, uh, ubody = await read_response(ur)
                        break
                    except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
                        uw.close()
                        if attempt == 1:
                            raise
                if uh.get("connection", "").lower() == "close":
                    uw.close()  # the upstream is draining this connection: do not return it to the pool
                    gt.write({"ev": "upclose", "host": host, "upstream": uhost, "upconn": upconn, "t": time.time()})
                else:
                    await release(uhost, item)
                now = time.time()
                rec = {"ev": "req", "host": host, "conn": cid, "t": now, "path": path, "status": status,
                       "gt_exec": headers.get("x-gt-exec"), "gt_call": headers.get("x-gt-call"), "via": headers.get("x-gt-via")}
                if kind != "llmgw":
                    rec.update(upstream=uhost, upconn=upconn)
                gt.write(rec)
                if ev is not None and kind != "llmgw":
                    ev.write({"trace_id": trace_id, "parent_span_id": parent_id, "span_id": my_span, "hop_host": host,
                              "observed_at": now, "upstream_host": uhost, "upstream_conn": upconn,
                              "upstream_conn_established": ufacts.get("t_est"),
                              "tls_version": ufacts.get("version"), "cipher": ufacts.get("cipher"), "group": ufacts.get("group"),
                              "resumed": ufacts.get("resumed"), "source": f"{kind}-tls-stack"})
                extra = None
                if add_via:  # RFC 9110 7.6.3: append this hop to any Via received from upstream
                    extra = {"Via": ", ".join(x for x in (uh.get("via"), f"1.1 {host}") if x)}
                writer.write(build_response(status, ubody, extra=extra))
                await writer.drain()
        finally:
            gt.write({"ev": "close", "host": host, "conn": cid, "t": time.time()})
            writer.close()

    srv = await asyncio.start_server(handle, svc["ip"], svc["port"], ssl=ctx, backlog=512)
    async with srv:
        await srv.serve_forever()


def main():
    mode, host = sys.argv[1], sys.argv[2]
    env = os.environ
    if mode == "tool":
        asyncio.run(serve_tool_like(host, "tool", fault_p=float(env.get("FAULT_P", "0")), mixed_p=float(env.get("MIXED_P", "0")),
                                    upgrade_to=env.get("UPGRADE_TO") or None))
    elif mode == "inference":
        asyncio.run(serve_tool_like(host, "inference", fail_p=float(env.get("FAIL_P", "0"))))
    elif mode == "llmgw":
        asyncio.run(serve_relay(host, "llmgw", False, False, backend_port=int(env["BACKEND_PORT"]), fail_p=float(env.get("FAIL_P", "0"))))
    elif mode == "sidecar":
        asyncio.run(serve_sidecar(host))
    elif mode == "proxy":
        asyncio.run(serve_relay(host, "proxy", env.get("EVIDENCE", "1") == "1", env.get("VIA", "1") == "1"))
    elif mode == "delegate":
        asyncio.run(serve_relay(host, "delegate", env.get("EVIDENCE", "1") == "1", False))
    else:
        raise SystemExit(f"unknown mode {mode}")


if __name__ == "__main__":
    main()
