"""Agent workload with AgentCBOM client-side instrumentation.

One long-lived agent process serves many executions concurrently over one shared
HTTP connection pool (as production agent servers do). Executions call a model
endpoint (with fallback), HTTP tools, remote MCP servers (official MCP Python
SDK, Streamable HTTP), a delegate agent, intermediaries, and one tool whose
vendor client is uninstrumented.

Tracing modes
  agentcbom : one OpenTelemetry CLIENT span per request carrying the transport
              identity of the connection that carried it. The identity is
              captured when request bytes are written to a socket, so it is
              kept even if the request later fails. TLS facts the runtime
              exposes are added (version, cipher, resumption, peer certificate,
              and the negotiated group on runtimes that expose it).
  stock     : the stock OpenTelemetry httpx instrumentation (baseline).
  off       : no tracing (overhead baseline).

Ground truth: requests carry X-GT-* headers that servers log; the AgentCBOM
correlator never reads them.
"""
import argparse
import asyncio
import contextlib
import contextvars
import json
import os
import random
import ssl
import sys
import threading
import time

import httpx2
from cryptography import x509
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from opentelemetry import propagate, trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import SpanKind, Status, StatusCode

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "testbed"))
from topology import AGENT_IP, DECLARED_REGISTRY  # noqa: E402

CERTS = os.path.join(os.path.dirname(__file__), "..", "testbed", "certs")
EXEC = contextvars.ContextVar("exec", default=None)
CALL = contextvars.ContextVar("call", default=None)
ATTEMPT = contextvars.ContextVar("attempt", default=0)
COUNTER = contextvars.ContextVar("counter", default=None)   # per-execution request counter
WIRE = contextvars.ContextVar("wire", default=None)         # per-request transport-identity holder

RUNTIME_ENDPOINTS = {"inference_fallback": os.environ.get("FALLBACK_URL", "https://inference-fallback.lab:8443/v1/chat")}
DISCOVERY = {"archive://": "https://archive-mcp.lab:8443/mcp"}
MCP_TOOLS = {"docs": ("https://docs-mcp.lab:8443/mcp", "lookup"),
             "ledger": ("https://ledger-mcp.lab:8443/mcp", "balance"),
             "archive": ("https://archive-mcp.lab:8443/mcp", "fetch")}


# ------------------------------------------------------------ OTel export ----
class JsonlSpanExporter(SpanExporter):
    def __init__(self, path):
        self.f = open(path, "a", buffering=1 << 16)

    def export(self, spans):
        for s in spans:
            self.f.write(json.dumps({
                "name": s.name, "kind": s.kind.name, "status": s.status.status_code.name,
                "trace_id": f"{s.context.trace_id:032x}", "span_id": f"{s.context.span_id:016x}",
                "parent_id": f"{s.parent.span_id:016x}" if s.parent else None,
                "start": s.start_time / 1e9, "end": s.end_time / 1e9, "attrs": dict(s.attributes or {}),
            }, separators=(",", ":")) + "\n")
        return SpanExportResult.SUCCESS

    def shutdown(self):
        self.f.flush()
        self.f.close()


# ------------------------------------------- transport identity at write ----
class _WireStream:
    """Wraps an httpcore network stream; records its 4-tuple on first write of a request."""

    def __init__(self, inner, t_est=None):
        self._s = inner
        self.t_est = t_est if t_est is not None else time.time()  # connection established (client clock)

    async def read(self, max_bytes, timeout=None):
        return await self._s.read(max_bytes, timeout)

    async def write(self, buffer, timeout=None):
        h = WIRE.get()
        if h is not None and h.get("conn") is None:
            ca, sa = self._s.get_extra_info("client_addr"), self._s.get_extra_info("server_addr")
            if ca and sa:
                h["conn"] = f"{ca[0]}:{ca[1]}->{sa[0]}:{sa[1]}"
                h["t_est"] = self.t_est
                h["t_write"] = time.time()
        return await self._s.write(buffer, timeout)

    async def aclose(self):
        return await self._s.aclose()

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return _WireStream(await self._s.start_tls(ssl_context, server_hostname, timeout), self.t_est)

    def get_extra_info(self, info):
        return self._s.get_extra_info(info)


class _WireBackend:
    def __init__(self, inner):
        self._b = inner

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        if os.environ.get("AGENT_BIND_NO_PORT") == "1" and local_address:
            # Defer source-port choice to connect() (IP_BIND_ADDRESS_NO_PORT) so the kernel
            # may reuse a 4-tuple whose previous connection is in TIME_WAIT (port-reuse stress test).
            import socket as so
            import anyio.abc
            from httpcore2._backends.anyio import AnyIOStream
            loop = asyncio.get_running_loop()
            addr = (await loop.getaddrinfo(host, port, family=so.AF_INET, type=so.SOCK_STREAM))[0][4]
            s = so.socket(so.AF_INET, so.SOCK_STREAM)
            s.setsockopt(so.IPPROTO_IP, 24, 1)  # IP_BIND_ADDRESS_NO_PORT
            s.setblocking(False)
            s.bind((local_address, 0))
            await asyncio.wait_for(loop.sock_connect(s, addr), timeout)
            s.setsockopt(so.IPPROTO_TCP, so.TCP_NODELAY, 1)
            return _WireStream(AnyIOStream(await anyio.abc.SocketStream.from_socket(s)))
        return _WireStream(await self._b.connect_tcp(host, port, timeout=timeout, local_address=local_address,
                                                     socket_options=socket_options))

    async def connect_unix_socket(self, *a, **kw):
        return _WireStream(await self._b.connect_unix_socket(*a, **kw))

    async def sleep(self, seconds):
        return await self._b.sleep(seconds)


_cert_cache = {}   # peer certificate (DER) -> facts; bounded by the number of distinct certificates seen


def cert_facts(sslobj):
    """Facts about the peer certificate, cached by the certificate itself. CPython reuses id() once an
    SSLObject is freed, so caching by object identity would stamp a later connection with a previous
    server's certificate."""
    try:
        der = sslobj.getpeercert(binary_form=True)
    except Exception as e:  # noqa: BLE001
        return {"agentcbom.tls.server.cert.error": type(e).__name__}
    out = _cert_cache.get(der)
    if out is not None:
        return out
    out = {}
    try:
        c = x509.load_der_x509_certificate(der)
        out["agentcbom.tls.server.cert.signature_algorithm"] = c.signature_algorithm_oid._name
        pk = c.public_key()
        out["agentcbom.tls.server.cert.public_key"] = type(pk).__name__.replace("PublicKey", "").replace("_", "") + (
            f"-{pk.curve.name}" if hasattr(pk, "curve") else (f"-{pk.key_size}" if hasattr(pk, "key_size") else ""))
    except Exception as e:  # noqa: BLE001
        out["agentcbom.tls.server.cert.error"] = type(e).__name__
    _cert_cache[der] = out
    return out


class GTHeaders(httpx2.AsyncBaseTransport):
    """Adds ground-truth headers only (used with stock or no tracing)."""

    def __init__(self, inner):
        self.inner = inner

    async def handle_async_request(self, request):
        for k, v in (("X-GT-Exec", EXEC.get()), ("X-GT-Call", CALL.get()), ("X-GT-Attempt", str(ATTEMPT.get()))):
            if v:
                request.headers[k] = v
        return await self.inner.handle_async_request(request)


class InstrumentedTransport(GTHeaders):
    def __init__(self, inner, tracer):
        super().__init__(inner)
        self.tracer = tracer
        self.seen = set()

    async def handle_async_request(self, request):
        c = COUNTER.get()
        if c is not None:
            c["requests"] += 1
        url = request.url
        # url.port is None when the URL uses the scheme's default port; url.full must carry the real one.
        port = url.port or (443 if url.scheme == "https" else 80)
        attrs = {"http.request.method": request.method, "server.address": url.host,
                 "server.port": port,
                 "url.full": f"{url.scheme}://{url.host}:{port}{url.path}"}
        holder = {"conn": None}
        token = WIRE.set(holder)
        with self.tracer.start_as_current_span(f"{request.method} {url.host}", kind=SpanKind.CLIENT, attributes=attrs,
                                               record_exception=False, set_status_on_exception=False) as span:
            carrier = {}
            propagate.inject(carrier)
            for k, v in carrier.items():
                request.headers[k] = v
            try:
                resp = await super().handle_async_request(request)
            except Exception as e:
                if holder["conn"]:
                    span.set_attribute("agentcbom.connection.id", holder["conn"])
                    span.set_attribute("agentcbom.connection.established", holder["t_est"])
                span.set_attribute("error.type", type(e).__name__)
                span.set_status(Status(StatusCode.ERROR))
                raise
            finally:
                WIRE.reset(token)
            ns = resp.extensions.get("network_stream")
            cid = holder["conn"]
            if ns is not None:
                ca, sa = ns.get_extra_info("client_addr"), ns.get_extra_info("server_addr")
                if ca and sa:
                    cid = f"{ca[0]}:{ca[1]}->{sa[0]}:{sa[1]}"
                    span.set_attributes({"network.local.address": ca[0], "network.local.port": ca[1],
                                         "network.peer.address": sa[0], "network.peer.port": sa[1]})
                so = ns.get_extra_info("ssl_object")
                if so is not None:
                    span.set_attributes({"tls.protocol.name": "tls", "tls.protocol.version": so.version().replace("TLSv", ""),
                                         "tls.cipher": so.cipher()[0], "tls.resumed": bool(so.session_reused),
                                         "tls.established": True, **cert_facts(so)})
                    grp = getattr(so, "group", None)  # CPython >= 3.15 exposes the negotiated group
                    if callable(grp):
                        span.set_attribute("tls.curve", grp())
            if cid:
                span.set_attributes({"agentcbom.connection.id": cid, "agentcbom.connection.reused": cid in self.seen})
                if holder.get("t_est") is not None:
                    span.set_attribute("agentcbom.connection.established", holder["t_est"])
                self.seen.add(cid)
            via = resp.headers.get("via")
            if via:
                span.set_attribute("agentcbom.http.via", via)
            span.set_attribute("http.response.status_code", resp.status_code)
            return resp


# --------------------------------------------- uninstrumented vendor client ----
_legacy_conn, _legacy_lock = None, threading.Lock()


def legacy_call(url, seed, gt_exec, gt_call, persistent=False):
    """Third-party SDK path: stdlib http.client, no spans (optionally keep-alive)."""
    global _legacy_conn
    import http.client
    import urllib.parse
    u = urllib.parse.urlsplit(url)
    body = json.dumps({"seed": seed})
    hdrs = {"Content-Type": "application/json", "X-GT-Exec": gt_exec, "X-GT-Call": gt_call, "Connection": "keep-alive"}
    with _legacy_lock if persistent else contextlib.nullcontext():
        c = _legacy_conn if persistent and _legacy_conn is not None else http.client.HTTPConnection(
            u.hostname, u.port, timeout=10, source_address=(AGENT_IP, 0))
        c.request("POST", u.path, body=body, headers=hdrs)
        out = json.loads(c.getresponse().read() or b"{}")
        if persistent:
            _legacy_conn = c
        else:
            c.close()
    return out


# ------------------------------------------------------------------ agent ----
class AgentRuntime:
    """Shared plumbing: HTTP client, MCP clients, tool executors."""

    def __init__(self, tracing, spans_path, max_conn, keepalive=True, legacy_persistent=False):
        self.tracing, self.legacy_persistent, self.max_conn = tracing, legacy_persistent, max_conn
        self.provider = None
        if tracing in ("agentcbom", "stock"):
            provider = TracerProvider(resource=Resource.create({"service.name": "agentcbom-demo-agent"}))
            self.exporter = JsonlSpanExporter(spans_path)
            provider.add_span_processor(BatchSpanProcessor(self.exporter, max_queue_size=65536, schedule_delay_millis=200))
            trace.set_tracer_provider(provider)
            self.provider = provider
        self.tracer = trace.get_tracer("agentcbom.agent")
        ctx = ssl.create_default_context(cafile=os.path.join(CERTS, "ca.pem"))
        inner = httpx2.AsyncHTTPTransport(verify=ctx, local_address=AGENT_IP, limits=httpx2.Limits(
            max_connections=max_conn, max_keepalive_connections=max_conn if keepalive else 0, keepalive_expiry=60.0))
        pool = getattr(inner, "_pool", None)
        if pool is not None and hasattr(pool, "_network_backend"):
            pool._network_backend = _WireBackend(pool._network_backend)
        transport = InstrumentedTransport(inner, self.tracer) if tracing == "agentcbom" else GTHeaders(inner)
        self.http = httpx2.AsyncClient(transport=transport, timeout=60.0)
        if tracing == "stock":
            from opentelemetry.instrumentation.httpx import HTTPX2ClientInstrumentor
            HTTPX2ClientInstrumentor.instrument_client(self.http)
        self.mcp = {}

    async def __aenter__(self):
        self.stack = contextlib.AsyncExitStack()
        for url in sorted({u for u, _ in MCP_TOOLS.values()}):
            self.mcp[url] = await self.stack.enter_async_context(
                Client(streamable_http_client(url, http_client=self.http), mode="2026-07-28"))
        return self

    async def __aexit__(self, *a):
        await self.stack.aclose()
        await self.http.aclose()
        if self.provider:
            self.provider.shutdown()

    def span(self, name, **attrs):
        return self.tracer.start_as_current_span(name, attributes=attrs)

    async def post_json(self, url, payload, retries=1):
        for attempt in range(retries + 1):
            ATTEMPT.set(attempt)
            try:
                r = await self.http.post(url, json=payload)
                return r
            except httpx2.TransportError:
                if attempt == retries:
                    raise
        return None

    async def mcp_call(self, name, args):
        url, tname = MCP_TOOLS[name]
        if name == "archive":  # resolved at run time from the reference scheme; malformed refs go to the known server
            url = next((v for k, v in DISCOVERY.items() if str(args.get("ref", "")).startswith(k)), url)
        res = await self.mcp[url].call_tool(tname, args)
        for c in res.content or []:
            if getattr(c, "type", None) == "text":
                try:
                    return json.loads(c.text)
                except ValueError:
                    return {"text": c.text}
        return {}

    async def run_tool(self, name, args, seed):
        """Execute one tool call; returns a JSON-able observation."""
        with self.span(f"execute_tool {name}", **{"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": name}):
            if name in MCP_TOOLS:
                a = dict(args)
                a.setdefault("seed", seed)
                if name == "docs":
                    a.setdefault("query", "synthetic question")
                elif name == "ledger":
                    a.setdefault("account", "ACC-001")
                return await self.mcp_call(name, a)
            if name == "legacy_quote":
                return await asyncio.to_thread(legacy_call, DECLARED_REGISTRY[name], seed, EXEC.get(), CALL.get(), self.legacy_persistent)
            if name == "delegate":
                r = await self.post_json(DECLARED_REGISTRY["delegate"], {"skill": args.get("skill", "research"), "input": args.get("task", ""), "seed": seed})
            else:
                r = await self.post_json(DECLARED_REGISTRY[name], {"seed": seed, **{k: v for k, v in args.items() if k != "seed"}})
            r.raise_for_status()
            return r.json()


class StubAgent(AgentRuntime):
    """Synthetic workload: the planner is a seeded stub, NOT a language model."""

    async def infer(self, payload):
        with self.span("chat synthetic-planner", **{"gen_ai.operation.name": "chat", "gen_ai.request.model": "synthetic-planner"}):
            r = await self.post_json(DECLARED_REGISTRY["inference"], payload, retries=0)
            if r.status_code == 503:
                with self.span("fallback", **{"agentcbom.route.fallback": True}):
                    r = await self.post_json(RUNTIME_ENDPOINTS["inference_fallback"], payload, retries=0)
            r.raise_for_status()
            return r.json()

    async def run(self, exec_id, task, seed, log, detached):
        EXEC.set(exec_id)
        counter = {"requests": 0}
        COUNTER.set(counter)
        n, t0 = 0, time.time()
        with self.span("invoke_agent assistant", **{"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": "assistant",
                                                    "agentcbom.execution.id": exec_id}) as root:
            trace_id = f"{root.get_span_context().trace_id:032x}" if root.get_span_context().is_valid else None
            obs, step, resolved, status = [], 0, task, "ok"
            try:
                while step < 6:
                    n += 1
                    CALL.set(f"{exec_id}:{n}")
                    act = await self.infer({"task": task, "seed": seed, "step": step, "observations": obs[-1:]})
                    resolved = act.get("resolved_task", resolved)
                    if act["type"] == "final":
                        break

                    async def one(c, k):
                        CALL.set(f"{exec_id}:{n}.{k}")
                        return await self.run_tool(c["name"], c["args"], seed)
                    waits = []
                    for k, c in enumerate(act["calls"]):
                        if c.get("detached"):
                            detached.append(asyncio.create_task(one(c, k)))  # outlives this step and possibly the execution
                        else:
                            waits.append(one(c, k))
                    obs.extend(await asyncio.gather(*waits))
                    step += 1
            except Exception as e:  # noqa: BLE001
                status = f"error:{type(e).__name__}"
            root.set_attribute("agentcbom.execution.requests", counter["requests"])
        log.write(json.dumps({"exec": exec_id, "task": task, "resolved_task": resolved, "seed": seed, "status": status,
                              "t_start": t0, "t_end": time.time(), "trace_id": trace_id,
                              "requests_counted": counter["requests"]}) + "\n")


async def warmup(agent, ready_file, go_file):
    """Open pooled connections before the sensor starts (pre-existing connections)."""
    async def one(name):
        try:
            await agent.http.post(DECLARED_REGISTRY[name], json={"seed": 0, "task": "search_only", "step": 9})
        except Exception:  # noqa: BLE001
            pass
    for name in ("inference", "search", "geocode", "weather", "translate", "kb"):
        await asyncio.gather(*[one(name) for _ in range(agent.max_conn)])  # fill the pool for this host
    open(ready_file, "w").write("warm")
    while not os.path.exists(go_file):
        await asyncio.sleep(0.1)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--concurrency", type=int, default=1)
    ap.add_argument("--tasks", default="assist", help="comma list cycled over executions")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--tracing", choices=["agentcbom", "stock", "off"], default="agentcbom")
    ap.add_argument("--max-conn", type=int, default=8)
    ap.add_argument("--no-keepalive", action="store_true")
    ap.add_argument("--legacy-persistent", action="store_true")
    ap.add_argument("--warmup", action="store_true", help="open pooled connections, then wait for <run-dir>/go")
    ap.add_argument("--duration-s", type=float, default=0.0, help="stop starting executions after this many seconds")
    ap.add_argument("--pace-ms", type=float, default=0.0, help="pause of each worker between its executions")
    a = ap.parse_args()
    os.makedirs(a.run_dir, exist_ok=True)
    tasks = a.tasks.split(",")
    rnd = random.Random(a.seed)
    log = open(os.path.join(a.run_dir, "executions.jsonl"), "a", buffering=1)
    sem = asyncio.Semaphore(a.concurrency)
    detached = []
    async with StubAgent(a.tracing, os.path.join(a.run_dir, "spans.jsonl"), a.max_conn, not a.no_keepalive, a.legacy_persistent) as agent:
        if a.warmup:
            await warmup(agent, os.path.join(a.run_dir, "warm"), os.path.join(a.run_dir, "go"))

        async def guarded(i):
            async with sem:
                await agent.run(f"e{a.seed:03d}-{i:05d}", tasks[i % len(tasks)], rnd.randint(0, 10**9), log, detached)

        async def paced(w, plan):  # closed-loop worker for timed runs (live-migration experiment)
            for i in plan:
                if time.time() - t0 >= a.duration_s:
                    return
                await agent.run(f"e{a.seed:03d}-{i:05d}", tasks[i % len(tasks)], seeds[i], log, detached)
                await asyncio.sleep(a.pace_ms / 1000)
        t0 = time.time()
        if a.duration_s > 0:
            seeds = [rnd.randint(0, 10**9) for _ in range(a.n)]
            await asyncio.gather(*[paced(w, range(w, a.n, a.concurrency)) for w in range(a.concurrency)])
        else:
            await asyncio.gather(*[guarded(i) for i in range(a.n)])
        if detached:
            await asyncio.gather(*detached, return_exceptions=True)
        done = sum(1 for _ in open(os.path.join(a.run_dir, "executions.jsonl")))
        print(json.dumps({"executions": done, "wall_s": round(time.time() - t0, 3)}))


if __name__ == "__main__":
    asyncio.run(main())
