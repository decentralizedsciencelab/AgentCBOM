"""Research sub-agent: a LangChain agent served at delegate.lab (agent-to-agent delegation over TLS).

Replaces `svc.py delegate` in the real-framework-agent experiment. For every delegated task it runs its own
LangChain agent loop with the same locally hosted model (reached through the testbed's model gateways, with
fallback) and its own tools (knowledge base at kb.internal, translation at translate.internal). Which of these
it contacts, and how often, is decided by the model.

Like the testbed's delegate it terminates TLS, re-originates its own connections, forwards W3C trace context
with a span ID of its own, writes ground-truth records from its TLS stack (gt/delegate.lab.jsonl) and, if
EVIDENCE=1, exports one hop-evidence record per upstream request (evidence/delegate.lab.jsonl).
Run with CPython >= 3.15.
"""
import asyncio
import contextvars
import json
import os
import secrets
import ssl
import sys
import time
from typing import Literal

from langchain.agents import create_agent
from langchain_core.tools import tool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "agent"))
from lc_common import GatewayChat, tool_turns  # noqa: E402
from svc import (RUN_DIR, JsonlLog, build_response, client_ctx, conn_id, parse_tp, read_request, read_response, server_ctx,  # noqa: E402
                 tls_facts)
from topology import PROXY_CLIENT_GROUPS, SERVICES  # noqa: E402

HOST = sys.argv[1] if len(sys.argv) > 1 else "delegate.lab"
INBOUND = contextvars.ContextVar("inbound", default=None)   # per delegated task: trace context, ground-truth ids, counters

SYSTEM = ("You are a research sub-agent. You have two tools: kb_lookup searches the internal knowledge base, "
          "translate_text translates text. Use the tools to do what the task asks, then reply with the result in one or two sentences.")


class Upstream:
    """Pooled HTTP/1.1 client over TLS that records the facts of the connection each request used."""

    def __init__(self, gt, ev):
        self.gt, self.ev = gt, ev
        self.ctx = client_ctx(PROXY_CLIENT_GROUPS)
        self.pool, self.lock = {}, asyncio.Lock()

    async def _get(self, uhost):
        async with self.lock:
            idle = self.pool.setdefault(uhost, [])
            if idle:
                return idle.pop()
        u = SERVICES[uhost]
        t_est = time.time()
        r, w = await asyncio.open_connection(u["ip"], u["port"], ssl=self.ctx, server_hostname=uhost)
        facts = dict(tls_facts(w.get_extra_info("ssl_object")), t_est=t_est)
        sn, pn = w.get_extra_info("sockname"), w.get_extra_info("peername")
        upconn = f"{sn[0]}:{sn[1]}->{pn[0]}:{pn[1]}"
        self.gt.write({"ev": "upconn", "host": HOST, "upstream": uhost, "upconn": upconn, "t": time.time(), **facts})
        return (r, w, facts, upconn)

    async def post(self, uhost, path, payload):
        inb = INBOUND.get()
        inb["n"] += 1
        my_span = secrets.token_hex(8)
        body = json.dumps(payload).encode()
        head = [f"POST {path} HTTP/1.1", f"Host: {uhost}", f"Content-Length: {len(body)}", "Content-Type: application/json",
                f"x-gt-exec: {inb['gt_exec']}", f"x-gt-call: {inb['gt_call']}/s{inb['n']}", f"x-gt-via: {HOST}"]
        if inb["trace_id"]:
            head.append(f"traceparent: 00-{inb['trace_id']}-{my_span}-01")
        raw = ("\r\n".join(head) + "\r\n\r\n").encode() + body
        for attempt in (0, 1):   # a pooled upstream connection may have been closed by the peer
            item = await self._get(uhost)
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
            uw.close()
        else:
            async with self.lock:
                self.pool.setdefault(uhost, []).append(item)
        now = time.time()
        inb["upstreams"].append(uhost)
        if self.ev is not None:
            self.ev.write({"trace_id": inb["trace_id"], "parent_span_id": inb["parent_id"], "span_id": my_span, "hop_host": HOST,
                           "observed_at": now, "upstream_host": uhost, "upstream_conn": upconn,
                           "upstream_conn_established": ufacts.get("t_est"), "tls_version": ufacts.get("version"),
                           "cipher": ufacts.get("cipher"), "group": ufacts.get("group"), "resumed": ufacts.get("resumed"),
                           "source": "delegate-tls-stack"})
        return status, json.loads(ubody or b"{}")


def build_agent(up):
    async def send(payload):
        inb = INBOUND.get()
        payload = {**payload, "seed": (inb["seed"] + inb["n"]) % (2**31 - 1)}
        status, out = await up.post("inference.lab", "/v1/chat/completions", payload)
        if status == 503:
            inb["fallbacks"] += 1
            status, out = await up.post("inference-fallback.lab", "/v1/chat/completions", payload)
        if status != 200:
            raise RuntimeError(f"model endpoint status {status}")
        return out["choices"][0]["message"], out.get("usage", {})

    @tool
    async def kb_lookup(query: str) -> str:
        """Search the internal knowledge base; returns an article id and summary."""
        _, out = await up.post("kb.internal", "/research", {"seed": INBOUND.get()["seed"] % 100000, "query": query})
        return json.dumps(out)

    @tool
    async def translate_text(text: str, target_language: str) -> str:
        """Translate text into the target language."""
        _, out = await up.post("translate.internal", "/translate", {"seed": INBOUND.get()["seed"] % 100000, "text": text,
                                                                    "target": target_language})
        return json.dumps(out)

    return create_agent(GatewayChat(send=send, temperature=float(os.environ.get("SUB_TEMPERATURE", "0.7"))),
                        [kb_lookup, translate_text], system_prompt=SYSTEM)


async def main():
    svc = SERVICES[HOST]
    gt = JsonlLog(os.path.join(RUN_DIR, "gt", f"{HOST}.jsonl"))
    ev = JsonlLog(os.path.join(RUN_DIR, "evidence", f"{HOST}.jsonl")) if os.environ.get("EVIDENCE", "1") == "1" else None
    up = Upstream(gt, ev)
    graph = build_agent(up)

    async def handle(reader, writer):
        cid = conn_id(writer)
        gt.write({"ev": "conn", "host": HOST, "conn": cid, "t": time.time(), **tls_facts(writer.get_extra_info("ssl_object"))})
        try:
            while True:
                try:
                    method, path, headers, body = await read_request(reader)
                except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
                    break
                req = json.loads(body or b"{}")
                trace_id, parent_id = parse_tp(headers.get("traceparent"))
                inb = {"trace_id": trace_id, "parent_id": parent_id, "gt_exec": headers.get("x-gt-exec"),
                       "gt_call": headers.get("x-gt-call"), "seed": int(req.get("seed", 0)), "n": 0, "fallbacks": 0, "upstreams": []}
                INBOUND.set(inb)
                skill = req.get("skill", "research")
                task = f"[{skill}] {req.get('input', '')}"
                status, out = 200, {}
                try:
                    res = await graph.ainvoke({"messages": [{"role": "user", "content": task}]}, config={"recursion_limit": 9})
                    out = {"answer": str(res["messages"][-1].content)[:400], "sub_turns": tool_turns(res["messages"]),
                           "sub_fallbacks": inb["fallbacks"]}
                except Exception as e:  # noqa: BLE001
                    status, out = 502, {"error": type(e).__name__, "sub_turns": None}
                gt.write({"ev": "req", "host": HOST, "conn": cid, "t": time.time(), "path": path, "status": status,
                          "gt_exec": inb["gt_exec"], "gt_call": inb["gt_call"], "via": headers.get("x-gt-via"),
                          "upstreams": inb["upstreams"], "sub_turns": out.get("sub_turns")})
                writer.write(build_response(status, json.dumps(out).encode()))
                await writer.drain()
        finally:
            gt.write({"ev": "close", "host": HOST, "conn": cid, "t": time.time()})
            writer.close()

    srv = await asyncio.start_server(handle, svc["ip"], svc["port"], ssl=server_ctx(HOST), backlog=512)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
