"""Remote MCP servers built with the official MCP Python SDK (Streamable HTTP).

Each server listens in plaintext on 127.0.0.1:<backend_port> and is reachable
only through its TLS sidecar (svc.py sidecar <host>). A small ASGI wrapper
writes ground-truth request records keyed by the sidecar->backend TCP port, so
the evaluation oracle can join requests to the sidecar's TLS facts.
"""
import json
import os
import random
import sys
import time

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

sys.path.insert(0, os.path.dirname(__file__))
from topology import SERVICES  # noqa: E402

RUN_DIR = os.environ.get("RUN_DIR", "/tmp/agentcbom-run")
host = sys.argv[1]
svc = SERVICES[host]

server = MCPServer(name=host.split(".")[0], version="1.0.0")

if host == "docs-mcp.lab":
    @server.tool(description="Look up internal documentation for a query.")
    def lookup(query: str, seed: int = 0) -> dict:
        rnd = random.Random(f"docs|{seed}")
        out = {"summary": f"synthetic summary for {query[:24]}"}
        # Policy and procedure documents always point to an archived record; other queries do so half the time.
        if rnd.random() < 0.5 or any(k in query.lower() for k in ("policy", "procedure", "retention", "backup")):
            out["see_also"] = f"archive://record/{rnd.randint(1, 9999)}"
        return out
elif host == "archive-mcp.lab":
    @server.tool(description="Fetch an archived record by reference.")
    def fetch(ref: str, seed: int = 0) -> dict:
        return {"record": ref, "status": "archived"}
elif host == "ledger-mcp.lab":
    @server.tool(description="Return the synthetic balance of an account.")
    def balance(account: str, seed: int = 0) -> dict:
        rnd = random.Random(f"ledger|{seed}")
        return {"account": account, "balance": round(rnd.uniform(0, 1e5), 2)}

app = server.streamable_http_app(
    json_response=True, stateless_http=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)

os.makedirs(os.path.join(RUN_DIR, "gt"), exist_ok=True)
gt = open(os.path.join(RUN_DIR, "gt", f"{host}.app.jsonl"), "a", buffering=1)


async def gt_app(scope, receive, send):
    if scope["type"] == "http":
        h = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        gt.write(json.dumps({"ev": "req", "host": host, "t": time.time(), "backend_peer_port": scope["client"][1],
                             "gt_exec": h.get("x-gt-exec"), "gt_call": h.get("x-gt-call"),
                             "mcp_method": h.get("mcp-method"), "mcp_name": h.get("mcp-name")}) + "\n")
    await app(scope, receive, send)


if __name__ == "__main__":
    uvicorn.run(gt_app, host="127.0.0.1", port=svc["backend_port"], log_level="warning", lifespan="on")
