"""Testbed topology shared by every component.

All services run on loopback addresses so that one host can emulate an agent
host, several service hosts, and a network segment (127.0.2.0/24) that is
reachable only through intermediaries. Host names are mapped in /etc/hosts by
`setup_hosts()` so that TLS clients send SNI, as they would in production.
"""

import os

AGENT_IP = "127.0.0.10"

# name -> ip, port, server-side TLS group policy (None = cleartext), kind.
# The group policy decides the negotiated group of every handshake.
SERVICES = {
    "inference.lab":          dict(ip="127.0.1.1",  port=8443, groups="X25519MLKEM768",   kind="inference"),
    "inference-fallback.lab": dict(ip="127.0.1.2",  port=8443, groups="X25519:secp256r1", kind="inference"),
    "search.lab":             dict(ip="127.0.1.3",  port=8443, groups="X25519MLKEM768",   kind="tool"),
    "geo.lab":                dict(ip="127.0.1.4",  port=8443, groups="X25519MLKEM768",   kind="tool"),
    "weather.lab":            dict(ip="127.0.1.5",  port=8443, groups="X25519:secp256r1", kind="tool"),
    "docs-mcp.lab":           dict(ip="127.0.1.6",  port=8443, groups="X25519MLKEM768",   kind="mcp", backend_port=9606),
    "archive-mcp.lab":        dict(ip="127.0.1.7",  port=8443, groups="MLKEM768",         kind="mcp", backend_port=9607),
    "ledger-mcp.lab":         dict(ip="127.0.1.8",  port=8443, groups="X25519:secp256r1", kind="mcp", backend_port=9608),
    "legacy.lab":             dict(ip="127.0.1.9",  port=8080, groups=None,               kind="tool"),
    "egress.lab":             dict(ip="127.0.1.20", port=8443, groups="X25519MLKEM768",   kind="proxy"),
    # Stress-test only: a TLS-terminating reverse proxy that the agent does NOT know
    # is an intermediary (fronts maps-origin.internal over classical TLS).
    "maps.lab":               dict(ip="127.0.1.21", port=8443, groups="X25519MLKEM768",   kind="proxy"),
    # A delegate agent (agent-to-agent): performs its own downstream tool calls.
    "delegate.lab":           dict(ip="127.0.1.22", port=8443, groups="X25519MLKEM768",   kind="delegate"),
    # Segment reachable only through intermediaries or the delegate.
    "translate.internal":     dict(ip="127.0.2.1",  port=8443, groups="X25519:secp256r1", kind="tool"),
    "kb.internal":            dict(ip="127.0.2.2",  port=8443, groups="X25519MLKEM768",   kind="tool"),
    "maps-origin.internal":   dict(ip="127.0.2.3",  port=8443, groups="X25519:secp256r1", kind="tool"),
    "edge2.internal":         dict(ip="127.0.2.10", port=8443, groups="X25519MLKEM768",   kind="proxy"),
}

# Routes of each TLS-terminating intermediary: path prefix -> upstream host.
PROXY_ROUTES = {
    "egress.lab": {"/translate": "translate.internal", "/kb": "kb.internal",
                   "/kb2": "edge2.internal", "/translate2": "edge2.internal"},
    "edge2.internal": {"/kb2": "kb.internal", "/translate2": "translate.internal"},
    "maps.lab": {"/geocode2": "maps-origin.internal"},
}
DELEGATE_SKILLS = {"translate": "translate.internal", "research": "kb.internal"}

# Intermediaries the operator has declared to AgentCBOM (the agent's own egress
# path and its delegate). maps.lab is deliberately absent.
DECLARED_INTERMEDIARIES = {"egress.lab": "proxy", "edge2.internal": "proxy", "delegate.lab": "delegate"}

# The static tool registry that ships with the agent (what a static inventory sees).
# The fallback model endpoint, the archive MCP server and everything behind
# intermediaries are reached only at run time.
DECLARED_REGISTRY = {
    "inference": "https://inference.lab:8443/v1/chat",
    "search": "https://search.lab:8443/search",
    "geocode": "https://geo.lab:8443/geocode",
    "weather": "https://weather.lab:8443/forecast",
    "docs": "https://docs-mcp.lab:8443/mcp",
    "ledger": "https://ledger-mcp.lab:8443/mcp",
    "legacy_quote": "http://legacy.lab:8080/quote",
    "translate": "https://egress.lab:8443/translate",
    "kb": "https://egress.lab:8443/kb",
    "kb2": "https://egress.lab:8443/kb2",
    "translate2": "https://egress.lab:8443/translate2",
    "maps": "https://maps.lab:8443/geocode2",
    "delegate": "https://delegate.lab:8443/tasks",
}

# Observation boundary declared by the operator (input to AgentCBOM, recorded in every CBOM).
# origins       : endpoints the operator attests terminate the path (no TLS re-origination)
# intermediaries: endpoints that terminate TLS and export hop evidence (DECLARED_INTERMEDIARIES)
# anything else : outside the boundary, e.g. a third-party API whose internals are unknown
BOUNDARY = {
    "name": "agentcbom-testbed-boundary",
    "version": "1",
    "origins": sorted(["inference.lab", "inference-fallback.lab", "search.lab", "geo.lab", "weather.lab", "docs-mcp.lab",
                       "archive-mcp.lab", "ledger-mcp.lab", "legacy.lab", "translate.internal", "kb.internal",
                       "maps-origin.internal"]),
    "intermediaries": dict(sorted(DECLARED_INTERMEDIARIES.items())),
    "trust_assumptions": [
        "declared origins terminate the communication path and do not re-originate it",
        "declared intermediaries report every upstream connection truthfully, keyed by trace context",
        "the passive sensor observes every connection opened by the agent host after it starts",
        "the agent runtime reports every outbound request it sends",
    ],
    "not_asserted": "end-to-end post-quantum protection beyond the observed segments",
}

# Groups the agent's TLS client offers (OpenSSL 3.5 syntax; '*' = send a key share).
AGENT_CLIENT_GROUPS = "*X25519MLKEM768:*X25519:secp256r1:MLKEM768"
# Groups intermediaries and the delegate offer upstream.
PROXY_CLIENT_GROUPS = "X25519MLKEM768:X25519:secp256r1"


# Optional placement in network namespaces (testbed/netns.py): same names, routable addresses.
if os.environ.get("AGENTCBOM_NET") == "netns":
    AGENT_IP = "10.10.0.10"
    for _v in SERVICES.values():
        _v["ip"] = _v["ip"].replace("127.0.1.", "10.20.1.").replace("127.0.2.", "10.20.2.")


def setup_hosts(path="/etc/hosts"):
    """Write this testbed's names, replacing earlier entries for the same names."""
    names = set(SERVICES) | {"agent.lab"}
    with open(path) as f:
        keep = [l for l in f.read().splitlines()
                if l.strip() != "# agentcbom testbed" and not (len(l.split()) >= 2 and l.split()[1] in names)]
    lines = [f"{v['ip']} {name}" for name, v in SERVICES.items()] + [f"{AGENT_IP} agent.lab"]
    with open(path, "w") as f:
        f.write("\n".join(keep).rstrip("\n") + "\n# agentcbom testbed\n" + "\n".join(lines) + "\n")


if __name__ == "__main__":
    setup_hosts()
    print("hosts configured")
