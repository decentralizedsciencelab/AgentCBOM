"""Ground truth for the public endpoints of the real-framework-agent experiment.

A public server keeps no log we can read, so its ground truth is assembled from three records that the
correlator never reads and that share no code with agentcbom/:

  pubgt/relay.jsonl       connection instances: the layer-4 relay's accept and close time per 4-tuple
  pubgt/public.pcap       the wire: tcpdump capture of the relayed streams; the ServerHello of every
                          connection is dissected by tshark (a third-party dissector), which yields the
                          selected key-share group. Neither the sensor nor SSLSocket.group() is involved.
  pubgt/requests.jsonl    which execution sent a request on which connection: written by the ground-truth tap
                          at the agent's egress (agent/langchain_agent.py, PublicEdge), which removes the
                          X-GT-* headers there instead of letting them reach a third party.

The third record is client-side: unlike the testbed servers' logs it is produced inside the agent process
(below the instrumentation, from the socket the response arrived on). Execution-to-connection attribution on
public endpoints is therefore checked against a weaker oracle than on testbed endpoints; the negotiated
group and the connection instances are independent. The report keeps the two apart.

Output: gt/<public host>.jsonl in the schema experiments/oracle.py reads (ev = conn | close | req).

Usage: python experiments/realagent_public_gt.py <run_dir>
"""
import json
import os
import subprocess
import sys
from collections import defaultdict

FIELDS = ["frame.time_epoch", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tls.handshake.extensions.supported_version",
          "tls.handshake.extensions_key_share_group", "tls.handshake.ciphersuite", "tls.handshake.version"]


def _jsonl(p):
    return [json.loads(l) for l in open(p) if l.strip()] if os.path.exists(p) else []


def server_hellos(pcap):
    """[(t, conn, group_hex or None, tls13)] for every ServerHello (incl. HelloRetryRequest) in the capture."""
    cmd = ["tshark", "-r", pcap, "-Y", "tls.handshake.type == 2", "-T", "fields", "-E", "separator=|"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        t, src, sp, dst, dp, sv, grp, _suite, _ver = (line.split("|") + [""] * 9)[:9]
        if not grp:
            group = None
        else:
            g = grp.split(",")[-1]
            group = f"0x{int(g, 0):04x}"
        rows.append((float(t), f"{dst}:{dp}->{src}:{sp}", group, "0x0304" in sv.lower() or "772" in sv))
    return rows


def build(run_dir):
    pub = os.path.join(run_dir, "pubgt")
    relay = _jsonl(os.path.join(pub, "relay.jsonl"))
    reqs = _jsonl(os.path.join(pub, "requests.jsonl"))
    hellos = defaultdict(list)
    for t, conn, group, tls13 in server_hellos(os.path.join(pub, "public.pcap")):
        hellos[conn].append((t, group, tls13))
    closes = defaultdict(list)
    for r in relay:
        if r["ev"] == "close":
            closes[r["conn"]].append(r["t"])
    out = defaultdict(list)
    stats = {"connections": 0, "connections_with_server_hello": 0, "requests": 0, "requests_without_connection": 0,
             "groups": defaultdict(int)}
    for r in relay:
        if r["ev"] == "conn":
            t_close = min((t for t in closes[r["conn"]] if t >= r["t"]), default=float("inf"))
            hs = [h for h in hellos.get(r["conn"], []) if r["t"] - 0.05 <= h[0] <= t_close + 0.05]
            group = hs[-1][1] if hs else None   # the last ServerHello is the real one after a HelloRetryRequest
            stats["connections"] += 1
            stats["connections_with_server_hello"] += bool(hs)
            stats["groups"][f"{r['host']}|{group}"] += 1
            out[r["host"]].append({"ev": "conn", "host": r["host"], "conn": r["conn"], "t": r["t"], "tls": True,
                                   "group": group, "resumed": False, "hrr": len(hs) > 1,
                                   "source": "relay accept time + tshark ServerHello key_share"})
        elif r["ev"] == "close":
            out[r["host"]].append(r)
    for r in reqs:
        if r.get("ev") != "req":
            continue
        stats["requests"] += 1
        if not r.get("conn"):
            stats["requests_without_connection"] += 1
            continue
        out[r["host"]].append({k: r[k] for k in ("ev", "host", "conn", "t", "gt_exec", "gt_call", "status") if k in r})
    os.makedirs(os.path.join(run_dir, "gt"), exist_ok=True)
    for host, recs in out.items():
        with open(os.path.join(run_dir, "gt", f"{host}.jsonl"), "w") as f:
            for rec in sorted(recs, key=lambda x: x["t"]):
                f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    stats["groups"] = dict(stats["groups"])
    # privacy check on what left the machine: header names the tap saw going to public hosts
    names = sorted({h for r in reqs for h in r.get("sent_headers", [])})
    stats["header_names_sent_to_public_hosts"] = names
    stats["user_agents_sent"] = sorted({r.get("user_agent") for r in reqs if r.get("user_agent")})
    json.dump(stats, open(os.path.join(pub, "public_gt_stats.json"), "w"), indent=1)
    return stats


if __name__ == "__main__":
    print(json.dumps(build(sys.argv[1]), indent=1))
