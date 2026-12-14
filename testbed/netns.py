"""Place the testbed in two network namespaces joined by a user-space delay line.

    agentns: agent, sensor, experiment driver   (10.10.0.10 on tunA)
    svcns  : every service, proxy and MCP server (10.20.1.x / 10.20.2.x on tunS)

The kernel on the authors' host has no netem qdisc, so latency is added by this
process: it owns one TUN device in each namespace and forwards raw IP packets
between them after a delay drawn from N(delay, jitter), dropping a share of them.
Packets keep their addresses and ports (pure layer-3 forwarding), so the agent's
4-tuples are the servers' 4-tuples, the sensor sees real MTU-sized segments with
reordering and retransmissions, and the oracle is unchanged.

Usage (root):  .venvnet/bin/python testbed/netns.py up --delay-ms 15 --jitter-ms 5 --loss 0.002
               .venvnet/bin/python testbed/netns.py down
Requires pyroute2 (kept in a separate environment so the agent's SBOM is unchanged).
"""
import argparse
import asyncio
import fcntl
import os
import random
import signal
import struct
import sys
import time

from pyroute2 import NetNS, netns

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000
PIDFILE = "/run/agentcbom-delayline.pid"
AGENT_NET, SVC_NET = "agentns", "svcns"


def open_tun_in(ns, name):
    """Create TUN device `name` inside namespace `ns`; return its fd (usable from any namespace)."""
    here = os.open("/proc/self/ns/net", os.O_RDONLY)
    target = os.open(f"/var/run/netns/{ns}", os.O_RDONLY)
    os.setns(target, os.CLONE_NEWNET)
    try:
        fd = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI))
    finally:
        os.setns(here, os.CLONE_NEWNET)
        os.close(here)
        os.close(target)
    os.set_blocking(fd, False)
    return fd


def configure(ns, ifname, addrs, route_dst):
    with NetNS(ns) as ipr:
        lo = ipr.link_lookup(ifname="lo")[0]
        ipr.link("set", index=lo, state="up")
        idx = ipr.link_lookup(ifname=ifname)[0]
        ipr.link("set", index=idx, state="up")
        for a in addrs:
            ipr.addr("add", index=idx, address=a, prefixlen=32)
        dst, plen = route_dst.split("/")
        ipr.route("add", dst=dst, dst_len=int(plen), oif=idx)


def service_addrs():
    sys.path.insert(0, os.path.dirname(__file__))
    os.environ["AGENTCBOM_NET"] = "netns"
    import topology
    return sorted({v["ip"] for v in topology.SERVICES.values()}), topology.AGENT_IP


async def forward(fa, fs, delay, jitter, loss, stats):
    loop = asyncio.get_running_loop()
    rnd = random.Random(7)

    def pump(src, dst, key):
        while True:
            try:
                pkt = os.read(src, 65535)
            except BlockingIOError:
                return
            stats[key] += 1
            if rnd.random() < loss:
                stats["dropped"] += 1
                continue
            d = max(0.0, rnd.gauss(delay, jitter))
            loop.call_later(d, os.write, dst, pkt)
    loop.add_reader(fa, pump, fa, fs, "a2s")
    loop.add_reader(fs, pump, fs, fa, "s2a")
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()


def up(a):
    for ns in (AGENT_NET, SVC_NET):
        if ns not in netns.listnetns():
            netns.create(ns)
    fa, fs = open_tun_in(AGENT_NET, "tunA"), open_tun_in(SVC_NET, "tunS")
    svc, agent = service_addrs()
    configure(AGENT_NET, "tunA", [agent], "10.20.0.0/16")
    configure(SVC_NET, "tunS", svc, "10.10.0.0/16")
    if os.fork():  # parent returns once the child is forwarding
        time.sleep(0.5)
        print(f"netns up: {AGENT_NET} {agent} <-> {SVC_NET} ({len(svc)} addresses), "
              f"one-way delay {a.delay_ms}±{a.jitter_ms} ms, loss {a.loss}")
        return
    os.setsid()
    open(PIDFILE, "w").write(str(os.getpid()))
    stats = {"a2s": 0, "s2a": 0, "dropped": 0}
    try:
        asyncio.run(forward(fa, fs, a.delay_ms / 1000, a.jitter_ms / 1000, a.loss, stats))
    finally:
        with open("/run/agentcbom-delayline.stats", "w") as f:
            f.write(repr(stats))
    os._exit(0)


def down(_a):
    try:
        os.kill(int(open(PIDFILE).read()), signal.SIGTERM)
        time.sleep(0.5)
    except (OSError, ValueError):
        pass
    for ns in (AGENT_NET, SVC_NET):
        if ns in netns.listnetns():
            netns.remove(ns)
    print("netns down")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["up", "down"])
    ap.add_argument("--delay-ms", type=float, default=15.0)
    ap.add_argument("--jitter-ms", type=float, default=5.0)
    ap.add_argument("--loss", type=float, default=0.002)
    a = ap.parse_args()
    up(a) if a.cmd == "up" else down(a)
