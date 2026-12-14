"""Run the synthetic experiments end to end and store raw runs plus metrics.

  exp1   attribution and exposure on the nominal workload (pooled / fresh
         connections x concurrency), opaque proxy, CPython 3.15 agent (enables the
         TLS-enriched tracing baseline B4b), stock OpenTelemetry tracing (B4a)
  stress security-semantics stress tests (failures and retries, connections that
         predate observation, persistent uninstrumented client, undeclared
         intermediaries with and without Via, multi-hop proxies, delegation,
         detached asynchronous tool calls, ephemeral-port reuse)
  exp3   overhead (tracing off / AgentCBOM spans / + sensor / stock tracing)

Usage: python experiments/run_experiments.py [--reps 5] [--n 300] [--only exp1,stress,exp3]
Resumable: a run whose metrics.json exists is skipped.
"""
import argparse
import json
import os
import platform
import shutil
import statistics
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "agentcbom"))
sys.path.insert(0, os.path.join(ROOT, "testbed"))
from testbed import PY314, PY315, Testbed, run_agent  # noqa: E402
from evaluate import evaluate  # noqa: E402
from cbom import execution_cbom, validate  # noqa: E402
from correlate import load_jsonl  # noqa: E402

RES = os.path.join(ROOT, "results")
PORTS = "/proc/sys/net/ipv4/ip_local_port_range"
STRESS_MIX = "assist,maps,multihop,multihop_c,delegate_r,delegate_t,async_kb"


def fsize(p):
    return os.path.getsize(p) if os.path.exists(p) else 0


def cbom_costs(executions, declared, serial, boundary=None):
    t_emit, sizes, t_val, invalid = [], [], [], 0
    for i, ex in enumerate(executions):
        a = time.perf_counter()
        s = json.dumps(execution_cbom(ex, declared, baseline_serial=serial, boundary=boundary), separators=(",", ":"))
        t_emit.append(time.perf_counter() - a)
        sizes.append(len(s))
        if i < 50:  # strict schema validation is slow; validate the first 50 per run
            a = time.perf_counter()
            invalid += validate(json.loads(s)) is not None
            t_val.append(time.perf_counter() - a)
    return {"emit_ms_mean": 1000 * statistics.mean(t_emit) if t_emit else None,
            "validate_ms_mean": 1000 * statistics.mean(t_val) if t_val else None,
            "bytes_mean": statistics.mean(sizes) if sizes else None,
            "bytes_p95": sorted(sizes)[int(0.95 * (len(sizes) - 1))] if sizes else None,
            "schema_invalid": invalid, "validated": len(t_val)}


def latency_stats(run_dir):
    ex = load_jsonl(os.path.join(run_dir, "executions.jsonl"))
    lat = sorted((e["t_end"] - e["t_start"]) * 1000 for e in ex)
    if not lat:
        return None
    return {"n": len(lat), "mean_ms": statistics.mean(lat), "p50_ms": lat[len(lat) // 2], "p95_ms": lat[int(0.95 * (len(lat) - 1))],
            "errors": sum(1 for e in ex if e.get("status") != "ok")}


def plan_runs(only):
    P = []
    a = lambda **kw: kw  # noqa: E731
    if "exp1" in only:
        for keep in (True, False):
            for c in (1, 4, 16):
                P.append(a(name=f"exp1-{'pooled' if keep else 'fresh'}-c{c}", c=c, keepalive=keep))
        P.append(a(name="exp1-opaqueproxy-pooled-c4", c=4, tb=dict(proxy_evidence=False, delegate_evidence=False)))
        P.append(a(name="exp1-agent315-pooled-c4", c=4, py=PY315))
        P.append(a(name="exp1-stocktracing-pooled-c4", c=4, tracing="stock", stock=True))
    if "stress" in only:
        P.append(a(name="stress-failures-retries", c=8, tb=dict(fault_p=0.1)))
        P.append(a(name="stress-preexisting-conns-agent314", c=8, warmup=True, max_conn=48))
        P.append(a(name="stress-preexisting-conns-agent315", c=8, warmup=True, max_conn=48, py=PY315))
        P.append(a(name="stress-legacy-persistent", c=8, tasks="accounting,research,travel", legacy_persistent=True))
        P.append(a(name="stress-intermediaries-via", c=8, tasks=STRESS_MIX))
        P.append(a(name="stress-intermediaries-stealth", c=8, tasks=STRESS_MIX, tb=dict(via=False)))
        P.append(a(name="stress-intermediaries-stealth-agent315", c=8, tasks=STRESS_MIX, tb=dict(via=False), py=PY315))
        P.append(a(name="stress-rolling-upgrade", c=8, tb=dict(mixed=("search.lab", "weather.lab", "geo.lab"))))
        P.append(a(name="stress-portreuse-fresh-c16", c=16, keepalive=False, n=600, ports="40000 40499",
                    tasks="research,travel,translate,kb,parallel", env={"AGENT_BIND_NO_PORT": "1"}))
    if "netns" in only:  # run inside agentns with AGENTCBOM_NET=netns (see testbed/netns.py)
        P.append(a(name="netns-pooled-c4", c=4, reps=3))
        P.append(a(name="netns-fresh-c4", c=4, keepalive=False, reps=3))
        P.append(a(name="netns-stressmix-c8", c=8, tasks=STRESS_MIX, reps=3))
    if "exp3" in only:
        for c in (1, 8):
            for tracing, sensor in (("off", False), ("agentcbom", False), ("agentcbom", True), ("stock", False)):
                P.append(a(name=f"exp3-{tracing}-sensor{'on' if sensor else 'off'}-c{c}", c=c, tracing=tracing,
                           tb=dict(sensor=sensor), evaluate_it=False))
    return P


def one_run(p, seed, n, static_inv):
    rd = os.path.join(RES, "runs", f"{p['name']}-s{seed}")
    shutil.rmtree(rd, ignore_errors=True)
    os.makedirs(rd)
    tbkw = dict(p.get("tb", {}))
    tb = Testbed(rd, **tbkw)
    old_ports = None
    if p.get("ports"):
        old_ports = open(PORTS).read().strip()
        open(PORTS, "w").write(p["ports"])
    try:
        tb.start(sensor_now=not p.get("warmup"))
        try:
            out = json.loads(run_agent(rd, p.get("n", n), p["c"], p.get("tasks", "assist"), seed, tracing=p.get("tracing", "agentcbom"),
                                       keepalive=p.get("keepalive", True), py=p.get("py", PY314), max_conn=p.get("max_conn", 8),
                                       legacy_persistent=p.get("legacy_persistent", False), warmup=p.get("warmup", False), testbed=tb, env=p.get("env")))
        finally:
            tb.stop()
    finally:
        if old_ports:
            open(PORTS, "w").write(old_ports)
    m = {"name": p["name"], "seed": seed, "n": p.get("n", n), "concurrency": p["c"], "config": {k: v for k, v in p.items() if k != "name"},
         "netns": os.environ.get("AGENTCBOM_NET") == "netns",
         "wall_s": out["wall_s"], "latency": latency_stats(rd), "sensor_cpu_s": tb.sensor_cpu_s,
         "telemetry_bytes": {"spans": fsize(os.path.join(rd, "spans.jsonl")), "sensor": fsize(os.path.join(rd, "sensor", "handshakes.jsonl")),
                             "evidence": sum(fsize(os.path.join(rd, "evidence", f)) for f in os.listdir(os.path.join(rd, "evidence")))
                             if os.path.isdir(os.path.join(rd, "evidence")) else 0}}
    m["config"]["py"] = os.path.basename(os.path.dirname(os.path.dirname(p.get("py", PY314))))
    if p.get("evaluate_it", True):
        t0 = time.perf_counter()
        r, ex_by = evaluate(rd, static_inv, stock=p.get("stock", False))
        m["eval_s"] = time.perf_counter() - t0
        m["eval"] = r
        if "AgentCBOM" in ex_by:
            t0 = time.perf_counter()
            from evaluate import RunData  # noqa: E402
            from baselines import correlator_method  # noqa: E402
            from topology import BOUNDARY, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY  # noqa: E402
            from evaluate import RESOLVE  # noqa: E402
            ex, _ = correlator_method("AgentCBOM", RunData.load(rd), DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE,
                                      boundary=BOUNDARY)
            m["correlate_ms_per_exec"] = 1000 * (time.perf_counter() - t0) / max(len(ex), 1)
            m["cbom"] = cbom_costs(ex, set(static_inv["declared_services"]), static_inv["cbom_serial"], BOUNDARY)
        if p.get("ports"):
            hs = [r for r in load_jsonl(os.path.join(rd, "sensor", "handshakes.jsonl")) if r.get("ev") == "hs"]
            seen, reused = set(), 0
            for r in hs:
                reused += r["conn"] in seen
                seen.add(r["conn"])
            m["port_reuse"] = {"handshakes": len(hs), "reused_4tuples": reused}
    json.dump(m, open(os.path.join(rd, "metrics.json"), "w"), indent=1)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--only", default="exp1,stress,exp3")
    a = ap.parse_args()
    only = set(a.only.split(","))
    static_inv = json.load(open(os.path.join(RES, "static", "static_inventory.json")))
    os.makedirs(RES, exist_ok=True)
    env = {"python_agent": "CPython 3.14.6 / OpenSSL 3.5.7 (and 3.15.2 / OpenSSL 3.5.9 where noted)",
           "python_servers": "CPython 3.15.2 / OpenSSL 3.5.9", "platform": platform.platform(), "cpus": os.cpu_count(),
           "started": time.strftime("%Y-%m-%dT%H:%M:%S")}
    json.dump(env, open(os.path.join(RES, "environment.json"), "w"), indent=1)
    log = open(os.path.join(RES, "progress.log"), "a", buffering=1)
    for p in plan_runs(only):
        for seed in range(1, p.get("reps", a.reps) + 1):
            if os.path.exists(os.path.join(RES, "runs", f"{p['name']}-s{seed}", "metrics.json")):
                continue
            t0 = time.time()
            try:
                m = one_run(p, seed, a.n, static_inv)
                lat = m["latency"]["mean_ms"] if m["latency"] else -1
                log.write(f"{time.strftime('%H:%M:%S')} {p['name']} s{seed} ok {time.time()-t0:.1f}s lat={lat:.1f}ms\n")
            except Exception as e:  # noqa: BLE001
                log.write(f"{time.strftime('%H:%M:%S')} {p['name']} s{seed} FAILED {e!r}\n")
    log.write("DONE\n")


if __name__ == "__main__":
    main()
