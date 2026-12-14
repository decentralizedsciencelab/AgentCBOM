"""Live PQC migration experiment: configured readiness vs. negotiated protection during an upgrade.

Four phases per trial, times relative to the agent's first completed execution:
  P1 classical baseline   0 .. T_UP s      weather.lab and translate.internal negotiate classical X25519
  P2 live upgrade         at T_UP          SIGUSR1: NEW handshakes on both servers use hybrid X25519MLKEM768;
                                           established connections are left untouched
  P3 transitional         T_UP .. T_DRAIN  classical and hybrid connections coexist
  P4 drain/verification   at T_DRAIN       SIGHUP (variant 'drain' only): connections accepted under the old
                                           policy get `Connection: close` on their next response
  end                     T_END            the agent stops starting executions
Variant 'nodrain' sends no SIGHUP and measures how long residual exposure lasts under the pool policies alone.

Workload: synthetic planner (no language model), tasks travel (geocode -> weather), translate (egress proxy ->
translate.internal), research, kb; 4 closed-loop workers with 200 ms think time; agent on CPython 3.15.2 so that
TLS-enriched tracing (B4b) can be compared; primary-model faults disabled so that the only classical endpoints are
the two being upgraded. Pool policies: agent httpx pool, at most 8 connections in total, keep-alive expiry 60 s
(idle connections are also closed when the pool needs room for another host); egress proxy: one unbounded
upstream pool per host without expiry. An endpoint scanner (testbed/scan.py) probes both servers every second.

Usage: python experiments/run_migration.py [--trials 5] [--variants drain,nodrain]
Resumable: a trial whose metrics.json exists is skipped.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path[:0] = [os.path.dirname(__file__), os.path.join(ROOT, "agentcbom"), os.path.join(ROOT, "testbed")]
from evaluate import evaluate  # noqa: E402
from testbed import PY315, Testbed, agent_env  # noqa: E402

RES = os.environ.get("MIG_OUT", os.path.join(ROOT, "results", "migration"))
UPGRADED = ("weather.lab", "translate.internal")
T_UP, T_DRAIN, T_END = (float(x) for x in os.environ.get("MIG_TIMES", "15,30,45").split(","))
TASKS, C, PACE_MS, MAX_CONN = "travel,translate,research,kb", 4, 200, 8


def trial(variant, seed):
    rd = os.path.join(RES, f"{variant}-s{seed}")
    if os.path.exists(os.path.join(rd, "metrics.json")):
        print("skip", rd)
        return
    os.makedirs(rd, exist_ok=True)
    tb = Testbed(rd, fail_p=0.0, upgradeable=UPGRADED)
    tb.start()
    sched = {"variant": variant, "seed": seed, "t_up_s": T_UP, "t_drain_s": T_DRAIN if variant == "drain" else None,
             "t_end_s": T_END, "tasks": TASKS, "concurrency": C, "pace_ms": PACE_MS, "max_conn": MAX_CONN,
             "agent": "CPython 3.15.2", "upgraded": list(UPGRADED), "events": []}
    scan = subprocess.Popen([PY315, os.path.join(ROOT, "testbed", "scan.py"), os.path.join(rd, "scan.jsonl"), "1.0",
                             str(T_END + 25), *UPGRADED], cwd=ROOT)
    args = [PY315, os.path.join(ROOT, "agent", "agent.py"), "--run-dir", rd, "--n", "100000", "--concurrency", str(C),
            "--tasks", TASKS, "--seed", str(seed), "--tracing", "agentcbom", "--max-conn", str(MAX_CONN),
            "--duration-s", str(T_END), "--pace-ms", str(PACE_MS)]
    agent = subprocess.Popen(args, env=agent_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT)
    log = os.path.join(rd, "executions.jsonl")
    t_wait = time.time()
    while not (os.path.exists(log) and os.path.getsize(log) > 0):
        if agent.poll() is not None or time.time() - t_wait > 60:
            raise RuntimeError("agent did not start: " + agent.stderr.read()[-2000:])
        time.sleep(0.05)
    t0 = json.loads(open(log).readline())["t_start"]
    sched["t0"] = t0

    def at(t, what, sig):
        while time.time() < t0 + t:
            time.sleep(0.01)
        for h in UPGRADED:
            tb.signal(h, sig)
        sched["events"].append({"what": what, "t": time.time()})
    at(T_UP, "upgrade", signal.SIGUSR1)
    if variant == "drain":
        at(T_DRAIN, "drain", signal.SIGHUP)
    out, err = agent.communicate(timeout=T_END + 120)
    if agent.returncode != 0:
        raise RuntimeError(err[-4000:])
    time.sleep(1.0)
    scan.send_signal(signal.SIGTERM)
    scan.wait(timeout=10)
    tb.stop()
    sched["agent_summary"] = json.loads(out.strip().splitlines()[-1])
    json.dump(sched, open(os.path.join(rd, "schedule.json"), "w"), indent=1)
    r, ex_by = evaluate(rd, methods=["AgentCBOM", "B4b-otel-tls", "B3"])
    labels = {m: {e["execution_id"]: e["label"] for e in ex} for m, ex in ex_by.items()}
    json.dump(labels, open(os.path.join(rd, "labels.json"), "w"))
    json.dump({"schedule": sched, "eval": r}, open(os.path.join(rd, "metrics.json"), "w"), indent=1)
    print(variant, seed, sched["agent_summary"], flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--variants", default="drain,nodrain")
    a = ap.parse_args()
    for seed in range(1, a.trials + 1):
        for v in a.variants.split(","):
            trial(v, seed)


if __name__ == "__main__":
    main()
