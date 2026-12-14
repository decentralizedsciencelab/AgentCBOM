"""Realistic-deployment study: a LangChain agent driven by a 7-8B local model, with real TLS to public sites.

Runs inside the Linux image of deploy/realagent (root, AF_PACKET sensor, loopback testbed; see run.sh there).
Per seed (results/realagent/runs/main-s<seed>/):
  * the usual testbed (testbed.py) with model gateways in front of the model server, except that delegate.lab
    is the LangChain research sub-agent (testbed/subagent.py) instead of the scripted delegate;
  * a layer-4 relay per public host (testbed/pubrelay.py) and a packet capture of those streams (ground truth);
  * agent/langchain_agent.py on CPython 3.15, so that client spans carry tls.curve and the TLS-enriched
    tracing baseline (B4b) runs on the very same executions;
  * evaluation of every method against the oracle, one CBOM per execution, strict validation of every CBOM.
Resumable: a seed whose metrics.json exists is skipped. Nothing outside results/realagent is written.

Usage: python experiments/run_realagent.py [--seeds 1,2,3,4,5] [--n 120] [--concurrency 8] [--backend host:port]
"""
import argparse
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import time
import urllib.request
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "agentcbom"))
sys.path.insert(0, os.path.join(ROOT, "testbed"))
import consumer  # noqa: E402
import realagent_public_gt  # noqa: E402
from baselines import correlator_method  # noqa: E402
from cbom import execution_cbom, validate  # noqa: E402
from correlate import RunData, load_jsonl  # noqa: E402
from evaluate import RESOLVE, evaluate  # noqa: E402
import testbed as _testbed  # noqa: E402
from testbed import PY315, Testbed, agent_env  # noqa: E402
from topology import BOUNDARY, DECLARED_INTERMEDIARIES, DECLARED_REGISTRY  # noqa: E402

_wait_port = _testbed.wait_port


def wait_port(ip, port, timeout=240):
    """The shared host may be heavily loaded; 19 services can take far longer than testbed.py's 20 s to come up."""
    return _wait_port(ip, port, timeout=max(timeout, 240))


_testbed.wait_port = wait_port
RES = os.path.join(ROOT, "results", "realagent")
PYLC = os.path.join(ROOT, ".venvlc315", "bin", "python")
# The supervisor's framework. Everything else (testbed, sub-agent, model server, tasks, oracle) is the same.
FRAMEWORKS = {"langchain": {"py": PYLC, "script": "langchain_agent.py", "res": "realagent", "freeze": "/opt/venvs/lc315.freeze.txt",
                            "label": "langchain create_agent"},
              "crewai": {"py": os.path.join(ROOT, ".venvcrew315", "bin", "python"), "script": "crew_agent.py",
                         "res": "realagent_crewai", "freeze": "/opt/venvs/crew315.freeze.txt", "label": "crewai Agent/Task/Crew"}}
PUBLIC = json.load(open(os.path.join(ROOT, "experiments", "realagent_endpoints.json")))
BACKEND_PORT = 8090


class RealTestbed(Testbed):
    """The testbed plus: LangChain sub-agent at delegate.lab, forwarder to the model server, public relays, capture."""

    def __init__(self, run_dir, backend, public_ips, backend_key=None, **kw):
        super().__init__(run_dir, llm_backend=BACKEND_PORT, **kw)
        self.backend, self.public_ips, self.extra, self.backend_key = backend, public_ips, [], backend_key

    def _spawn(self, args, env_extra=None):
        if len(args) >= 3 and args[2] == "delegate":   # svc.py delegate <host>  ->  subagent.py <host>
            args = [PYLC, os.path.join(ROOT, "testbed", "subagent.py"), args[3]]
        return super()._spawn(args, env_extra)

    def _bg(self, name, args):
        log = open(os.path.join(self.run_dir, "logs", f"x-{name}.log"), "w")
        p = subprocess.Popen(args, env=dict(os.environ, RUN_DIR=self.run_dir), stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
        self.extra.append(p)
        return p

    def start(self, sensor_now=True):
        os.makedirs(os.path.join(self.run_dir, "logs"), exist_ok=True)
        os.makedirs(os.path.join(self.run_dir, "pubgt"), exist_ok=True)
        relay = os.path.join(ROOT, "testbed", "pubrelay.py")
        if self.backend_key:   # the gateway's upstream leg adds the provider credential; the agent never holds it
            log = open(os.path.join(self.run_dir, "logs", "x-model-forward.log"), "w")
            self.extra.append(subprocess.Popen([PY315, relay, "httpforward", f"127.0.0.1:{BACKEND_PORT}", self.backend],
                                               env=dict(os.environ, BACKEND_AUTH_KEY=self.backend_key), stdout=log,
                                               stderr=subprocess.STDOUT, cwd=ROOT))
        else:
            self._bg("model-forward", [PY315, relay, "forward", f"127.0.0.1:{BACKEND_PORT}", self.backend])
        plan = {h: {"listen": v["listen"], "upstream": self.public_ips[h]} for h, v in PUBLIC["endpoints"].items()}
        self._bg("pubrelay", [PY315, relay, "public", json.dumps(plan)])
        self._bg("tcpdump", ["tcpdump", "-Z", "root", "-i", "lo", "-U", "-s", "0", "-w", os.path.join(self.run_dir, "pubgt", "public.pcap"),
                             "net 127.0.3.0/24 and tcp port 443"])
        wait_port("127.0.0.1", BACKEND_PORT)
        time.sleep(1.5)   # relays and capture: no connect probe, a probe would open a connection to the public host
        if any(p.poll() is not None for p in self.extra):
            raise RuntimeError("relay, forwarder or capture failed to start; see logs/x-*.log")
        try:
            super().start(sensor_now)
        except Exception:
            self.stop()   # do not leave half a testbed listening
            raise
        with open("/etc/hosts", "a") as f:   # after setup_hosts(): the public names resolve to their relay
            f.write("# agentcbom realagent public relays\n" + "".join(f"{v['listen']} {h}\n" for h, v in PUBLIC["endpoints"].items()))
        return self

    def stop(self):
        super().stop()
        time.sleep(0.5)
        for p in self.extra:
            p.terminate()
        for p in self.extra:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        keep = [l for l in open("/etc/hosts").read().splitlines()
                if not (l.startswith("# agentcbom realagent") or (len(l.split()) == 2 and l.split()[1] in PUBLIC["endpoints"]))]
        open("/etc/hosts", "w").write("\n".join(keep) + "\n")


def resolve_public():
    """Public A records, taken before the names are pointed at the relays."""
    out = {}
    for h in PUBLIC["endpoints"]:
        ips = sorted({ai[4][0] for ai in socket.getaddrinfo(h, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)})
        if any(ip.startswith("127.") for ip in ips):
            raise RuntimeError(f"{h} already resolves to loopback; stale /etc/hosts entries")
        out[h] = ips[:4]
    return out


def emit_cboms(rd, name, static_inv):
    """One CBOM per execution; every document is validated against the CycloneDX 1.7 schema."""
    ex, _ = correlator_method("AgentCBOM", RunData.load(rd), DECLARED_INTERMEDIARIES, DECLARED_REGISTRY, RESOLVE, boundary=BOUNDARY)
    cdir = os.path.join(RES, "cboms", name)
    os.makedirs(cdir, exist_ok=True)
    invalid, sizes, errors = 0, [], []
    for e in ex:
        bom = execution_cbom(e, set(static_inv["declared_services"]), static_inv["cbom_serial"], BOUNDARY)
        s = json.dumps(bom, separators=(",", ":"))
        err = validate(json.loads(s))
        if err is not None:
            invalid += 1
            errors.append([e["execution_id"], str(err)[:200]])
        sizes.append(len(s))
        open(os.path.join(cdir, f"{e['execution_id']}.cdx.json"), "w").write(s)
    static = os.path.join(ROOT, "results", "static")
    ans = consumer.answer(consumer.load(cdir), json.load(open(os.path.join(static, "agent-static-cbom.cdx.json"))),
                          json.load(open(os.path.join(static, "agent-sbom.cdx.json"))))
    return {"emitted": len(ex), "validated": len(ex), "schema_invalid": invalid, "errors": errors[:10],
            "bytes_mean": sum(sizes) / len(sizes) if sizes else None}, ans


def behaviour(execs):
    """What the model did: tool use, delegation, failures (per execution)."""
    n = len(execs)
    tools = lambda e: [t for turn in e["turns"] for t in turn]  # noqa: E731
    need_d = [e for e in execs if e["needs_delegation"]]
    need_p = [e for e in execs if e["needs_public_fetch"]]
    return {"executions": n, "errors": sum(e["status"] != "ok" for e in execs),
            "error_kinds": dict(Counter(e["status"] for e in execs if e["status"] != "ok")),
            "no_tool_call": sum(1 for e in execs if not tools(e)),
            "delegation_required": len(need_d),
            "delegation_required_not_delegated": sum(1 for e in need_d if "ask_research_agent" not in tools(e)),
            "delegated": sum(1 for e in execs if "ask_research_agent" in tools(e)),
            "delegated_unprompted": sum(1 for e in execs if not e["needs_delegation"] and "ask_research_agent" in tools(e)),
            "public_fetch_required": len(need_p),
            "public_fetch_required_not_fetched": sum(1 for e in need_p if "fetch_public_page" not in tools(e)),
            "model_calls": sum(len(e["turns"]) for e in execs), "tool_calls": sum(len(tools(e)) for e in execs),
            "tool_call_counts": dict(Counter(t for e in execs for t in tools(e))),
            "tool_errors": dict(Counter(k[0] + ":" + k[1] for e in execs for k in e["tool_errors"])),
            "fallback_executions": sum(e["fallbacks"] > 0 for e in execs),
            "tokens_in": sum(e["tokens_in"] for e in execs), "tokens_out": sum(e["tokens_out"] for e in execs),
            "latency_s_mean": sum(e["t_end"] - e["t_start"] for e in execs) / n if n else None}


def code_hashes():
    """sha256 of the shared code a run depends on (other sessions edit this tree): recorded before and after each seed."""
    import glob
    out = {}
    for pat in ("agent/agent.py", "agentcbom/*.py", "testbed/*.py", "experiments/evaluate.py", "experiments/oracle.py",
                "experiments/testbed.py"):
        for f in sorted(glob.glob(os.path.join(ROOT, pat))):
            out[os.path.relpath(f, ROOT)] = hashlib.sha256(open(f, "rb").read()).hexdigest()
    return out


BACKEND_KEY = None   # provider credential: held in memory by this driver, handed only to the gateway-side forwarder


def one_seed(seed, a, public_ips, static_inv):
    name = f"{a.name}-s{seed}"
    rd = os.path.join(RES, "runs", name)
    if os.path.exists(rd):   # an interrupted attempt: keep it under another name, never delete
        os.rename(rd, f"{rd}_failedrun_{time.strftime('%Y%m%dT%H%M%S')}")
    os.makedirs(rd)
    code = {"start": code_hashes()}
    tb = RealTestbed(rd, a.backend, public_ips, backend_key=BACKEND_KEY, llm_fail_p=a.fail_p, sensor=True)
    with tb:
        t0 = time.time()
        r = subprocess.run([FRAMEWORKS[a.framework]["py"], os.path.join(ROOT, "agent", FRAMEWORKS[a.framework]["script"]),
                            "--run-dir", rd, "--n", str(a.n),
                            "--concurrency", str(a.concurrency), "--temperature", str(a.temperature), "--seed", str(seed),
                            *FRAMEWORKS[a.framework].get("args", [])],
                           env=agent_env(), capture_output=True, text=True, cwd=ROOT)
        open(os.path.join(rd, "logs", "agent.stderr.log"), "w").write(r.stderr[-20000:])
        if r.returncode != 0:
            raise RuntimeError(r.stderr[-3000:])
        wall = time.time() - t0
    pub = realagent_public_gt.build(rd)
    execs = load_jsonl(os.path.join(rd, "executions.jsonl"))
    res, _ = evaluate(rd, static_inv)
    cb, ans = emit_cboms(rd, name, static_inv)
    sub = [r for r in load_jsonl(os.path.join(rd, "gt", "delegate.lab.jsonl")) if r.get("ev") == "req"]
    m = {"name": name, "seed": seed, "n": a.n, "concurrency": a.concurrency, "wall_s": wall,
         "config": {"temperature": a.temperature, "llm_fail_p": a.fail_p, "py": os.path.basename(os.path.dirname(os.path.dirname(FRAMEWORKS[a.framework]["py"]))),
                    "framework": FRAMEWORKS[a.framework]["label"], "subagent": "langchain create_agent (testbed/subagent.py, .venvlc315)"},
         "sensor_cpu_s": tb.sensor_cpu_s, "behaviour": behaviour(execs),
         "subagent": {"delegated_requests": len(sub), "errors": sum(r["status"] != 200 for r in sub),
                      "no_tool_call": sum(1 for r in sub if r.get("sub_turns") is not None and not any(r["sub_turns"])),
                      "tool_call_counts": dict(Counter(t for r in sub for turn in (r.get("sub_turns") or []) for t in turn)),
                      "upstream_requests": dict(Counter(u for r in sub for u in r.get("upstreams", [])))},
         "public_gt": pub, "eval": res, "cbom": cb, "consumer": ans}
    code["end"] = code_hashes()
    code["changed_during_seed"] = sorted(k for k in set(code["start"]) | set(code["end"]) if code["start"].get(k) != code["end"].get(k))
    json.dump(code, open(os.path.join(rd, "code_sha256.json"), "w"), indent=1)
    m["code_sha256_digest"] = hashlib.sha256(json.dumps(code["end"], sort_keys=True).encode()).hexdigest()
    json.dump(m, open(os.path.join(rd, "metrics.json"), "w"), indent=1)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="main", help="run name prefix: results/realagent/runs/<name>-s<seed>")
    ap.add_argument("--seeds", default="1,2,3,4,5")
    ap.add_argument("--n", type=int, default=120)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--fail-p", type=float, default=0.05, help="gateway-injected 503s on the primary model gateway (fault injection)")
    ap.add_argument("--backend", default="host.docker.internal:8090", help="llama.cpp server (OpenAI-compatible, --jinja)")
    ap.add_argument("--model-sha256", default=os.environ.get("AGENTCBOM_MODEL_SHA256"))
    ap.add_argument("--model-file", default=os.environ.get("AGENTCBOM_MODEL"))
    ap.add_argument("--framework", choices=sorted(FRAMEWORKS), default="langchain")
    ap.add_argument("--res-suffix", default="", help="appended to the results directory name, e.g. _mistral24")
    ap.add_argument("--backend-kind", choices=["llamacpp", "vllm"], default="llamacpp")
    ap.add_argument("--model-name", default=None, help="served model name sent in requests (default: the agents' built-in default)")
    ap.add_argument("--model-info", default=None, help="JSON object recorded in environment.json (model id, revision, dtype, server)")
    ap.add_argument("--key-env", default="AGENTCBOM_BACKEND_KEY",
                    help="environment variable holding the backend API key, if the backend needs one; it is removed from the "
                         "environment before any process is started and passed only to the gateway-side forwarder")
    a = ap.parse_args()
    global RES
    RES = os.path.join(ROOT, "results", FRAMEWORKS[a.framework]["res"] + a.res_suffix)
    global BACKEND_KEY
    BACKEND_KEY = os.environ.pop(a.key_env, None) or None
    if a.model_name:
        os.environ["AGENTCBOM_MODEL_NAME"] = a.model_name   # read by agent/lc_common.py in the agent and the sub-agent
    os.makedirs(os.path.join(RES, "runs"), exist_ok=True)
    static_inv = json.load(open(os.path.join(ROOT, "results", "static", "static_inventory.json")))
    public_ips = resolve_public()
    if a.backend_kind == "llamacpp":
        props = json.load(urllib.request.urlopen(f"http://{a.backend}/props", timeout=10))
    else:   # vLLM: no /props; check that the served model is there
        req = urllib.request.Request(f"http://{a.backend}/v1/models", headers={"Authorization": f"Bearer {BACKEND_KEY}"} if BACKEND_KEY else {})
        models = json.load(urllib.request.urlopen(req, timeout=20))
        props = {"served_models": [{k: d.get(k) for k in ("id", "max_model_len", "root")} for d in models.get("data", [])]}
        if a.model_name and a.model_name not in [d["id"] for d in props["served_models"]]:
            raise SystemExit(f"backend does not serve {a.model_name}")
    envp = os.path.join(RES, "environment.json")
    if not os.path.exists(envp):
        import ssl
        fz = FRAMEWORKS[a.framework]["freeze"]
        freeze = open(fz).read().split() if os.path.exists(fz) else None
        json.dump({"framework": FRAMEWORKS[a.framework]["label"], "model_file": a.model_file, "model_sha256": a.model_sha256, "server_build": props.get("build_info"),
                   "server_props": {k: props.get(k) for k in ("total_slots", "model_alias", "chat_template_caps", "served_models") if k in props},
                   "backend_kind": a.backend_kind, "model_name_in_requests": a.model_name or "qwen2.5-7b-instruct",
                   "model_info": json.loads(a.model_info) if a.model_info else None,
                   "backend_auth": "bearer key added by the gateway-side forwarder (testbed/pubrelay.py httpforward); not recorded" if BACKEND_KEY else None,
                   "python_agent_and_subagent": f"CPython {platform.python_version()} / {ssl.OPENSSL_VERSION}",
                   "platform": platform.platform(), "cpus": os.cpu_count(), "public_endpoints": PUBLIC["endpoints"],
                   "public_ips_at_start": public_ips, "framework_env_freeze": freeze,
                   "freeze_sha256": hashlib.sha256(" ".join(freeze or []).encode()).hexdigest(),
                   "started": time.strftime("%Y-%m-%dT%H:%M:%S")}, open(envp, "w"), indent=1)
    log = open(os.path.join(RES, "progress.log"), "a", buffering=1)
    for seed in [int(s) for s in a.seeds.split(",")]:
        if os.path.exists(os.path.join(RES, "runs", f"{a.name}-s{seed}", "metrics.json")):
            continue
        t0 = time.time()
        try:
            m = one_seed(seed, a, public_ips, static_inv)
            ac = m["eval"]["methods"]["AgentCBOM"]
            log.write(f"{time.strftime('%H:%M:%S')} {a.name} s{seed} ok {time.time()-t0:.0f}s n={m['behaviour']['executions']} "
                      f"fhF1={ac['attribution_first_hop']['f1']} dsF1={ac['attribution_downstream']['f1']} "
                      f"invalid={m['cbom']['schema_invalid']} falseReady={ac['false_ready_claims']}\n")
        except Exception as e:  # noqa: BLE001
            log.write(f"{time.strftime('%H:%M:%S')} {a.name} s{seed} FAILED {e!r}\n")
    log.write("DONE\n")


if __name__ == "__main__":
    main()
