"""Start/stop the local testbed (services, MCP servers, sidecars, intermediaries, sensor).

All service processes run on CPython 3.15.2 (OpenSSL 3.5.9), whose ssl module
can set and report the negotiated TLS group. MCP backends run on 3.14.6.
"""
import os
import signal
import socket
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "testbed"))
from topology import AGENT_IP, SERVICES, setup_hosts  # noqa: E402

PY315 = os.path.join(ROOT, ".venv315", "bin", "python")
NETNS = os.environ.get("AGENTCBOM_NET") == "netns"   # services in svcns, this process (driver, agent, sensor) in agentns
SVC_PREFIX = ["nsenter", "--net=/var/run/netns/svcns"] if NETNS else []
SENSOR_IFACE = "tunA" if NETNS else "lo"
PY314 = os.path.join(ROOT, ".venv314", "bin", "python")
DIRECT_TOOLS = ("search.lab", "geo.lab", "weather.lab")


def wait_port(ip, port, timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with socket.create_connection((ip, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {ip}:{port} not ready")


class Testbed:
    """Configuration knobs (all default to the 'nominal' synthetic configuration).

    proxy_evidence : intermediaries export per-request evidence records
    delegate_evidence : the delegate agent exports evidence records
    via           : intermediaries add a Via response header (RFC 9110)
    fail_p        : planner-stub primary model endpoint returns 503 with this probability
    fault_p       : direct tool servers drop requests (no response) with this probability
    llm_backend   : port of a local llama.cpp server; model endpoints become TLS gateways to it
    llm_fail_p    : gateway-injected 503 probability on the primary model gateway (fault injection)
    sensor        : start the passive handshake sensor with the services
    mixed         : hosts whose connections alternate between hybrid and classical
                    policy (rolling upgrade behind one address), probability mixed_p
    upgradeable   : hosts whose TLS group policy can be changed live (see LivePolicy in svc.py);
                    signal them with Testbed.signal(host, sig)
    """

    def __init__(self, run_dir, proxy_evidence=True, delegate_evidence=True, via=True, fail_p=0.05, fault_p=0.0,
                 llm_backend=None, llm_fail_p=0.0, sensor=True, mixed=(), mixed_p=0.5, upgradeable=(), upgrade_to="X25519MLKEM768"):
        self.run_dir = run_dir
        self.cfg = dict(proxy_evidence=proxy_evidence, delegate_evidence=delegate_evidence, via=via, fail_p=fail_p,
                        fault_p=fault_p, llm_backend=llm_backend, llm_fail_p=llm_fail_p, sensor=sensor, mixed=tuple(mixed),
                        mixed_p=mixed_p, upgradeable=tuple(upgradeable), upgrade_to=upgrade_to)
        self.procs = []
        self.by_host = {}
        self.sensor_proc = None
        self.sensor_cpu_s = None

    def _spawn(self, args, env_extra=None):
        env = dict(os.environ, RUN_DIR=self.run_dir, **(env_extra or {}))
        log = open(os.path.join(self.run_dir, "logs", f"{len(self.procs):02d}-{os.path.basename(args[1])}-{args[-1]}.log"), "w")
        p = subprocess.Popen(SVC_PREFIX + args, env=env, stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
        self.procs.append(p)
        return p

    def start(self, sensor_now=True):
        c = self.cfg
        os.makedirs(os.path.join(self.run_dir, "logs"), exist_ok=True)
        for host, s in SERVICES.items():  # refuse to start over stale listeners
            try:
                with socket.create_connection((s["ip"], s["port"]), timeout=0.2):
                    raise RuntimeError(f"{host} already listening; stop stale testbed processes first")
            except OSError:
                pass
        setup_hosts()
        svc = os.path.join(ROOT, "testbed", "svc.py")
        mcp = os.path.join(ROOT, "testbed", "mcp_server.py")
        for host, s in SERVICES.items():
            k = s["kind"]
            if k == "tool":
                fp = c["fault_p"] if host in DIRECT_TOOLS else 0.0
                self.by_host[host] = self._spawn([PY315, svc, "tool", host], {
                    "FAULT_P": str(fp), "MIXED_P": str(c["mixed_p"] if host in c["mixed"] else 0.0),
                    "UPGRADE_TO": c["upgrade_to"] if host in c["upgradeable"] else ""})
            elif k == "inference":
                if c["llm_backend"]:
                    fp = c["llm_fail_p"] if host == "inference.lab" else 0.0
                    self._spawn([PY315, svc, "llmgw", host], {"BACKEND_PORT": str(c["llm_backend"]), "FAIL_P": str(fp)})
                else:
                    fp = c["fail_p"] if host == "inference.lab" else 0.0
                    self._spawn([PY315, svc, "inference", host], {"FAIL_P": str(fp)})
            elif k == "mcp":
                self._spawn([PY314, mcp, host])
                self._spawn([PY315, svc, "sidecar", host])
            elif k == "proxy":
                self._spawn([PY315, svc, "proxy", host], {"EVIDENCE": "1" if c["proxy_evidence"] else "0",
                                                          "VIA": "1" if c["via"] else "0"})
            elif k == "delegate":
                self._spawn([PY315, svc, "delegate", host], {"EVIDENCE": "1" if c["delegate_evidence"] else "0"})
        for host, s in SERVICES.items():
            wait_port(s["ip"], s["port"])
            if s.get("backend_port") and not NETNS:
                wait_port("127.0.0.1", s["backend_port"])
        if NETNS:
            time.sleep(2.0)  # MCP backends listen on svcns loopback, not reachable from here
        if c["sensor"] and sensor_now:
            self.start_sensor()
        return self

    def signal(self, host, sig):
        """Deliver a live-policy signal to one service process (SIGUSR1 upgrade, SIGUSR2 rollback, SIGHUP drain)."""
        self.by_host[host].send_signal(sig)

    def start_sensor(self):
        out = os.path.join(self.run_dir, "sensor", "handshakes.jsonl")
        log = open(os.path.join(self.run_dir, "logs", "sensor.log"), "w")
        self.sensor_proc = subprocess.Popen([PY314, os.path.join(ROOT, "agentcbom", "sensor.py"), "--iface", SENSOR_IFACE,
                                             "--agent-ip", AGENT_IP, "--out", out],
                                            stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
        time.sleep(1.0)

    def stop(self):
        if self.sensor_proc:
            time.sleep(1.0)  # let in-flight packets drain
            try:
                st = open(f"/proc/{self.sensor_proc.pid}/stat").read().split()
                self.sensor_cpu_s = (int(st[13]) + int(st[14])) / os.sysconf("SC_CLK_TCK")
            except (OSError, IndexError, ValueError):
                self.sensor_cpu_s = None
            self.sensor_proc.send_signal(signal.SIGTERM)
            self.sensor_proc.wait(timeout=10)
        for p in self.procs:
            p.send_signal(signal.SIGTERM)
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()


def agent_env(extra=None):
    return dict(os.environ, OPENSSL_CONF=os.path.join(ROOT, "agent", "openssl-agent.cnf"), **(extra or {}))


def run_agent(run_dir, n, concurrency, tasks, seed, tracing="agentcbom", max_conn=8, keepalive=True, py=PY314,
              legacy_persistent=False, extra=None, testbed=None, warmup=False, env=None):
    args = [py, os.path.join(ROOT, "agent", "agent.py"), "--run-dir", run_dir, "--n", str(n), "--concurrency", str(concurrency),
            "--tasks", tasks, "--seed", str(seed), "--tracing", tracing, "--max-conn", str(max_conn)]
    args += [] if keepalive else ["--no-keepalive"]
    args += ["--legacy-persistent"] if legacy_persistent else []
    args += ["--warmup"] if warmup else []
    args += extra or []
    if not warmup:
        r = subprocess.run(args, env=agent_env(env), capture_output=True, text=True, cwd=ROOT)
        if r.returncode != 0:
            raise RuntimeError(r.stderr[-4000:])
        return r.stdout.strip().splitlines()[-1]
    # warm-up: the agent opens pooled connections, then we start the sensor, then let it go
    p = subprocess.Popen(args, env=agent_env(env), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT)
    t0 = time.time()
    while not os.path.exists(os.path.join(run_dir, "warm")):
        if p.poll() is not None or time.time() - t0 > 60:
            raise RuntimeError("agent warm-up failed: " + (p.stderr.read() if p.poll() is not None else "timeout"))
        time.sleep(0.1)
    if testbed is not None and testbed.cfg["sensor"]:
        testbed.start_sensor()
    open(os.path.join(run_dir, "go"), "w").write("go")
    out, err = p.communicate()
    if p.returncode != 0:
        raise RuntimeError(err[-4000:])
    return out.strip().splitlines()[-1]


if __name__ == "__main__":
    rd = sys.argv[1] if len(sys.argv) > 1 else "/tmp/agentcbom-smoke"
    os.makedirs(rd, exist_ok=True)
    with Testbed(rd) as tb:
        print(run_agent(rd, 12, 2, "research,travel,translate,kb,accounting,parallel,maps,multihop,multihop_c,delegate_r,delegate_t,async_kb", 7))
