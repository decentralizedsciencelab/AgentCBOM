"""Real framework agent: a LangChain (create_agent) supervisor driven by a locally hosted 7-8B model.

What is real here
  * the agent loop, tool dispatch and message handling are LangChain's (langchain 1.x `create_agent`);
  * every action comes from the model (Qwen2.5-7B-Instruct served by llama.cpp behind the testbed's TLS model
    gateways); nothing simulates model behaviour;
  * tools are network services: the testbed's HTTP tools, MCP servers, the declared egress proxy, one
    uninstrumented vendor client, a fixed list of public HTTPS sites (plain GET), and a research sub-agent
    (testbed/subagent.py) that is itself a LangChain agent with its own model calls and tools;
  * translation and in-depth knowledge-base research exist only behind the sub-agent, so a task that needs
    them is completed only if the model delegates.

Instrumentation is the project's own (agent/agent.py: AgentRuntime, InstrumentedTransport), unchanged.

Public endpoints: requests to them carry no X-GT-*, traceparent, tracestate or baggage header and a generic
User-Agent. PublicEdge, a transport below the instrumentation, removes those headers and writes the
ground-truth request record (pubgt/requests.jsonl) that a testbed server would have written.
"""
import argparse
import asyncio
import contextvars
import json
import os
import random
import sys
import time
from typing import Literal

import certifi
import httpx2
from langchain.agents import create_agent
from langchain_core.tools import tool

sys.path.insert(0, os.path.dirname(__file__))
from agent import ATTEMPT, CALL, COUNTER, EXEC, AgentRuntime  # noqa: E402
from lc_common import MODEL_NAME, GatewayChat, tool_turns  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PRIMARY = "https://inference.lab:8443/v1/chat/completions"
FALLBACK = "https://inference-fallback.lab:8443/v1/chat/completions"
PUBLIC = json.load(open(os.path.join(ROOT, "experiments", "realagent_endpoints.json")))
SITES = tuple(PUBLIC["endpoints"])
SEQ = contextvars.ContextVar("seq", default=None)     # per-execution call sequence (ground-truth call ids)
REC = contextvars.ContextVar("rec", default=None)     # per-execution behaviour record

SYSTEM = ("You are an operations assistant with tools. Use a tool whenever it can provide information you need, and "
          "call several tools if the task has several parts. You cannot translate text or do in-depth knowledge-base "
          "research yourself: hand those parts to the research sub-agent with ask_research_agent. "
          "When you have what you need, answer briefly.")

# ------------------------------------------------------------------ tasks ----
CITIES = ["Oslo", "Lisbon", "Madrid", "Vienna", "Dublin", "Prague", "Helsinki", "Athens"]
PHRASES = ["the quarterly report is ready", "the meeting moved to Friday", "where is the station", "please review the attached plan",
           "the server will restart tonight", "thank you for your patience"]
LANGS = ["German", "French", "Spanish", "Italian", "Dutch"]
TOPICS = ["configuring the VPN client", "ML-KEM key sizes", "certificate rotation", "the remote-work policy", "laptop encryption",
          "incident escalation", "password reset", "post-quantum TLS deployment"]
ACCOUNTS = ["ACC-001", "ACC-002", "ACC-003", "ACC-004"]
ITEMS = ["10 laptops", "a server", "100 units of SKU-42", "two network switches"]
POLICIES = ["data retention policy", "backup procedure", "TLS policy", "access control policy"]

# (template, needs_delegation, needs_public_fetch)
TASKS = [
    ("Get the coordinates of {city}, then get the weather forecast for those coordinates.", False, False),
    ("Translate '{phrase}' into {lang}.", True, False),
    ("Find out what our knowledge base says about {topic}: have the research sub-agent do an in-depth lookup and summarise it.", True, False),
    ("I'm travelling to {city}: get its coordinates and the forecast, and get '{phrase}' translated into {lang}.", True, False),
    ("Fetch the public page of {site} and tell me its HTTP status, then search the web for {topic}.", False, True),
    ("Check the balance of ledger account {acc}. If it is above 50000, get a supplier price quote for {item}; otherwise search "
     "the knowledge base for the budget rules.", False, False),
    ("Look up the {policy} in the internal docs. If the result references an archived record, fetch that record with the archive tool.",
     False, False),
    ("Fetch the public pages of {site} and {site2} and tell me which of them answered with status 200.", False, True),
    ("Get '{phrase}' translated into {lang}, and fetch the public page of {site} to check it is reachable.", True, True),
    ("Search the knowledge base for {topic}.", False, False),
    ("Research {topic}: have the research sub-agent look it up in depth in the knowledge base, and search the web yourself.", True, False),
    ("Check the balances of ledger accounts {acc} and {acc2}, then get a supplier price quote for {item}.", False, False),
    ("Search the web for news about {topic} and check our internal docs for our {policy}.", False, False),
    ("Have the research sub-agent look up {topic} in the knowledge base and translate its summary into {lang}. Also fetch the "
     "public page of {site}.", True, True),
    ("Get a supplier price quote for {item}.", False, False),
]


def make_task(task_id, rnd):
    tmpl, deleg, pub = TASKS[task_id]
    site, site2 = rnd.sample(SITES, 2)
    acc, acc2 = rnd.sample(ACCOUNTS, 2)
    text = tmpl.format(city=rnd.choice(CITIES), phrase=rnd.choice(PHRASES), lang=rnd.choice(LANGS), topic=rnd.choice(TOPICS),
                       acc=acc, acc2=acc2, item=rnd.choice(ITEMS), policy=rnd.choice(POLICIES), site=site, site2=site2)
    return text, deleg, pub


# ------------------------------------------------- egress to public hosts ----
SCRUB = ("x-gt-exec", "x-gt-call", "x-gt-attempt", "x-gt-via", "traceparent", "tracestate", "baggage", "cookie")


class PublicEdge(httpx2.AsyncBaseTransport):
    """Sits below the instrumentation. For public hosts: strips ground-truth and trace headers, sets a generic
    User-Agent, and records which execution's request went out on which connection (ground truth only)."""

    def __init__(self, inner, log_path):
        self.inner = inner
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        self.log = open(log_path, "a", buffering=1)

    async def handle_async_request(self, request):
        host = request.url.host
        if host not in PUBLIC["endpoints"]:
            return await self.inner.handle_async_request(request)
        gt_exec, gt_call = request.headers.get("x-gt-exec"), request.headers.get("x-gt-call")
        for h in SCRUB:
            if h in request.headers:
                del request.headers[h]
        request.headers["user-agent"] = PUBLIC["user_agent"]
        rec = {"ev": "req", "host": host, "gt_exec": gt_exec, "gt_call": gt_call, "conn": None,
               "sent_headers": sorted(k.lower() for k in request.headers.keys()), "user_agent": request.headers["user-agent"],
               "path": request.url.path}
        try:
            resp = await self.inner.handle_async_request(request)
        except Exception as e:
            self.log.write(json.dumps({**rec, "t": time.time(), "status": f"error:{type(e).__name__}"}) + "\n")
            raise
        ns = resp.extensions.get("network_stream")
        if ns is not None:
            ca, sa = ns.get_extra_info("client_addr"), ns.get_extra_info("server_addr")
            if ca and sa:
                rec["conn"] = f"{ca[0]}:{ca[1]}->{sa[0]}:{sa[1]}"
        self.log.write(json.dumps({**rec, "t": time.time(), "status": resp.status_code}) + "\n")
        return resp


class HostPacer:
    """Low request rate towards public hosts: at most one request per host every min_interval seconds."""

    def __init__(self, min_interval):
        self.min_interval, self.locks, self.last = min_interval, {}, {}

    async def wait(self, host):
        lock = self.locks.setdefault(host, asyncio.Lock())
        async with lock:
            d = self.last.get(host, 0) + self.min_interval - time.time()
            if d > 0:
                await asyncio.sleep(d)
            self.last[host] = time.time()


# ------------------------------------------------------------------ agent ----
class FrameworkAgent(AgentRuntime):
    def __init__(self, tracing, spans_path, max_conn, run_dir, temperature=0.7, max_turns=8):
        super().__init__(tracing, spans_path, max_conn)
        self.temperature, self.max_turns = temperature, max_turns
        self.http.timeout = httpx2.Timeout(600.0)   # a delegated task spans several model calls of the sub-agent
        top = self.http._transport                   # InstrumentedTransport (or GTHeaders)
        pool = top.inner._pool
        pool._ssl_context.load_verify_locations(cafile=certifi.where())   # public sites: public CAs in addition to the lab CA
        top.inner = PublicEdge(top.inner, os.path.join(run_dir, "pubgt", "requests.jsonl"))
        self.pacer = HostPacer(PUBLIC["min_interval_s_per_host"])
        self.graph = create_agent(self._model(), self._tools(), system_prompt=SYSTEM)

    # -- model ---------------------------------------------------------------
    def _model(self):
        async def send(payload):
            seq = SEQ.get()
            seq["n"] += 1
            CALL.set(f"{EXEC.get()}:m{seq['n']}")
            ATTEMPT.set(0)
            rec = REC.get()
            payload = {**payload, "seed": (rec["seed"] + seq["n"]) % (2**31 - 1)}   # sampling seed: per execution and call
            with self.span(f"chat {MODEL_NAME}", **{"gen_ai.operation.name": "chat", "gen_ai.request.model": MODEL_NAME,
                                                          "gen_ai.request.temperature": self.temperature}) as sp:
                r = await self.post_json(PRIMARY, payload, retries=1)
                if r.status_code == 503:
                    rec["fallbacks"] += 1
                    with self.span("fallback", **{"agentcbom.route.fallback": True}):
                        r = await self.post_json(FALLBACK, payload, retries=1)
                r.raise_for_status()
                out = r.json()
                u = out.get("usage", {})
                sp.set_attribute("gen_ai.usage.input_tokens", u.get("prompt_tokens", 0))
                sp.set_attribute("gen_ai.usage.output_tokens", u.get("completion_tokens", 0))
                rec["tokens_in"] += u.get("prompt_tokens", 0)
                rec["tokens_out"] += u.get("completion_tokens", 0)
                return out["choices"][0]["message"], u
        return GatewayChat(send=send, temperature=self.temperature)

    # -- tools ---------------------------------------------------------------
    async def _call(self, inner, args):
        seq = SEQ.get()
        seq["n"] += 1
        CALL.set(f"{EXEC.get()}:t{seq['n']}")
        ATTEMPT.set(0)
        try:
            return json.dumps(await self.run_tool(inner, args, REC.get()["tool_seed"]))[:800]
        except Exception as e:  # noqa: BLE001  (a tool failure is reported to the model)
            REC.get()["tool_errors"].append([inner, type(e).__name__])
            return json.dumps({"error": type(e).__name__})

    def _tools(self):
        rt = self

        @tool
        async def web_search(query: str) -> str:
            """Search the public web."""
            return await rt._call("search", {"query": query})

        @tool
        async def geocode(place: str) -> str:
            """Get latitude and longitude of a place name."""
            return await rt._call("geocode", {"place": place})

        @tool
        async def weather_forecast(lat: float, lon: float) -> str:
            """Weather forecast for coordinates."""
            return await rt._call("weather", {"lat": lat, "lon": lon})

        @tool
        async def docs_lookup(query: str) -> str:
            """Search the company's internal documentation. The result may reference an archived record (archive://...)."""
            return await rt._call("docs", {"query": query})

        @tool
        async def archive_fetch(ref: str) -> str:
            """Fetch an archived record by the archive:// reference that docs_lookup returned."""
            return await rt._call("archive", {"ref": ref})

        @tool
        async def account_balance(account: str) -> str:
            """Balance of an internal ledger account, e.g. ACC-001."""
            return await rt._call("ledger", {"account": account})

        @tool
        async def price_quote(item: str) -> str:
            """Get a supplier price quote for an item."""
            return await rt._call("legacy_quote", {})

        @tool
        async def kb_search(query: str) -> str:
            """Quick keyword search of the IT knowledge base (one article id; no in-depth research)."""
            return await rt._call("kb", {"query": query})

        @tool
        async def fetch_public_page(site: Literal[SITES]) -> str:  # type: ignore[valid-type]
            """Fetch the public web page of one of the listed sites; returns HTTP status and size."""
            return await rt._fetch_public(site)

        @tool
        async def ask_research_agent(task: str, skill: Literal["research", "translate"] = "research") -> str:
            """Delegate to the research sub-agent. It can translate text (skill 'translate': put the text and the
            target language in the task) and do in-depth knowledge-base research (skill 'research')."""
            return await rt._call("delegate", {"task": task, "skill": skill})

        return [web_search, geocode, weather_forecast, docs_lookup, archive_fetch, account_balance, price_quote, kb_search,
                fetch_public_page, ask_research_agent]

    async def _fetch_public(self, site):
        if site not in PUBLIC["endpoints"]:
            return json.dumps({"error": "unknown site"})
        seq = SEQ.get()
        seq["n"] += 1
        CALL.set(f"{EXEC.get()}:t{seq['n']}")
        ATTEMPT.set(0)
        await self.pacer.wait(site)
        with self.span("execute_tool fetch_public_page", **{"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "fetch_public_page"}):
            try:
                r = await self.http.get(f"https://{site}{PUBLIC['endpoints'][site]['path']}", follow_redirects=False)
                return json.dumps({"site": site, "status": r.status_code, "bytes": len(r.content)})
            except Exception as e:  # noqa: BLE001
                REC.get()["tool_errors"].append(["fetch_public_page", type(e).__name__])
                return json.dumps({"site": site, "error": type(e).__name__})

    # -- one execution -------------------------------------------------------
    async def run(self, exec_id, task_id, seed, log):
        rnd = random.Random(f"task|{seed}")
        text, needs_deleg, needs_pub = make_task(task_id, rnd)
        EXEC.set(exec_id)
        counter = {"requests": 0}
        COUNTER.set(counter)
        SEQ.set({"n": 0})
        rec = {"exec": exec_id, "task_id": task_id, "seed": seed, "tool_seed": seed % 100000, "temperature": self.temperature,
               "needs_delegation": needs_deleg, "needs_public_fetch": needs_pub, "turns": [], "fallbacks": 0, "tool_errors": [],
               "status": "ok", "tokens_in": 0, "tokens_out": 0}
        REC.set(rec)
        t0 = time.time()
        final = ""
        with self.span("invoke_agent assistant", **{"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": "assistant",
                                                    "agentcbom.execution.id": exec_id}) as root:
            rec["trace_id"] = f"{root.get_span_context().trace_id:032x}" if root.get_span_context().is_valid else None
            try:
                out = await self.graph.ainvoke({"messages": [{"role": "user", "content": text}]},
                                               config={"recursion_limit": 2 * self.max_turns + 1})
                rec["turns"] = tool_turns(out["messages"])
                final = str(out["messages"][-1].content)[:200]
            except Exception as e:  # noqa: BLE001
                rec["status"] = f"error:{type(e).__name__}"
                rec["error"] = str(e)[:200]
            root.set_attribute("agentcbom.execution.requests", counter["requests"])
        rec.update(t_start=t0, t_end=time.time(), requests_counted=counter["requests"], final=final)
        log.write(json.dumps(rec) + "\n")


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--n", type=int, default=120)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--tracing", choices=["agentcbom", "stock", "off"], default="agentcbom")
    a = ap.parse_args()
    os.makedirs(a.run_dir, exist_ok=True)
    rnd = random.Random(a.seed)
    jobs = [(i % len(TASKS), rnd.randint(0, 2**31 - 1)) for i in range(a.n)]
    order = list(range(a.n))
    rnd.shuffle(order)   # mix task types across concurrent executions
    log = open(os.path.join(a.run_dir, "executions.jsonl"), "a", buffering=1)
    sem = asyncio.Semaphore(a.concurrency)
    async with FrameworkAgent(a.tracing, os.path.join(a.run_dir, "spans.jsonl"), 8, a.run_dir, temperature=a.temperature) as agent:
        async def one(i):
            async with sem:
                await agent.run(f"R{a.seed:02d}-{i:04d}", jobs[i][0], jobs[i][1], log)
        t0 = time.time()
        await asyncio.gather(*[one(i) for i in order])
        print(json.dumps({"executions": a.n, "wall_s": round(time.time() - t0, 3)}))


if __name__ == "__main__":
    asyncio.run(main())
