"""Real-LLM agent: tool selection is made by a locally hosted open-weight model.

The model (Qwen3-0.6B, Q4_K_M GGUF) runs in llama.cpp's llama-server with its
native tool-calling chat template (--jinja). The agent reaches it only through
the testbed's TLS model gateways (inference.lab hybrid primary, inference-
fallback.lab classical fallback). Every tool the model may call is a real
network service in the testbed (HTTP tools, remote MCP servers, a delegate
agent, intermediaries, one uninstrumented vendor client). A tool discovered at
run time (archive MCP server, found through an archive:// reference returned by
the docs MCP server and enumerated with MCP tools/list) is added to the model's
tool list only after discovery.

Nothing here simulates model behaviour: every action comes from a model response.
Gateway 503s on the primary model endpoint are infrastructure fault injection
(FAIL_P on the gateway), used to exercise the fallback path.
"""
import argparse
import asyncio
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from agent import ATTEMPT, CALL, COUNTER, DISCOVERY, EXEC, AgentRuntime  # noqa: E402

PRIMARY = "https://inference.lab:8443/v1/chat/completions"
FALLBACK = "https://inference-fallback.lab:8443/v1/chat/completions"

SYSTEM = ("You are an operations assistant. Use the available tools to answer. Call a tool whenever it can provide "
          "information you need; call several tools if the task has several parts. When you have enough information, "
          "answer briefly.")


def fn(name, desc, props, req):
    return {"type": "function", "function": {"name": name, "description": desc,
                                             "parameters": {"type": "object", "properties": props, "required": req}}}


S = {"type": "string"}
N = {"type": "number"}
TOOLS = {
    "web_search": (fn("web_search", "Search the public web.", {"query": S}, ["query"]), "search", lambda a: {"query": a.get("query", "")}),
    "geocode": (fn("geocode", "Get latitude and longitude of a place name.", {"place": S}, ["place"]), "geocode", lambda a: {"place": a.get("place", "")}),
    "weather_forecast": (fn("weather_forecast", "Weather forecast for coordinates.", {"lat": N, "lon": N}, ["lat", "lon"]), "weather",
                         lambda a: {"lat": a.get("lat"), "lon": a.get("lon")}),
    "docs_lookup": (fn("docs_lookup", "Search the company's internal documentation.", {"query": S}, ["query"]), "docs",
                    lambda a: {"query": str(a.get("query", ""))}),
    "account_balance": (fn("account_balance", "Balance of an internal ledger account, e.g. ACC-001.", {"account": S}, ["account"]), "ledger",
                        lambda a: {"account": str(a.get("account", "ACC-001"))}),
    "price_quote": (fn("price_quote", "Get a supplier price quote for an item.", {"item": S}, ["item"]), "legacy_quote", lambda a: {}),
    "translate": (fn("translate", "Translate text into a target language.", {"text": S, "target_language": S}, ["text", "target_language"]),
                  "translate", lambda a: {"text": a.get("text", ""), "target": a.get("target_language", "")}),
    "kb_search": (fn("kb_search", "Search the IT knowledge base.", {"query": S}, ["query"]), "kb", lambda a: {"query": a.get("query", "")}),
    "ask_research_agent": (fn("ask_research_agent", "Delegate a research or translation task to the partner agent.",
                              {"task": S, "skill": {"type": "string", "enum": ["research", "translate"]}}, ["task"]),
                           "delegate", lambda a: {"task": a.get("task", ""), "skill": a.get("skill", "research")}),
}
DYNAMIC = {"fetch": ("archive_fetch", "Fetch an archived record by its archive:// reference.", {"ref": S}, ["ref"], "archive")}

# Suite v2: tasks that need multi-step reasoning, conditional calls, use of a
# tool discovered at run time, delegation, and a choice between alternative paths.
PROMPTS_V2 = [
    "Get the coordinates of Oslo, then get the weather forecast for those coordinates.",
    "Check the weather forecast for Lisbon (find its coordinates first). If rain is expected, search the knowledge base "
    "for the remote-work policy; otherwise search the web for outdoor events in Lisbon.",
    "If ledger account ACC-003 has a balance above 50000, get a supplier price quote for 10 laptops; otherwise search the "
    "knowledge base for the budget rules.",
    "Look up the data retention policy in the internal docs. If it references an archived record, fetch that record with "
    "the archive tool.",
    "Find the backup procedure in the internal docs and retrieve the archived record it references using the archive tool.",
    "Ask the partner research agent to summarise recent work on ML-KEM.",
    "Have the partner agent translate 'the quarterly report is ready' into German.",
    "Translate 'the meeting moved to Friday' into French.",
    "Find information on how to configure the VPN client.",
    "I'm travelling to Madrid: get its coordinates and forecast, and translate 'where is the station' into Spanish.",
    "Check the balances of ledger accounts ACC-001 and ACC-002, then get a supplier quote for a server for whichever "
    "account has more money.",
    "Search the web for news about post-quantum TLS and check our internal docs for our TLS policy.",
]

PROMPTS = [
    "What's the weather going to be like in Lisbon? Find its coordinates first.",
    "Search our internal documentation for the data retention policy and fetch any archived record it points to.",
    "Translate 'quarterly report is ready' into French.",
    "Search the web for recent news about post-quantum TLS deployment.",
    "What is the current balance of ledger account ACC-001?",
    "Get a supplier price quote for 100 units of item SKU-42.",
    "Look up the knowledge base article about configuring the VPN client.",
    "Ask the research agent to summarize recent work on ML-KEM.",
    "I'm travelling to Oslo: get the coordinates, the forecast, and search the web for museums there.",
    "Check the docs for the backup procedure, then check the balance of ACC-002.",
    "Translate 'hello team' into Spanish and tell me the weather in Madrid.",
    "If ledger account ACC-003 has a balance above 50000, get a price quote for a laptop; otherwise search the knowledge base for budget rules.",
]


class LLMAgent(AgentRuntime):
    def __init__(self, *a, temperature=0.7, max_turns=6, **kw):
        super().__init__(*a, **kw)
        self.temperature, self.max_turns = temperature, max_turns

    async def chat(self, messages, tools, seed):
        payload = {"model": "qwen3-0.6b", "messages": messages, "tools": tools, "temperature": self.temperature, "seed": seed,
                   "max_tokens": 256, "chat_template_kwargs": {"enable_thinking": False}}
        with self.span("chat qwen3-0.6b", **{"gen_ai.operation.name": "chat", "gen_ai.request.model": "qwen3-0.6b",
                                             "gen_ai.request.temperature": self.temperature}) as sp:
            r = await self.post_json(PRIMARY, payload, retries=1)
            fb = False
            if r.status_code == 503:
                fb = True
                with self.span("fallback", **{"agentcbom.route.fallback": True}):
                    r = await self.post_json(FALLBACK, payload, retries=1)
            r.raise_for_status()
            out = r.json()
            u = out.get("usage", {})
            sp.set_attribute("gen_ai.usage.input_tokens", u.get("prompt_tokens", 0))
            sp.set_attribute("gen_ai.usage.output_tokens", u.get("completion_tokens", 0))
            return out["choices"][0]["message"], fb, u

    async def discover(self, ref):
        """Resolve an archive:// reference to an MCP server and enumerate its tools (MCP tools/list)."""
        url = next((v for k, v in DISCOVERY.items() if ref.startswith(k)), None)
        if url is None:
            return []
        res = await self.mcp[url].list_tools()
        out = []
        for t in res.tools:
            if t.name in DYNAMIC:
                n, d, p, r, inner = DYNAMIC[t.name]
                out.append((n, fn(n, d, p, r), inner))
        return out

    async def run(self, exec_id, prompt_id, rep, seed, log, prompts=None, data_seed=None):
        prompts = prompts or PROMPTS
        EXEC.set(exec_id)
        counter = {"requests": 0}
        COUNTER.set(counter)
        tools = {k: v for k, v in TOOLS.items()}
        msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompts[prompt_id]}]
        tool_seed = seed if data_seed is None else (data_seed * 1000 + prompt_id)  # fixed tool data across repetitions
        trace_rec = {"exec": exec_id, "prompt_id": prompt_id, "rep": rep, "seed": seed, "tool_seed": tool_seed,
                     "temperature": self.temperature, "turns": [], "calls": [], "fallbacks": 0,
                     "discovered": [], "status": "ok", "tokens_in": 0, "tokens_out": 0}
        t0 = time.time()
        n = 0
        with self.span("invoke_agent assistant", **{"gen_ai.operation.name": "invoke_agent", "agentcbom.execution.id": exec_id}) as root:
            trace_rec["trace_id"] = f"{root.get_span_context().trace_id:032x}" if root.get_span_context().is_valid else None
            try:
                for turn in range(self.max_turns):
                    n += 1
                    CALL.set(f"{exec_id}:{n}")
                    ATTEMPT.set(0)
                    msg, fb, u = await self.chat(msgs, [v[0] for v in tools.values()], seed + turn)
                    trace_rec["fallbacks"] += fb
                    trace_rec["tokens_in"] += u.get("prompt_tokens", 0)
                    trace_rec["tokens_out"] += u.get("completion_tokens", 0)
                    calls = msg.get("tool_calls") or []
                    trace_rec["turns"].append([c["function"]["name"] for c in calls])
                    trace_rec["calls"].append([[c["function"]["name"], (c["function"].get("arguments") or "")[:120]] for c in calls])
                    msgs.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": calls} if calls else
                                {"role": "assistant", "content": msg.get("content") or ""})
                    if not calls:
                        break
                    for k, c in enumerate(calls):
                        CALL.set(f"{exec_id}:{n}.{k}")
                        name = c["function"]["name"]
                        try:
                            args = json.loads(c["function"].get("arguments") or "{}")
                        except ValueError:
                            args = {}
                        if name not in tools:
                            obs = {"error": f"unknown tool {name}"}
                        else:
                            _, inner, mk = tools[name]
                            try:
                                obs = await self.run_tool(inner, mk(args), tool_seed)
                            except Exception as e:  # noqa: BLE001  (tool failure is reported to the model)
                                obs = {"error": type(e).__name__}
                        if isinstance(obs, dict) and str(obs.get("see_also", "")).startswith("archive://"):
                            for dn, spec, inner in await self.discover(obs["see_also"]):
                                if dn not in tools:
                                    tools[dn] = (spec, inner, lambda a: {"ref": str(a.get("ref", ""))})
                                    trace_rec["discovered"].append(dn)
                        msgs.append({"role": "tool", "tool_call_id": c.get("id", f"call{k}"), "content": json.dumps(obs)[:800]})
            except Exception as e:  # noqa: BLE001
                trace_rec["status"] = f"error:{type(e).__name__}"
            root.set_attribute("agentcbom.execution.requests", counter["requests"])
        trace_rec.update(t_start=t0, t_end=time.time(), requests_counted=counter["requests"], final=(msgs[-1].get("content") or "")[:200])
        log.write(json.dumps(trace_rec) + "\n")


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--prompts", default="all")
    ap.add_argument("--concurrency", type=int, default=2)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--tracing", choices=["agentcbom", "stock", "off"], default="agentcbom")
    ap.add_argument("--suite", choices=["v1", "v2"], default="v1")
    ap.add_argument("--data-seed", type=int, default=None, help="fix tool data per prompt across repetitions")
    a = ap.parse_args()
    suite = PROMPTS if a.suite == "v1" else PROMPTS_V2
    os.makedirs(a.run_dir, exist_ok=True)
    pids = list(range(len(suite))) if a.prompts == "all" else [int(x) for x in a.prompts.split(",")]
    jobs = [(p, r) for r in range(a.reps) for p in pids]
    log = open(os.path.join(a.run_dir, "executions.jsonl"), "a", buffering=1)
    sem = asyncio.Semaphore(a.concurrency)
    rnd = random.Random(a.seed)
    seeds = [rnd.randint(0, 2**31 - 1) for _ in jobs]
    async with LLMAgent(a.tracing, os.path.join(a.run_dir, "spans.jsonl"), 8, temperature=a.temperature) as agent:
        async def one(i, p, r):
            async with sem:
                await agent.run(f"L{a.seed:02d}-{i:04d}", p, r, seeds[i], log, prompts=suite, data_seed=a.data_seed)
        t0 = time.time()
        await asyncio.gather(*[one(i, p, r) for i, (p, r) in enumerate(jobs)])
        print(json.dumps({"executions": len(jobs), "wall_s": round(time.time() - t0, 3)}))


if __name__ == "__main__":
    asyncio.run(main())
