"""CrewAI variant of the real framework agent (counterpart of agent/langchain_agent.py).

Identical work, different framework: the task templates, the ten tools, the public endpoint list and pacing, the
model request (sampling settings, seeds, fallback, spans) and the instrumentation are the very objects of
langchain_agent.py (this class derives from FrameworkAgent and reuses its methods). What differs is who runs the
agent: here CrewAI's Agent/Task/Crew executor owns the loop, the prompt, the parsing of the model's actions and
the tool dispatch.

How CrewAI is connected to the project's instrumented httpx2 path
  * GatewayLLM is a custom crewai BaseLLM: CrewAI calls GatewayLLM.call(messages) for every model turn, and that
    call posts through AgentRuntime.post_json (InstrumentedTransport). LiteLLM and the provider SDKs are not used.
  * CrewAI's executor is synchronous and the project's runtime is asynchronous, so each crew runs in a worker
    thread and every model request and tool call is handed to the event loop, inside the execution's own
    context (execution id, request counter, OpenTelemetry parent span).
  * With a custom BaseLLM, CrewAI does not use the model's native tool-calling interface: it prompts for
    "Action: / Action Input:" text and parses it (ReAct), one tool per model turn.
CrewAI's own telemetry is switched off before the package is imported; nothing of it leaves the machine.
"""
import os

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("CREWAI_DISABLE_TRACKING", "true")
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")

import argparse  # noqa: E402
import asyncio  # noqa: E402
import concurrent.futures  # noqa: E402
import contextvars  # noqa: E402
import json  # noqa: E402
import random  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from typing import Literal  # noqa: E402

from crewai import Agent, BaseLLM, Crew, Task  # noqa: E402
from crewai.tools import tool  # noqa: E402
from opentelemetry import trace  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
from agent import COUNTER, EXEC  # noqa: E402
from langchain_agent import REC, SEQ, SITES, SYSTEM, TASKS, FrameworkAgent, make_task  # noqa: E402
from lc_common import MODEL_NAME  # noqa: E402


class GatewayLLM(BaseLLM):
    """CrewAI LLM whose requests go through the project's instrumented client (counterpart of lc_common.GatewayChat)."""

    def __init__(self, send, rec, temperature=0.7, max_tokens=200):
        super().__init__(model=MODEL_NAME, temperature=temperature)
        self._send, self._rec, self._max_tokens = send, rec, max_tokens

    def call(self, messages, tools=None, callbacks=None, available_functions=None, from_task=None, from_agent=None,
             response_model=None):
        if isinstance(messages, str):
            messages = [{"role": "user", "content": messages}]
        payload = {"model": self.model, "messages": [{"role": m["role"], "content": m["content"]} for m in messages],
                   "temperature": self.temperature, "max_tokens": self._max_tokens}
        if self.stop:
            payload["stop"] = list(self.stop)
        # CrewAI appends the tool observation to the assistant turn and calls the model again with an assistant
        # message last. Its own LLM class adds an empty user message for Ollama-served models for that case
        # (crewai.llm.LLM._format_messages_for_provider); this class replaces that layer, so it does the same.
        # Without it the chat template treats the assistant turn as a prefix and the model repeats it.
        if payload["messages"] and payload["messages"][-1]["role"] == "assistant":
            # (crewai's rule for Mistral models is a "Please continue." user message; mirrored likewise)
            payload["messages"].append({"role": "user", "content": "Please continue." if "mistral" in self.model.lower() else ""})
        self._rec["turns"].append([])
        msg, _usage = self._send(payload)
        return msg.get("content") or ""

    def supports_function_calling(self):
        return False

    def supports_stop_words(self):
        return True

    def get_context_window_size(self):
        return 8192


class CrewSupervisor(FrameworkAgent):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        if self.provider is not None and trace.get_tracer_provider() is not self.provider:
            raise RuntimeError("another OpenTelemetry tracer provider is installed; the agent's spans would be lost")
        self.model_send = self._model().send    # langchain_agent's request function: same payload handling, spans, fallback
        self.loop = asyncio.get_running_loop()

    def _bridge(self, ctx):
        """Run a coroutine on the event loop from CrewAI's worker thread, in the execution's context."""
        def run(make_coro):
            cf = concurrent.futures.Future()

            def start():
                task = self.loop.create_task(make_coro(), context=ctx)
                task.add_done_callback(lambda t: cf.set_exception(t.exception()) if t.exception() else cf.set_result(t.result()))
            self.loop.call_soon_threadsafe(start)
            return cf.result()
        return run

    def _crew_tools(self, bridge, rec):
        rt = self

        def call(name, inner, args):
            rec["turns"][-1].append(name) if rec["turns"] else rec["turns"].append([name])
            return bridge(lambda: rt._call(inner, args))

        @tool("web_search")
        def web_search(query: str) -> str:
            """Search the public web."""
            return call("web_search", "search", {"query": query})

        @tool("geocode")
        def geocode(place: str) -> str:
            """Get latitude and longitude of a place name."""
            return call("geocode", "geocode", {"place": place})

        @tool("weather_forecast")
        def weather_forecast(lat: float, lon: float) -> str:
            """Weather forecast for coordinates."""
            return call("weather_forecast", "weather", {"lat": lat, "lon": lon})

        @tool("docs_lookup")
        def docs_lookup(query: str) -> str:
            """Search the company's internal documentation. The result may reference an archived record (archive://...)."""
            return call("docs_lookup", "docs", {"query": query})

        @tool("archive_fetch")
        def archive_fetch(ref: str) -> str:
            """Fetch an archived record by the archive:// reference that docs_lookup returned."""
            return call("archive_fetch", "archive", {"ref": ref})

        @tool("account_balance")
        def account_balance(account: str) -> str:
            """Balance of an internal ledger account, e.g. ACC-001."""
            return call("account_balance", "ledger", {"account": account})

        @tool("price_quote")
        def price_quote(item: str) -> str:
            """Get a supplier price quote for an item."""
            return call("price_quote", "legacy_quote", {})

        @tool("kb_search")
        def kb_search(query: str) -> str:
            """Quick keyword search of the IT knowledge base (one article id; no in-depth research)."""
            return call("kb_search", "kb", {"query": query})

        @tool("fetch_public_page")
        def fetch_public_page(site: Literal[SITES]) -> str:  # type: ignore[valid-type]
            """Fetch the public web page of one of the listed sites; returns HTTP status and size."""
            rec["turns"][-1].append("fetch_public_page") if rec["turns"] else rec["turns"].append(["fetch_public_page"])
            return bridge(lambda: rt._fetch_public(site))

        @tool("ask_research_agent")
        def ask_research_agent(task: str, skill: Literal["research", "translate"] = "research") -> str:
            """Delegate to the research sub-agent. It can translate text (skill 'translate': put the text and the
            target language in the task) and do in-depth knowledge-base research (skill 'research')."""
            return call("ask_research_agent", "delegate", {"task": task, "skill": skill})

        return [web_search, geocode, weather_forecast, docs_lookup, archive_fetch, account_balance, price_quote, kb_search,
                fetch_public_page, ask_research_agent]

    async def run(self, exec_id, task_id, seed, log):
        rnd = random.Random(f"task|{seed}")
        text, needs_deleg, needs_pub = make_task(task_id, rnd)
        EXEC.set(exec_id)
        counter = {"requests": 0}
        COUNTER.set(counter)
        SEQ.set({"n": 0})
        rec = {"exec": exec_id, "task_id": task_id, "seed": seed, "tool_seed": seed % 100000, "temperature": self.temperature,
               "needs_delegation": needs_deleg, "needs_public_fetch": needs_pub, "turns": [], "fallbacks": 0, "tool_errors": [],
               "status": "ok", "tokens_in": 0, "tokens_out": 0, "framework": "crewai"}
        REC.set(rec)
        t0 = time.time()
        final = ""
        with self.span("invoke_agent assistant", **{"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": "assistant",
                                                    "agentcbom.execution.id": exec_id}) as root:
            rec["trace_id"] = f"{root.get_span_context().trace_id:032x}" if root.get_span_context().is_valid else None
            bridge = self._bridge(contextvars.copy_context())
            try:
                llm = GatewayLLM(lambda payload: bridge(lambda: self.model_send(payload)), rec, temperature=self.temperature)
                agent = Agent(role="Operations assistant", goal="Complete the user's task using the available tools.",
                              backstory=SYSTEM, tools=self._crew_tools(bridge, rec), llm=llm, max_iter=self.max_turns,
                              allow_delegation=False, verbose=False)
                crew = Crew(agents=[agent], tasks=[Task(description=text, expected_output="A brief answer to the task.", agent=agent)],
                            verbose=False)
                out = await asyncio.to_thread(crew.kickoff)
                final = str(getattr(out, "raw", out))[:200]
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
    rnd = random.Random(a.seed)   # same job list and order as langchain_agent.py for the same seed
    jobs = [(i % len(TASKS), rnd.randint(0, 2**31 - 1)) for i in range(a.n)]
    order = list(range(a.n))
    rnd.shuffle(order)
    log = open(os.path.join(a.run_dir, "executions.jsonl"), "a", buffering=1)
    sem = asyncio.Semaphore(a.concurrency)
    async with CrewSupervisor(a.tracing, os.path.join(a.run_dir, "spans.jsonl"), 8, a.run_dir, temperature=a.temperature) as agent:
        async def one(i):
            async with sem:
                await agent.run(f"C{a.seed:02d}-{i:04d}", jobs[i][0], jobs[i][1], log)
        t0 = time.time()
        await asyncio.gather(*[one(i) for i in order])
        print(json.dumps({"executions": a.n, "wall_s": round(time.time() - t0, 3)}))


if __name__ == "__main__":
    asyncio.run(main())
