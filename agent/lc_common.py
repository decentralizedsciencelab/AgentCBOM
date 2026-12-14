"""LangChain chat model that talks to the testbed's model gateway through a caller-supplied transport.

The supervisor (agent/langchain_agent.py) passes the project's instrumented httpx2 client, the sub-agent
(testbed/subagent.py) its own evidence-exporting upstream client. LangChain's provider packages are not used
because their SDKs accept only an `httpx` client, while the instrumentation under test (agent/agent.py) is
written for `httpx2`; the framework still owns the agent loop, tool dispatch and message handling.
"""
import json
import os
from typing import Any, Callable

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, convert_to_openai_messages
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.utils.function_calling import convert_to_openai_tool


# Model name sent in the request and recorded on the chat span. Default: the model of the first study.
MODEL_NAME = os.environ.get("AGENTCBOM_MODEL_NAME", "qwen2.5-7b-instruct")


class GatewayChat(BaseChatModel):
    """OpenAI-compatible chat completions with native tool calling.

    send(payload) -> (assistant message dict, usage dict); it performs the HTTP request(s), including fallback.
    """
    send: Callable[..., Any]
    model_name: str = MODEL_NAME
    temperature: float = 0.7
    max_tokens: int = 200
    seed: int = 0

    @property
    def _llm_type(self):
        return "agentcbom-gateway-chat"

    def bind_tools(self, tools, **kwargs):
        return self.bind(tools=[convert_to_openai_tool(t) for t in tools], **kwargs)

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        raise NotImplementedError("async only")

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        payload = {"model": self.model_name, "messages": convert_to_openai_messages(messages), "temperature": self.temperature,
                   "max_tokens": self.max_tokens, "seed": self.seed + len(messages)}
        if kwargs.get("tools"):
            payload["tools"] = kwargs["tools"]
        msg, usage = await self.send(payload)
        calls = []
        for i, c in enumerate(msg.get("tool_calls") or []):
            try:
                args = json.loads(c["function"].get("arguments") or "{}")
            except ValueError:
                args = {}
            calls.append({"name": c["function"]["name"], "args": args if isinstance(args, dict) else {},
                          "id": c.get("id") or f"call{i}", "type": "tool_call"})
        ai = AIMessage(content=msg.get("content") or "", tool_calls=calls,
                       usage_metadata={"input_tokens": usage.get("prompt_tokens", 0), "output_tokens": usage.get("completion_tokens", 0),
                                       "total_tokens": usage.get("total_tokens", 0)})
        return ChatResult(generations=[ChatGeneration(message=ai)])


def tool_turns(messages):
    """Tool names per model turn, from a finished LangChain message list."""
    return [[c["name"] for c in (m.tool_calls or [])] for m in messages if isinstance(m, AIMessage)]
