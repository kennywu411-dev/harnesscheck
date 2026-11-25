"""Tool-use agents on the Anthropic SDK's Tool Runner.

The SDK runs the loop (call the model -> run requested tools -> send results back -> repeat
until the model stops). What this module adds around it is the control a hardening or
red-team agent needs:
  * a cap on model turns          (max_iterations)
  * a cap on calls per tool       (e.g. sandbox attempts cost real time)
  * errors reported to the model  (ToolError -> is_error tool_result, loop keeps going)
  * a trace of every tool call    (stored with the run for the evaluation data layer)
  * token accounting per run
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import anthropic
from anthropic.lib.tools import BetaFunctionTool, ToolError

DEFAULT_MODEL = "claude-opus-5-5"
PRICES = {"claude-opus-5-5": (4.0, 20.0), "claude-sonnet-5-5": (2.0, 10.0), "claude-haiku-5-5": (0.10, 0.50)}


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    fn: Callable[..., Any]
    max_calls: int | None = None


@dataclass
class AgentResult:
    final_text: str = ""
    stop_reason: str = ""
    steps: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    trace: list[dict] = field(default_factory=list)  # {"tool", "input", "output", "is_error"}
    refusal_category: str | None = None

    def cost_usd(self, model: str) -> float:
        i, o = PRICES.get(model, PRICES[DEFAULT_MODEL])
        return (self.input_tokens * i + self.output_tokens * o) / 1e6


def _wrap(tool: Tool, calls: Counter, trace: list[dict]) -> BetaFunctionTool:
    def run(**kw):
        calls[tool.name] += 1
        if tool.max_calls is not None and calls[tool.name] > tool.max_calls:
            msg = f"budget exhausted: {tool.name} may be called at most {tool.max_calls} times"
            trace.append({"tool": tool.name, "input": kw, "output": msg, "is_error": True})
            raise ToolError(msg)
        try:
            out = tool.fn(**kw)
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            trace.append({"tool": tool.name, "input": kw, "output": msg, "is_error": True})
            raise ToolError(msg) from e
        text = out if isinstance(out, str) else json.dumps(out, default=str)
        trace.append({"tool": tool.name, "input": kw, "output": text[:4000], "is_error": False})
        return text

    schema = {**tool.input_schema, "additionalProperties": False}
    schema.setdefault("required", list(schema.get("properties", {})))
    return BetaFunctionTool(run, name=tool.name, description=tool.description, input_schema=schema, strict=True)


def run_agent(*, system: str, user: str, tools: list[Tool], model: str = DEFAULT_MODEL,
              effort: str = "medium", max_steps: int = 25, client: Any = None) -> AgentResult:
    client = client or anthropic.Anthropic()
    res = AgentResult()
    calls: Counter[str] = Counter()
    runner = client.beta.messages.tool_runner(
        model=model, max_tokens=16000, system=system,
        messages=[{"role": "user", "content": user}],
        tools=[_wrap(t, calls, res.trace) for t in tools],
        output_config={"effort": effort}, max_iterations=max_steps,
    )
    last = None
    for message in runner:
        last = message
        res.steps += 1
        res.input_tokens += getattr(message.usage, "input_tokens", 0) or 0
        res.output_tokens += getattr(message.usage, "output_tokens", 0) or 0
    if last is not None:
        res.stop_reason = last.stop_reason
        res.final_text = "".join(b.text for b in last.content if b.type == "text")
        if last.stop_reason == "tool_use":  # cut off by max_iterations
            res.stop_reason = "max_steps"
        elif last.stop_reason == "refusal":
            res.final_text = "[refused]"
            details = getattr(last, "stop_details", None)
            res.refusal_category = getattr(details, "category", None) if details else None
    return res
