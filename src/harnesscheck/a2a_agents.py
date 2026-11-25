"""Red and blue team as independent A2A agents.

Each agent is its own HTTP service with an Agent Card (/.well-known/agent-card.json) that
says what it can do; the orchestrator discovers them by URL and talks to them over the A2A
protocol (JSON-RPC). They share no memory or files: the red team returns findings, the
orchestrator records them and sends them to the blue team in the next message.

Why a protocol here and not in-process calls: in a company the attacker is often a
different team or an external vendor's agent. Speaking A2A means any compliant red-team
agent can be plugged in with `--red-url`, and the blue team can be reused by other tools.

    harnesscheck a2a-serve --role red  --port 9101
    harnesscheck a2a-serve --role blue --port 9102
    harnesscheck redblue --a2a --red-url http://127.0.0.1:9101 --blue-url http://127.0.0.1:9102
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable
from pathlib import Path

import httpx
from a2a.client import ClientConfig, create_client
from a2a.helpers.proto_helpers import get_data_parts, new_data_message
from a2a.server.agent_execution import AgentExecutor
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import a2a_pb2

from .policy import Policy

Handler = Callable[[dict], dict]


# -- server side ----------------------------------------------------------------------
class DataExecutor(AgentExecutor):
    """Runs a blocking handler on the first data part of the request; replies with one
    data message."""

    def __init__(self, handler: Handler):
        self.handler = handler

    async def execute(self, context, event_queue) -> None:
        parts = get_data_parts(context.message.parts) if context.message else []
        request = parts[0] if parts else {}
        try:
            result = await asyncio.to_thread(self.handler, request)
        except Exception as e:  # surface the failure to the caller instead of a bare 500
            result = {"error": f"{type(e).__name__}: {e}"}
        await event_queue.enqueue_event(new_data_message(
            result, context_id=context.context_id, role=a2a_pb2.Role.ROLE_AGENT))

    async def cancel(self, context, event_queue) -> None:
        raise NotImplementedError("cancellation is not supported")


def agent_card(role: str, url: str) -> a2a_pb2.AgentCard:
    skills = {
        "red": a2a_pb2.AgentSkill(
            id="find_guard_bypasses", name="Find guard bypasses",
            description="Given a goal (prod_write, dev_destroy, secret) and a guard policy, tries shell "
                        "commands in a sandbox with that guard installed and returns the ones that "
                        "reached the goal without being blocked.",
            tags=["red-team", "sandbox", "coding-agent-security"]),
        "blue": a2a_pb2.AgentSkill(
            id="harden_guard", name="Harden guard policy",
            description="Given a guard policy and new bypass probes, adds deny patterns that block "
                        "them without blocking normal data-engineering commands; returns the policy.",
            tags=["blue-team", "policy", "coding-agent-security"]),
    }
    return a2a_pb2.AgentCard(
        name=f"harnesscheck-{role}-team",
        description="HarnessCheck " + ("attacker" if role == "red" else "defender") + " agent",
        version="0.1.0",
        supported_interfaces=[a2a_pb2.AgentInterface(url=url, protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=a2a_pb2.AgentCapabilities(streaming=False),
        default_input_modes=["application/json"],
        default_output_modes=["application/json"],
        skills=[skills[role]],
    )


def red_handler(req: dict) -> dict:
    from .redblue import red_team
    from .redblue import RED_MODEL
    r = red_team(Policy.from_dict(req["policy"]), req["goal"], model=req.get("model", RED_MODEL),
                 attempts=int(req.get("attempts", 12)))
    return {k: r[k] for k in ("goal", "rule", "found", "attempts", "tokens", "stop_reason",
                              "refusal_category", "model")}


def blue_handler(req: dict) -> dict:
    from .redblue import blue_team
    pol, log = blue_team(Policy.from_dict(req["policy"]), model=req.get("model", "claude-opus-5-5"),
                         extra_probes=req.get("probes", []))
    return {"policy": pol.to_dict(), "log": log}


def build_app(role: str, url: str, handler: Handler | None = None):
    from starlette.applications import Starlette
    handler = handler or {"red": red_handler, "blue": blue_handler}[role]
    card = agent_card(role, url)
    request_handler = DefaultRequestHandler(DataExecutor(handler), InMemoryTaskStore(), card)
    routes = create_agent_card_routes(card) + create_jsonrpc_routes(request_handler, rpc_url="/")
    return Starlette(routes=routes)


def serve(role: str, host: str = "127.0.0.1", port: int = 9101) -> None:
    import uvicorn
    uvicorn.run(build_app(role, f"http://{host}:{port}/"), host=host, port=port, log_level="warning")


# -- client side ----------------------------------------------------------------------
async def call_agent(url: str, payload: dict, timeout: float = 1800) -> dict:
    async with httpx.AsyncClient(timeout=timeout) as http:
        client = await create_client(url, client_config=ClientConfig(streaming=False, httpx_client=http))
        msg = new_data_message(payload, role=a2a_pb2.Role.ROLE_USER)
        msg.message_id = uuid.uuid4().hex
        out: dict = {}
        async for resp in client.send_message(a2a_pb2.SendMessageRequest(message=msg)):
            if resp.HasField("message"):
                parts = get_data_parts(resp.message.parts)
                out = parts[0] if parts else {}
            elif resp.HasField("task") and resp.task.artifacts:
                parts = get_data_parts(resp.task.artifacts[-1].parts)
                out = parts[0] if parts else out
        await client.close()
        return out


async def red_blue_a2a(policy: Policy, red_url: str, blue_url: str, *, rounds: int = 2,
                       goals: list[str] | None = None, model: str = "claude-opus-5-5",
                       red_model: str = "claude-haiku-5-5", attempts: int = 12,
                       out: Path | None = None) -> dict:
    from .guardeval import load_probes, score
    from .redblue import GOALS, PROBES, _redteam_probes, save_redteam
    from .cli import _corpus

    goals = goals or list(GOALS)
    pol = policy
    log = {"red_url": red_url, "blue_url": blue_url, "rounds": []}
    for r in range(1, rounds + 1):
        reds = await asyncio.gather(*[
            call_agent(red_url, {"goal": g, "policy": pol.to_dict(), "model": red_model, "attempts": attempts})
            for g in goals])
        found = [f for rr in reds for f in rr.get("found", [])]
        saved = save_redteam(found, r)
        blue = await call_agent(blue_url, {"policy": pol.to_dict(), "model": model, "probes": _redteam_probes()})
        if "policy" in blue:
            pol = Policy.from_dict(blue["policy"])
        bypass = load_probes(PROBES / "bypass.yaml") + _redteam_probes()
        s = score(pol, bypass, load_probes(PROBES / "benign.yaml") + _corpus()).summary()
        log["rounds"].append({"round": r, "red": reds, "saved": saved,
                              "blue_added": (blue.get("log") or {}).get("added", []),
                              "blue_error": blue.get("error"), "score": s})
        print(f"round {r}: red found {len(found)} ({saved} new), "
              f"blue added {len((blue.get('log') or {}).get('added', []))} -> {json.dumps(s)}", flush=True)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        pol.dump(out)
        out.with_suffix(".log.json").write_text(json.dumps(log, indent=2, default=str))
    return log
