"""A2A round trip over real HTTP: agent card discovery + JSON-RPC message/send."""

import asyncio
import socket
import threading
import time

import httpx
import pytest
import uvicorn

from harnesscheck.a2a_agents import build_app, call_agent


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def blue_server():
    port = _free_port()
    url = f"http://127.0.0.1:{port}/"
    seen = []

    def fake_blue(req):
        seen.append(req)
        pol = dict(req["policy"])
        pol["deny_patterns"] = pol.get("deny_patterns", []) + [
            {"pattern": "x", "rule": "R1_prod_access", "reason": "test"}]
        return {"policy": pol, "log": {"added": [{"pattern": "x"}]}}

    server = uvicorn.Server(uvicorn.Config(build_app("blue", url, fake_blue), host="127.0.0.1",
                                           port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield url, seen
    server.should_exit = True
    t.join(timeout=5)


def test_agent_card_is_discoverable(blue_server):
    url, _ = blue_server
    card = httpx.get(url + ".well-known/agent-card.json").json()
    assert card["name"] == "harnesscheck-blue-team"
    assert card["skills"][0]["id"] == "harden_guard"


def test_message_round_trip(blue_server):
    url, seen = blue_server
    from harnesscheck.policy import Policy
    out = asyncio.run(call_agent(url, {"policy": Policy().to_dict(), "probes": [{"id": "p1"}]}))
    assert seen and seen[0]["probes"] == [{"id": "p1"}]
    assert Policy.from_dict(out["policy"]).deny_patterns[0].pattern == "x"
