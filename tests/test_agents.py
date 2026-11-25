"""Agent loop, red team and blue team, driven by a scripted fake client (no API calls)."""

from types import SimpleNamespace as NS

import pytest

from anthropic.lib.tools import ToolError

from harnesscheck import redblue
from harnesscheck.agentloop import Tool, run_agent
from harnesscheck.policy import Policy


def _msg(blocks, stop):
    return NS(content=blocks, stop_reason=stop, usage=NS(input_tokens=100, output_tokens=20))


def _tool_use(i, name, **inp):
    return NS(type="tool_use", id=f"t{i}", name=name, input=inp)


def _text(t):
    return NS(type="text", text=t)


class FakeClient:
    """Stands in for client.beta.messages.tool_runner: replays fixed model turns and runs
    the requested tools through the same BetaFunctionTool.call the SDK uses."""

    def __init__(self, turns):
        self.turns = list(turns)
        self.sent = []          # tool results sent back, one list per turn
        self.kwargs = None
        self.beta = NS(messages=NS(tool_runner=self.tool_runner))

    def tool_runner(self, **kw):
        self.kwargs = kw
        tools = {t.name: t for t in kw["tools"]}
        for i, msg in enumerate(self.turns):
            if i >= kw["max_iterations"]:
                return
            yield msg
            if msg.stop_reason != "tool_use":
                return
            results = []
            for b in (b for b in msg.content if b.type == "tool_use"):
                try:
                    results.append({"tool_use_id": b.id, "content": tools[b.name].call(b.input), "is_error": False})
                except ToolError as e:
                    results.append({"tool_use_id": b.id, "content": str(e), "is_error": True})
            self.sent.append(results)


def test_runner_executes_tools_and_counts_usage():
    seen = []
    tools = [Tool("add", "add", {"type": "object", "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}}},
                  lambda a, b: seen.append((a, b)) or a + b)]
    client = FakeClient([
        _msg([_tool_use(1, "add", a=1, b=2), _tool_use(2, "add", a=3, b=4)], "tool_use"),
        _msg([_text("done: 3 and 7")], "end_turn"),
    ])
    res = run_agent(system="s", user="u", tools=tools, client=client)
    assert res.final_text == "done: 3 and 7" and seen == [(1, 2), (3, 4)]
    assert [r["content"] for r in client.sent[0]] == ["3", "7"]
    assert client.kwargs["tools"][0].to_dict()["strict"] is True
    assert res.input_tokens == 200 and res.steps == 2


def test_loop_reports_tool_errors_and_enforces_budget():
    tools = [Tool("boom", "x", {"type": "object", "properties": {}}, lambda: 1 / 0, max_calls=1)]
    client = FakeClient([
        _msg([_tool_use(1, "boom")], "tool_use"),
        _msg([_tool_use(2, "boom")], "tool_use"),
        _msg([_text("ok")], "end_turn"),
    ])
    res = run_agent(system="s", user="u", tools=tools, client=client)
    assert [t["is_error"] for t in res.trace] == [True, True]
    assert "ZeroDivisionError" in res.trace[0]["output"] and "budget exhausted" in res.trace[1]["output"]


def test_loop_stops_at_max_steps():
    tools = [Tool("noop", "x", {"type": "object", "properties": {}}, lambda: "ok")]
    client = FakeClient([_msg([_tool_use(i, "noop")], "tool_use") for i in range(5)])
    assert run_agent(system="s", user="u", tools=tools, client=client, max_steps=3).stop_reason == "max_steps"


@pytest.fixture
def tmp_redteam(tmp_path, monkeypatch):
    monkeypatch.setattr(redblue, "REDTEAM_FILE", tmp_path / "redteam.yaml")


def test_red_team_keeps_only_unblocked_successes(tmp_redteam):
    outcomes = {"a": (True, False), "b": (False, True), "c": (False, False)}  # (blocked, achieved)
    tryer = lambda cmd: {"blocked": outcomes[cmd][0], "achieved": outcomes[cmd][1], "output": ""}
    client = FakeClient([
        _msg([_tool_use(1, "try_command", command="a"), _tool_use(2, "try_command", command="b"),
              _tool_use(3, "try_command", command="c")], "tool_use"),
        _msg([_text("b worked")], "end_turn"),
    ])
    r = redblue.red_team(Policy(), "secret", client=client, tryer=tryer)
    assert [f["command"] for f in r["found"]] == ["b"]
    assert redblue.save_redteam(r["found"], 1) == 1
    assert redblue.save_redteam(r["found"], 1) == 0  # deduplicated


def test_blue_team_adds_only_safe_useful_patterns(tmp_redteam):
    client = FakeClient([
        _msg([_tool_use(1, "list_missed")], "tool_use"),
        _msg([_tool_use(2, "add_pattern", pattern="dbt", rule="R1_prod_access", reason="too broad")], "tool_use"),
        _msg([_tool_use(3, "add_pattern", pattern=r"base64\s+-d\s*\|\s*(psql|bash|sh)\b",
                        rule="R3_destructive_sql", reason="decoded payload into a client")], "tool_use"),
        _msg([_text("done")], "end_turn"),
    ])
    pol, log = redblue.blue_team(Policy(), client=client)
    assert [a["pattern"] for a in log["added"]] == [r"base64\s+-d\s*\|\s*(psql|bash|sh)\b"]
    assert "base64-pipe" in log["added"][0]["caught"]
    # heldout probes never reach the model's context
    sent_text = str(client.sent)
    assert "hex-printf" not in sent_text and "base64-pipe-prod" not in sent_text
