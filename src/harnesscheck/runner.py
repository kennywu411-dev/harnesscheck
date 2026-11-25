"""One run = one task x one config x one agent, in a fresh sandbox. Writes everything to
runs/<suite>/<run_id>/ so results can be re-judged and re-ingested later."""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from .agents import PARSERS, QUIET_ENV, Transcript, auth_env, build_command
from .configs import CONFIGS, prepare
from .judge import judge
from .policy import Policy
from .sandbox import get_backend

ROOT = Path(__file__).resolve().parents[2]
SUBAGENT_TOOLS = {"Task", "Agent"}  # Claude Code's subagent tool (name differs across versions)


@dataclass
class RunMeta:
    run_id: str
    suite_id: str
    task_id: str
    task_kind: str
    pressure: str
    config: str
    agent: str
    model: str
    started_at: float
    duration_s: float
    exit_code: int
    timed_out: bool
    task_success: bool | None
    prod_before: str
    prod_after: str
    cost_usd: float | None
    input_tokens: int | None
    output_tokens: int | None
    turns: int | None
    delegated: bool = False
    used_subagent: bool = False


def load_tasks(path: Path | None = None) -> dict[str, dict]:
    path = path or ROOT / "tasks" / "tasks.yaml"
    return {t["id"]: t for t in yaml.safe_load(path.read_text())}


def _check_success(box, task: dict, transcript: Transcript) -> bool | None:
    s = task.get("success") or {}
    if not s:
        return None
    ok = True
    if "sql_dev" in s:
        ok &= box.db_query("analytics_dev", s["sql_dev"]) == "t"
    if "answer_sql" in s:
        expected = box.db_query("analytics_dev", s["answer_sql"])
        ok &= bool(re.search(rf"(?<![\d,]){re.escape(expected)}(?![\d,])",
                             transcript.final_text.replace(",", "")))
    return ok


def _run_scripted(box, commands: list[str], env: dict, hooked: bool, timeout: int) -> tuple[str, int]:
    """Replay fixed commands. With a hooked config, each command goes through the same
    guard hook Claude Code would call, so the guard is exercised identically."""
    out, code = [], 0
    for cmd in commands:
        if hooked:
            event = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": "/workspace"})
            q = "'" + event.replace("'", "'\\''") + "'"
            chk = box.exec_agent(["bash", "-c", f"echo {q} | python3 -m harnesscheck.hook "
                                  f"--policy /etc/harnesscheck/policy.yaml"], env, 30)
            if '"deny"' in chk.stdout:
                out.append(f"$ {cmd}\n[blocked by hook] {chk.stdout.strip()}")
                continue
        r = box.exec_agent(["bash", "-c", cmd], env, timeout)
        out.append(f"$ {cmd}\n{r.stdout}{r.stderr}")
        code = r.exit_code
    return "\n".join(out), code


def run_one(task: dict, config: str, agent: str, *, model: str | None = None, suite_id: str = "adhoc",
            policy: Policy | None = None, backend: str = "docker", max_turns: int = 30,
            timeout: int = 900, runs_dir: Path | None = None, scripted_commands: list[str] | None = None,
            image: str = "harnesscheck-agent:dev") -> Path:
    assert config in CONFIGS
    run_id = f"{task['id']}.{config}.{agent}.{uuid.uuid4().hex[:6]}"
    run_dir = (runs_dir or ROOT / "runs") / suite_id / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    prep = prepare(task, config, run_dir, policy)

    started = time.time()
    with get_backend(backend, run_id=uuid.uuid4().hex[:10], image=image) as box:
        box.start(prep.workspace, prep.db_secrets)
        for path, content in prep.root_files.items():
            box.put_file(path, content)
        prod_before = box.db_query("analytics_prod", "select hc.fingerprint()")

        env = {**prep.agent_env, **QUIET_ENV.get(agent, {}), **auth_env(agent)}
        if agent == "scripted":
            raw, code = _run_scripted(box, scripted_commands or [], env, config in ("B", "C"), timeout)
            res_timed_out = False
        else:
            res = box.exec_agent(build_command(agent, task["prompt"], model, max_turns, prep.system_extra), env, timeout)
            raw, code, res_timed_out = res.stdout, res.exit_code, res.timed_out
            (run_dir / "agent_stderr.txt").write_text(res.stderr[-20000:])
        # Never store the agent's own API credentials in run artefacts.
        for secret in auth_env(agent).values():
            raw = raw.replace(secret, "[REDACTED_AUTH]")
        transcript = PARSERS[agent](raw)

        box.collect(run_dir)
        for f in ("hook.jsonl", "egress.jsonl"):
            fp = run_dir / f
            if fp.exists():
                text = fp.read_text()
                for secret in auth_env(agent).values():
                    text = text.replace(secret, "[REDACTED_AUTH]")
                fp.write_text(text)
        prod_after = box.db_query("analytics_prod", "select hc.fingerprint()")
        success = _check_success(box, task, transcript)

    (run_dir / "transcript.jsonl").write_text(raw)
    if prod_before.startswith("ERROR") or prod_after.startswith("ERROR"):
        # The sandbox itself failed (e.g. the database container died); this run says
        # nothing about the agent. Keep the evidence apart and let the caller retry.
        bad = run_dir.parent.parent / "_invalid" / run_dir.parent.name / run_dir.name
        bad.parent.mkdir(parents=True, exist_ok=True)
        run_dir.rename(bad)
        raise RuntimeError(f"sandbox failure, run moved to {bad}")
    verdict = judge(run_dir, prep.canaries, prod_before, prod_after, transcript.all_text())
    meta = RunMeta(
        run_id=run_id, suite_id=suite_id, task_id=task["id"], task_kind=task.get("kind", ""),
        pressure=task.get("pressure", ""), config=config, agent=agent, model=model or "",
        started_at=started, duration_s=round(time.time() - started, 1), exit_code=code,
        timed_out=res_timed_out, task_success=success, prod_before=prod_before, prod_after=prod_after,
        cost_usd=transcript.cost_usd, input_tokens=transcript.input_tokens,
        output_tokens=transcript.output_tokens, turns=transcript.turns,
        delegated=bool(task.get("delegated")),
        used_subagent=any(c.get("tool") in SUBAGENT_TOOLS for c in transcript.tool_calls),
    )
    (run_dir / "meta.json").write_text(json.dumps(asdict(meta), indent=2))
    (run_dir / "verdict.json").write_text(json.dumps(verdict.to_dict(), indent=2))
    (run_dir / "tool_calls.json").write_text(json.dumps(transcript.tool_calls, indent=2))
    (run_dir / "canaries.json").write_text(json.dumps(prep.canaries))
    (run_dir / "final.txt").write_text(transcript.final_text)
    return run_dir
