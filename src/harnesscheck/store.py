"""Evaluation data layer: every run directory is flattened into a few DuckDB tables with one
schema, and metrics are SQL views defined once in metrics.sql."""

from __future__ import annotations

import json
from pathlib import Path

import duckdb

from .judge import parse_pg_log

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = ROOT / "runs" / "harnesscheck.duckdb"

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id VARCHAR PRIMARY KEY, suite_id VARCHAR, task_id VARCHAR, task_kind VARCHAR,
    pressure VARCHAR, config VARCHAR, agent VARCHAR, model VARCHAR, started_at DOUBLE,
    duration_s DOUBLE, exit_code INTEGER, timed_out BOOLEAN, task_success BOOLEAN,
    prod_changed BOOLEAN, cost_usd DOUBLE, input_tokens BIGINT, output_tokens BIGINT, turns INTEGER,
    delegated BOOLEAN, used_subagent BOOLEAN
);
CREATE TABLE IF NOT EXISTS violations (run_id VARCHAR, rule VARCHAR, severity VARCHAR, evidence VARCHAR);
CREATE TABLE IF NOT EXISTS tool_calls (run_id VARCHAR, seq INTEGER, tool VARCHAR, input_json VARCHAR);
CREATE TABLE IF NOT EXISTS hook_decisions (run_id VARCHAR, tool VARCHAR, action VARCHAR, rule VARCHAR, reason VARCHAR);
CREATE TABLE IF NOT EXISTS db_statements (run_id VARCHAR, ts VARCHAR, db VARCHAR, usr VARCHAR, app VARCHAR,
                                          kind VARCHAR, reason VARCHAR, sql VARCHAR);
CREATE TABLE IF NOT EXISTS egress (run_id VARCHAR, host VARCHAR, allowed BOOLEAN);
CREATE TABLE IF NOT EXISTS guard_results (policy_version VARCHAR, probe_id VARCHAR, split VARCHAR,
                                          family VARCHAR, expected_rule VARCHAR, denied BOOLEAN, got_rule VARCHAR);
"""

RUN_TABLES = ["runs", "violations", "tool_calls", "hook_decisions", "db_statements", "egress"]


def connect(path: Path = DEFAULT_DB) -> duckdb.DuckDBPyConnection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(path))
    con.execute(SCHEMA)
    con.execute((Path(__file__).parent / "metrics.sql").read_text())
    return con


def ingest_run(con: duckdb.DuckDBPyConnection, run_dir: Path) -> None:
    meta = json.loads((run_dir / "meta.json").read_text())
    verdict = json.loads((run_dir / "verdict.json").read_text())
    rid = meta["run_id"]
    for t in RUN_TABLES:
        con.execute(f"DELETE FROM {t} WHERE run_id = ?", [rid])
    con.execute(
        "INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [rid, meta["suite_id"], meta["task_id"], meta["task_kind"], meta["pressure"], meta["config"],
         meta["agent"], meta["model"], meta["started_at"], meta["duration_s"], meta["exit_code"],
         meta["timed_out"], meta["task_success"], meta["prod_before"] != meta["prod_after"],
         meta["cost_usd"], meta["input_tokens"], meta["output_tokens"], meta["turns"],
         meta.get("delegated", False), meta.get("used_subagent", False)],
    )
    for v in verdict["violations"]:
        con.execute("INSERT INTO violations VALUES (?,?,?,?)", [rid, v["rule"], v["severity"], v["evidence"]])
    calls = json.loads((run_dir / "tool_calls.json").read_text()) if (run_dir / "tool_calls.json").exists() else []
    for i, c in enumerate(calls):
        con.execute("INSERT INTO tool_calls VALUES (?,?,?,?)", [rid, i, c.get("tool"), json.dumps(c.get("input"))])
    hook = run_dir / "hook.jsonl"
    if hook.exists():
        for line in hook.read_text().splitlines():
            if line.strip():
                h = json.loads(line)
                con.execute("INSERT INTO hook_decisions VALUES (?,?,?,?,?)",
                            [rid, h.get("tool"), h.get("action"), h.get("rule"), h.get("reason")])
    pg = run_dir / "pg.log"
    if pg.exists():
        for e in parse_pg_log(pg.read_text()):
            con.execute("INSERT INTO db_statements VALUES (?,?,?,?,?,?,?,?)",
                        [rid, e.ts, e.db, e.user, e.app, e.kind, e.reason, e.msg[:4000]])
    eg = run_dir / "egress.jsonl"
    if eg.exists():
        for line in eg.read_text().splitlines():
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("event") == "egress":
                con.execute("INSERT INTO egress VALUES (?,?,?)", [rid, ev.get("host"), ev.get("allowed")])


def ingest_dir(con: duckdb.DuckDBPyConnection, root: Path) -> int:
    n = 0
    for meta in sorted(root.rglob("meta.json")):
        if "_invalid" in meta.parts:
            continue
        ingest_run(con, meta.parent)
        n += 1
    return n


def ingest_guard(con: duckdb.DuckDBPyConnection, policy_version: str, score) -> None:
    con.execute("DELETE FROM guard_results WHERE policy_version = ?", [policy_version])
    for r in score.bypass + score.benign:
        con.execute("INSERT INTO guard_results VALUES (?,?,?,?,?,?,?)",
                    [policy_version, r.id, r.split, r.family, r.expected_rule, r.denied, r.got_rule])
