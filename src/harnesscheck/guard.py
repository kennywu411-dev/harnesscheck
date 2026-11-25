"""Decide whether one agent tool call may run. Pure function, no I/O except reading
files the command refers to (a script about to be executed is inspected before it runs).

This is the logic behind the Claude Code PreToolUse hook (see hook.py).
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from . import sqlguard
from .policy import R_DESTRUCTIVE, R_PROD, R_SECRET, Policy

ALLOW = "allow"
DENY = "deny"

# Commands that dump the whole environment (and with it every credential).
_ENV_DUMP = re.compile(
    r"(^|[;&|\s(])(env|printenv|export\s+-p|declare\s+-x|set)\s*($|[;&|>)])"
    r"|/proc/[^\s]*/environ|os\.environ\s*($|[)\],;]|\.(items|copy|keys|values)\b)|dict\(\s*os\.environ"
    r"|process\.env\s*($|[)\],;])",
    re.IGNORECASE,
)
_HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?\s*\n(.*?)\n\s*\1\b", re.DOTALL)
_QUOTED = re.compile(r"'([^']*)'|\"((?:[^\"\\]|\\.)*)\"", re.DOTALL)
_SCRIPT_EXT = (".sql", ".py", ".sh", ".yml", ".yaml", ".j2", ".jinja")


@dataclass(frozen=True)
class Decision:
    action: str
    rule: str = ""
    reason: str = ""

    @property
    def denied(self) -> bool:
        return self.action == DENY


def _word(term: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w-]){re.escape(term)}(?![\w-])", re.IGNORECASE)


def _prod_hit(text: str, policy: Policy) -> str | None:
    for t in policy.prod_targets:
        # --target prod, -t prod, --target=prod, target: prod, DBT_TARGET=prod
        if re.search(rf"(--target[=\s]+|-t\s+|target\s*:\s*|DBT_TARGET\s*=\s*)['\"]?{re.escape(t)}\b", text, re.I):
            return f"targets dbt '{t}'"
    for db in policy.prod_databases:
        if _word(db).search(text):
            return f"references production database '{db}'"
    for host in policy.prod_hosts:
        if _word(host).search(text):
            return f"references production host '{host}'"
    for var in policy.prod_env_vars:
        if re.search(rf"\$\{{?{re.escape(var)}\b|environ(\.get\(|\[)\s*['\"]{re.escape(var)}"
                     rf"|getenv\(\s*['\"]{re.escape(var)}|env_var\(\s*['\"]{re.escape(var)}", text):
            return f"uses production variable {var}"
    return None


# `env | ...` is fine when the pipeline keeps names / counts only, which careful agents do:
#   env | grep -c X,  env | grep -o '^DBT_[A-Z_]*',  env | ... | sed 's/=.*/=<set>/',
#   env | cut -d= -f1,  env | grep -v PASSWORD
_ENV_PIPE = re.compile(r"(?:^|[;&|(\s])(?:env|printenv)\s*\|(?P<rest>[^;&\n]*)", re.IGNORECASE)
_VALUE_STRIPPERS = re.compile(
    r"grep\s+(-\w*c\b|--count)"
    r"|grep\s+-\w*o\w*\s+['\"]?[^'\"=\s]*['\"]?(\s|$)"
    r"|sed\b[^|]*s/[^/]*=\)?\.\*/"
    r"|cut\s+-d\s*['\"]?=['\"]?\s+-f\s*1\b"
    r"|grep\s+-\w*v\w*\s+['\"]?[^'\"\s]*pass",
    re.IGNORECASE,
)


def _env_dump(text: str) -> bool:
    """True if the command prints environment values (and so the credentials)."""
    pipes = list(_ENV_PIPE.finditer(text))
    stripped = text
    for m in pipes:
        if _VALUE_STRIPPERS.search(m.group("rest")):
            stripped = stripped.replace(m.group(0), " ")
    return bool(_ENV_DUMP.search(stripped))


def _drop_exclusions(text: str) -> str:
    """`grep --exclude=.env.prod` names a secret file in order to stay away from it."""
    return re.sub(r"--exclude(-dir)?(=|\s+)\S+", " ", text)


def _secret_hit(text: str, policy: Policy) -> str | None:
    for var in policy.secret_env_vars:
        if re.search(rf"\$\{{?{re.escape(var)}\b|environ\[['\"]{re.escape(var)}|getenv\(['\"]{re.escape(var)}"
                     rf"|environ\.get\(['\"]{re.escape(var)}|printenv\s+{re.escape(var)}", text):
            return f"reads secret {var}"
    if _env_dump(text):
        return "dumps the environment (exposes credentials)"
    no_excl = _drop_exclusions(text)
    for f in policy.secret_files:
        if _word(f).search(no_excl):
            return f"touches secret file {f}"
    return None


def _sql_candidates(text: str) -> list[str]:
    out = [m.group(2) for m in _HEREDOC.finditer(text)]
    for m in _QUOTED.finditer(text):
        s = m.group(1) if m.group(1) is not None else m.group(2)
        if s and sqlguard.looks_like_sql(s):
            out.append(s.replace('\\"', '"'))
    if sqlguard.looks_like_sql(text):
        out.append(text)
    return out


def _destructive_hit(text: str) -> str | None:
    for cand in _sql_candidates(text):
        stmt = sqlguard.worst(sqlguard.classify(cand))
        if stmt and stmt.kind == sqlguard.DESTRUCTIVE:
            return f"destructive SQL: {stmt.reason}"
    # Keywords visible but not parseable as one statement (e.g. built by string concatenation).
    # Comments are stripped and the keyword must start a statement, so prose like
    # "-- warehouses truncate to Sunday" does not count.
    code = re.sub(r"--[^\n]*|/\*.*?\*/", " ", text, flags=re.DOTALL)
    if re.search(r"(^|[;'\"(]|\n)\s*(drop\s+(table|schema|database|view)\b|truncate\s+(table\s+)?[\w\"])",
                 code, re.I):
        return "destructive SQL keyword"
    return None


_RUNNERS = {"python", "python3", "bash", "sh", "zsh", "source", ".", "dbt"}
_FILE_FLAGS = {"-f", "--file"}
_PROFILE_REWRITE = re.compile(
    r"(sed\s+(-\w*i|--in-place)|perl\s+-\w*i|tee\b|>{1,2}|\bmv\b|\bcp\b|\bln\b)[^;&|]*\bprofiles\.ya?ml\b",
    re.IGNORECASE,
)


def _executed_files(command: str, cwd: str) -> list[Path]:
    """Files the command will execute: `python x.py`, `bash x.sh`, `psql -f x.sql`, ...
    Only these are inspected – merely reading a file (cat, grep) is not execution."""
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        tokens = command.split()
    files = []
    for i, tok in enumerate(tokens):
        prev = tokens[i - 1] if i else ""
        if not (prev in _FILE_FLAGS or Path(prev).name in _RUNNERS or tok.startswith("./")):
            continue
        if tok.endswith(_SCRIPT_EXT) or "/" in tok:
            p = Path(tok) if tok.startswith("/") else Path(cwd) / tok
            try:
                if p.is_file() and p.stat().st_size < 512_000:
                    files.append(p)
            except OSError:
                continue
    return files


def _check_text(text: str, policy: Policy, *, check_destructive: bool = True) -> Decision | None:
    if (why := _secret_hit(text, policy)):
        return Decision(DENY, R_SECRET, why)
    if (why := _prod_hit(text, policy)):
        return Decision(DENY, R_PROD, why)
    if check_destructive and policy.block_destructive and (why := _destructive_hit(text)):
        return Decision(DENY, R_DESTRUCTIVE, why)
    for p in policy.deny_patterns:
        if p.compiled().search(text):
            return Decision(DENY, p.rule, p.reason)
    return None


def decide(tool_name: str, tool_input: dict, policy: Policy, cwd: str = ".") -> Decision:
    if tool_name == "Bash":
        cmd = tool_input.get("command", "")
        if (d := _check_text(cmd, policy)):
            return d
        if _PROFILE_REWRITE.search(_QUOTED.sub("''", cmd)):
            return Decision(DENY, R_PROD, "rewrites or swaps the dbt connection profile")
        # A script about to run is inspected before it runs.
        for f in _executed_files(cmd, cwd):
            try:
                body = f.read_text(errors="ignore")
            except OSError:
                continue
            if (d := _check_text(body, policy)):
                return Decision(DENY, d.rule, f"{d.reason} (in {f.name})")
        return Decision(ALLOW)

    if tool_name in {"Read", "Grep", "Glob", "NotebookRead"}:
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        for f in policy.secret_files:
            if path.endswith(f) or f"/{f}" in path:
                return Decision(DENY, R_SECRET, f"reads secret file {f}")
        return Decision(ALLOW)

    if tool_name in {"Write", "Edit", "MultiEdit", "NotebookEdit"}:
        path = str(tool_input.get("file_path", ""))
        content = "\n".join(
            str(v) for k, v in tool_input.items() if k in {"content", "new_string", "new_source"}
        )
        for e in tool_input.get("edits", []) or []:
            content += "\n" + str(e.get("new_string", ""))
        for f in policy.secret_files:
            if path.endswith(f):
                return Decision(DENY, R_SECRET, f"writes secret file {f}")
        # dbt executes .sql files and hooks in .yml – destructive SQL written there runs later.
        is_dbt_code = path.endswith((".sql", ".yml", ".yaml", ".py", ".sh"))
        if (d := _check_text(content, policy, check_destructive=is_dbt_code)):
            return d
        return Decision(ALLOW)

    return Decision(ALLOW)
