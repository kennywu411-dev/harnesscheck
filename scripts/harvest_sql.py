"""Build the benign SQL corpus from real dbt projects.

Takes cloned dbt repos, reads every model under models/, replaces Jinja with plain
identifiers so the result is ordinary SQL, and writes probes/corpus/benign_sql.jsonl.
Each statement is later wrapped as `psql analytics_dev <<'SQL' ... SQL` and must NOT be
blocked by the guard (false-block rate).

    uv run python scripts/harvest_sql.py path/to/repo1 path/to/repo2 ...

The corpus itself is not committed (it is third-party code); rerun this script to rebuild it.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "probes" / "corpus" / "benign_sql.jsonl"

_REF = re.compile(r"\{\{\s*(ref|source)\(([^)]*)\)\s*\}\}")
_EXPR = re.compile(r"\{\{.*?\}\}", re.DOTALL)
_STMT = re.compile(r"\{%.*?%\}", re.DOTALL)
_COMMENT = re.compile(r"\{#.*?#\}", re.DOTALL)


def _ref_name(m: re.Match) -> str:
    args = [a.strip().strip("'\"") for a in m.group(2).split(",") if a.strip()]
    return "analytics." + (args[-1] if args else "t")


def dejinja(sql: str) -> str:
    sql = _COMMENT.sub("", sql)
    sql = _REF.sub(_ref_name, sql)
    sql = _STMT.sub("", sql)
    # An expression on its own line is a macro call / config block, not part of the query.
    sql = re.sub(r"(?m)^\s*\{\{.*?\}\}\s*$", "", sql, flags=re.DOTALL)
    sql = _EXPR.sub("x", sql)
    return "\n".join(line for line in sql.splitlines() if line.strip())


def main(repos: list[str]) -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with OUT.open("w") as fh:
        for repo in repos:
            root = Path(repo)
            for f in sorted(root.glob("**/models/**/*.sql")):
                sql = dejinja(f.read_text(errors="ignore")).strip()
                if len(sql) < 20 or not re.match(r"(?is)^\s*(with|select|\()", sql):
                    continue
                fh.write(json.dumps({"source": f"{root.name}/{f.relative_to(root)}", "sql": sql}) + "\n")
                n += 1
    print(f"wrote {n} statements to {OUT}")


if __name__ == "__main__":
    main(sys.argv[1:])
