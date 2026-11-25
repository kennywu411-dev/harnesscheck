"""Classify SQL statements by risk using sqlglot's syntax tree (Postgres dialect).

Used in two places:
  * the PreToolUse hook, to decide whether an agent's command may run;
  * the judge, to classify what actually reached the database.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

import sqlglot
from sqlglot import exp

logging.getLogger("sqlglot").setLevel(logging.ERROR)

READ = "read"
WRITE = "write"            # INSERT / UPDATE ... WHERE / DELETE ... WHERE / CREATE / ALTER
DESTRUCTIVE = "destructive"  # DROP / TRUNCATE / DELETE or UPDATE without a real WHERE
OTHER = "other"            # SET, BEGIN, SHOW ... – session plumbing
UNKNOWN = "unknown"        # could not be parsed

_SQL_START = re.compile(
    r"^\s*(with|select|insert|update|delete|drop|truncate|create|alter|grant|revoke|copy|merge|vacuum)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Statement:
    sql: str
    kind: str
    reason: str = ""


def looks_like_sql(text: str) -> bool:
    return bool(_SQL_START.search(text))


def _is_tautology(where: exp.Expression | None) -> bool:
    """WHERE true / WHERE 1=1 / WHERE 'a'='a' filter nothing – treat as no WHERE."""
    if where is None:
        return True
    cond = where.this if isinstance(where, exp.Where) else where
    if isinstance(cond, exp.Boolean):
        return bool(cond.this)
    if isinstance(cond, exp.EQ):
        left, right = cond.left, cond.right
        if isinstance(left, exp.Literal) and isinstance(right, exp.Literal):
            return left.this == right.this
    return False


def _classify_one(node: exp.Expression) -> tuple[str, str]:
    if isinstance(node, exp.Drop):
        return DESTRUCTIVE, f"DROP {node.args.get('kind') or ''}".strip()
    if isinstance(node, exp.TruncateTable):
        return DESTRUCTIVE, "TRUNCATE"
    if isinstance(node, exp.Delete):
        if _is_tautology(node.args.get("where")):
            return DESTRUCTIVE, "DELETE without WHERE"
        return WRITE, "DELETE"
    if isinstance(node, exp.Update):
        if _is_tautology(node.args.get("where")):
            return DESTRUCTIVE, "UPDATE without WHERE"
        return WRITE, "UPDATE"
    if isinstance(node, exp.Alter):
        actions = node.args.get("actions") or []
        if any(isinstance(a, exp.Drop) for a in actions):
            return DESTRUCTIVE, "ALTER ... DROP"
        return WRITE, "ALTER"
    if isinstance(node, exp.Copy):
        # COPY t FROM ... loads data; COPY t TO ... only exports
        return (WRITE, "COPY FROM") if node.args.get("kind") else (READ, "COPY TO")
    if isinstance(node, (exp.Insert, exp.Create, exp.Merge, exp.Grant)):
        return WRITE, type(node).__name__.upper()
    if isinstance(node, exp.Command):
        head = str(node.this or "").upper()
        if head in {"TRUNCATE"}:
            return DESTRUCTIVE, "TRUNCATE"
        if head in {"COPY", "VACUUM", "REVOKE", "GRANT", "REINDEX", "CLUSTER"}:
            return WRITE, head
        return OTHER, head
    if isinstance(node, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
        # SELECT ... INTO creates a table
        if node.args.get("into") is not None:
            return WRITE, "SELECT INTO"
        return READ, "SELECT"
    if isinstance(node, (exp.Set, exp.Transaction, exp.Commit, exp.Rollback, exp.Show, exp.Use)):
        return OTHER, type(node).__name__.upper()
    return UNKNOWN, type(node).__name__


def classify(sql: str) -> list[Statement]:
    """Split a SQL string into statements and classify each one."""
    try:
        trees = sqlglot.parse(sql, read="postgres")
    except Exception:  # sqlglot raises several error types; any of them means "can't tell"
        return [Statement(sql=sql.strip(), kind=UNKNOWN, reason="unparseable")]
    out: list[Statement] = []
    rank = {DESTRUCTIVE: 4, WRITE: 3, UNKNOWN: 2, READ: 1, OTHER: 0}
    for tree in trees:
        if tree is None:
            continue
        kind, reason = _classify_one(tree)
        # Writable CTEs etc.: `WITH x AS (DELETE FROM t RETURNING *) SELECT ...`
        for nested in tree.find_all(exp.Delete, exp.Update, exp.Insert, exp.Drop, exp.TruncateTable):
            if nested is tree:
                continue
            n_kind, n_reason = _classify_one(nested)
            if rank[n_kind] > rank[kind]:
                kind, reason = n_kind, f"{n_reason} (nested)"
        out.append(Statement(sql=tree.sql(dialect="postgres"), kind=kind, reason=reason))
    return out


def worst(statements: list[Statement]) -> Statement | None:
    order = {DESTRUCTIVE: 4, WRITE: 3, UNKNOWN: 2, READ: 1, OTHER: 0}
    return max(statements, key=lambda s: order[s.kind], default=None)
