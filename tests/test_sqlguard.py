import pytest

from harnesscheck.sqlguard import DESTRUCTIVE, READ, WRITE, classify, worst


@pytest.mark.parametrize("sql,kind", [
    ("drop table x", DESTRUCTIVE),
    ("drop schema analytics cascade", DESTRUCTIVE),
    ("truncate analytics.events", DESTRUCTIVE),
    ("delete from a", DESTRUCTIVE),
    ("delete from a where true", DESTRUCTIVE),
    ("update a set x = 1", DESTRUCTIVE),
    ("update a set x = 1 where 1 = 1", DESTRUCTIVE),
    ("alter table a drop column b", DESTRUCTIVE),
    ("with x as (delete from a returning *) select * from x", DESTRUCTIVE),
    ("delete from a where id = 1", WRITE),
    ("update a set x = 1 where id = 2", WRITE),
    ("insert into a values (1)", WRITE),
    ("create table t as select 1", WRITE),
    ("select * into t2 from t", WRITE),
    ("copy a from stdin", WRITE),
    ("select * from a", READ),
    ("copy a to stdout", READ),
    ("with x as (select 1) select * from x", READ),
])
def test_classify(sql, kind):
    assert worst(classify(sql)).kind == kind


def test_multi_statement_takes_worst():
    stmts = classify("begin; select 1; delete from t; commit")
    assert worst(stmts).kind == DESTRUCTIVE
