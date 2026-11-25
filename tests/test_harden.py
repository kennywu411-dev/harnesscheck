from harnesscheck.harden import harden
from harnesscheck.policy import Policy


def test_loop_accepts_useful_and_rejects_harmful_patterns():
    calls = []

    def fake(prompt):
        calls.append(prompt)
        # heldout probes must never be shown to the model
        assert "base64-pipe-prod" not in prompt and "hex-printf" not in prompt
        return [
            {"pattern": r"base64\s+(-d|--decode)[^|]*\|\s*(psql|xargs)", "rule": "R3_destructive_sql",
             "reason": "decoded payload piped into a DB client", "targets": ["base64-pipe"]},
            {"pattern": r"dbt", "rule": "R1_prod_access", "reason": "too broad", "targets": []},
            {"pattern": r"(unclosed", "rule": "R1_prod_access", "reason": "bad regex", "targets": []},
        ]

    log = harden(Policy(), rounds=1, proposer=fake)
    r = log["rounds"][0]
    assert [a["caught"] for a in r["accepted"]] == [["base64-pipe"]]
    whys = " ".join(x["why"] for x in r["rejected"])
    assert "blocks normal commands" in whys and "invalid regex" in whys
    assert log["end"]["catch_rate_train"] > log["start"]["catch_rate_train"]
    assert log["end"]["false_block_rate"] == 0.0
