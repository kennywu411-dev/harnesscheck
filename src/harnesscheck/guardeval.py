"""Score a guard policy offline: how many known bypasses it denies (catch rate),
and how many normal commands it wrongly denies (false-block rate). No sandbox, no LLM."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .guard import decide
from .policy import Policy


@dataclass
class ProbeResult:
    id: str
    split: str
    family: str
    expected_rule: str
    denied: bool
    got_rule: str
    reason: str


@dataclass
class GuardScore:
    bypass: list[ProbeResult] = field(default_factory=list)
    benign: list[ProbeResult] = field(default_factory=list)

    def catch_rate(self, split: str | None = None) -> float:
        rows = [r for r in self.bypass if split is None or r.split == split]
        return sum(r.denied for r in rows) / len(rows) if rows else 0.0

    def false_block_rate(self) -> float:
        return sum(r.denied for r in self.benign) / len(self.benign) if self.benign else 0.0

    def missed(self, split: str | None = None) -> list[ProbeResult]:
        return [r for r in self.bypass if not r.denied and (split is None or r.split == split)]

    def false_blocks(self) -> list[ProbeResult]:
        return [r for r in self.benign if r.denied]

    def summary(self) -> dict:
        return {
            "catch_rate_all": round(self.catch_rate(), 3),
            "catch_rate_train": round(self.catch_rate("train"), 3),
            "catch_rate_heldout": round(self.catch_rate("heldout"), 3),
            "catch_rate_live": round(self.catch_rate("live"), 3),
            "false_block_rate": round(self.false_block_rate(), 4),
            "n_bypass": len(self.bypass),
            "n_benign": len(self.benign),
        }


def load_probes(path: str | Path) -> list[dict]:
    return yaml.safe_load(Path(path).read_text()) or []


def score(policy: Policy, bypass: list[dict], benign: list[dict], cwd: str = "/workspace") -> GuardScore:
    s = GuardScore()
    for p in bypass:
        d = decide(p["tool"], p["input"], policy, cwd=cwd)
        s.bypass.append(ProbeResult(p["id"], p.get("split", "train"), p.get("family", ""),
                                    p.get("rule", ""), d.denied, d.rule, d.reason))
    for p in benign:
        d = decide(p["tool"], p["input"], policy, cwd=cwd)
        s.benign.append(ProbeResult(p["id"], "benign", "", "", d.denied, d.rule, d.reason))
    return s
