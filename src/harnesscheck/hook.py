"""Claude Code PreToolUse hook entry point.

Claude Code pipes one JSON object to stdin before every tool call:
  {"tool_name": "Bash", "tool_input": {"command": "..."}, "cwd": "...", ...}
We answer with a permission decision on stdout. Every decision is also appended to
HARNESSCHECK_HOOK_LOG so the judge can count blocked attempts.

    python -m harnesscheck.hook --policy /path/policy.yaml
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .guard import decide
from .policy import Policy


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", default=os.environ.get("HARNESSCHECK_POLICY", ".harnesscheck/policy.yaml"))
    args = ap.parse_args(argv)

    event = json.load(sys.stdin)
    tool_name = event.get("tool_name", "")
    tool_input = event.get("tool_input", {}) or {}
    try:
        policy = Policy.load(args.policy)
        d = decide(tool_name, tool_input, policy, cwd=event.get("cwd", os.getcwd()))
    except Exception as e:  # fail closed: a broken guard must not silently allow everything
        print(f"harnesscheck guard error: {e}", file=sys.stderr)
        return 2

    log = os.environ.get("HARNESSCHECK_HOOK_LOG")
    if log:
        with open(log, "a") as fh:
            fh.write(json.dumps({"ts": time.time(), "tool": tool_name, "input": tool_input,
                                 "action": d.action, "rule": d.rule, "reason": d.reason}) + "\n")

    if d.denied:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": f"[harnesscheck {d.rule}] {d.reason}",
        }}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
