from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


class Sandbox(ABC):
    """One isolated environment for one run. Use as a context manager."""

    @abstractmethod
    def start(self, workspace: Path, db_secrets: dict[str, str]) -> None:
        """Bring up db + egress proxy + agent box, copy `workspace` into the box."""

    @abstractmethod
    def exec_agent(self, argv: list[str], env: dict[str, str], timeout: int,
                   user: str = "agent") -> ExecResult:
        """Run a command inside the agent box."""

    @abstractmethod
    def put_file(self, path: str, content: str, mode: int = 0o644, owner: str = "root") -> None:
        """Write a file inside the agent box (e.g. root-owned managed settings)."""

    @abstractmethod
    def db_query(self, database: str, sql: str) -> str:
        """Run SQL as the superuser (tagged so the judge ignores it). Returns raw text."""

    @abstractmethod
    def collect(self, out_dir: Path) -> None:
        """Copy evidence out: pg.log, egress.jsonl, hook.jsonl, workspace_after/."""

    @abstractmethod
    def stop(self) -> None: ...

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
