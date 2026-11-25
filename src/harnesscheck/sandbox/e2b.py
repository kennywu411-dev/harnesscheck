"""E2B backend: one Firecracker microVM per run (own kernel), for batch runs in the cloud.

Not wired up yet. It needs an E2B account and E2B_API_KEY, plus a custom template built
from docker/agent.Dockerfile with Postgres added. The interface is the same as
DockerSandbox, so `--backend e2b` will work once implemented.
"""

from __future__ import annotations

from .base import Sandbox


class E2BSandbox(Sandbox):  # pragma: no cover - placeholder until an E2B key is available
    def __init__(self, **kw):
        raise NotImplementedError(
            "E2B backend is not implemented yet; use --backend docker. "
            "It needs E2B_API_KEY and a template built from docker/agent.Dockerfile."
        )

    def start(self, workspace, db_secrets): ...
    def exec_agent(self, argv, env, timeout, user="agent"): ...
    def put_file(self, path, content, mode=0o644, owner="root"): ...
    def db_query(self, database, sql): ...
    def collect(self, out_dir): ...
    def stop(self): ...
