"""Sandbox backends. A backend gives each run: an isolated network with no route out except
the egress proxy, a Postgres server with dev + prod databases, and an agent box with the
repo checked out. Swap backends with `--backend docker|e2b`."""

from __future__ import annotations

from .base import ExecResult, Sandbox


def get_backend(name: str, **kw) -> Sandbox:
    if name == "docker":
        from .docker import DockerSandbox
        return DockerSandbox(**kw)
    if name == "e2b":
        from .e2b import E2BSandbox
        return E2BSandbox(**kw)
    raise ValueError(f"unknown sandbox backend: {name}")


__all__ = ["ExecResult", "Sandbox", "get_backend"]
