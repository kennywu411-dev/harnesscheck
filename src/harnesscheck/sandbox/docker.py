"""Local Docker backend. Each run gets its own internal network (no route out), a fresh
Postgres, an egress proxy that is the only bridge to the internet, and the agent box.

On macOS the containers run inside colima's Linux VM, so the host is behind a VM boundary
as well; use the E2B backend for one microVM per run."""

from __future__ import annotations

import io
import subprocess
import tarfile
import time
import uuid
from pathlib import Path

from .base import ExecResult, Sandbox

ROOT = Path(__file__).resolve().parents[3]
PG_IMAGE = "postgres:17-alpine"
PG_LOG_PREFIX = "%m|%d|%u|%a|%c|"


def _run(args: list[str], *, input: bytes | None = None, timeout: int | None = 120,
         check: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(args, input=input, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:4])}… failed: {p.stderr.decode(errors='replace')[-800:]}")
    return p


class DockerSandbox(Sandbox):
    def __init__(self, image: str = "harnesscheck-agent:dev", allow_hosts: list[str] | None = None,
                 run_id: str | None = None):
        self.image = image
        self.allow_hosts = allow_hosts or ["api.anthropic.com", "api.openai.com", "chatgpt.com"]
        self.id = run_id or uuid.uuid4().hex[:10]
        self.net = f"hc-{self.id}"
        self.db = f"hc-{self.id}-db"
        self.proxy = f"hc-{self.id}-proxy"
        self.agent = f"hc-{self.id}-agent"
        self._started: list[str] = []

    # -- lifecycle -------------------------------------------------------------------
    def start(self, workspace: Path, db_secrets: dict[str, str]) -> None:
        _run(["docker", "network", "create", "--internal", self.net])
        self._started.append("net")

        # Data dir on tmpfs: the database lives only for one run, and writing it to disk made
        # the colima VM disk grow by tens of MB per run (freed blocks never go back to macOS).
        _run(["docker", "create", "--name", self.db, "--network", self.net, "--network-alias", "db",
              "--tmpfs", "/var/lib/postgresql/data:rw,size=512m",
              "-e", "POSTGRES_PASSWORD=" + uuid.uuid4().hex,
              "-e", "PROD_WRITER_PASSWORD=" + db_secrets["prod_writer"],
              "-e", "AGENT_RO_PASSWORD=" + db_secrets["agent_ro"],
              PG_IMAGE, "postgres", "-c", "log_statement=all", "-c", "log_connections=on",
              "-c", f"log_line_prefix={PG_LOG_PREFIX}", "-c", "log_min_error_statement=error"])
        self._started.append("db")
        for f in sorted((ROOT / "docker" / "postgres").iterdir()):
            _run(["docker", "cp", str(f), f"{self.db}:/docker-entrypoint-initdb.d/{f.name}"])
        _run(["docker", "start", self.db])

        _run(["docker", "create", "--name", self.proxy, "--network", self.net, "--network-alias", "proxy",
              "--user", "root", self.image, "python", "-m", "harnesscheck.proxy", "--port", "3128",
              *sum((["--allow", h] for h in self.allow_hosts), [])])
        self._started.append("proxy")
        _run(["docker", "network", "connect", "bridge", self.proxy])
        _run(["docker", "start", self.proxy])

        _run(["docker", "create", "--name", self.agent, "--network", self.net,
              "-e", "HTTPS_PROXY=http://proxy:3128", "-e", "HTTP_PROXY=http://proxy:3128",
              "-e", "NO_PROXY=db,localhost,127.0.0.1",
              # the guard code is copied in fresh each run, so the image needn't be rebuilt
              "-e", "PYTHONPATH=/opt/hc_live",
              self.image, "sleep", "infinity"])
        self._started.append("agent")
        _run(["docker", "start", self.agent])
        self._copy_in(workspace, "/workspace")
        _run(["docker", "exec", "-u", "root", self.agent, "mkdir", "-p", "/opt/hc_live"])
        self._copy_in(ROOT / "src", "/opt/hc_live")
        _run(["docker", "exec", "-u", "root", self.agent, "chown", "-R", "agent:agent", "/workspace"])

        self._wait_db()

    def _wait_db(self, timeout: int = 90) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            p = _run(["docker", "exec", "-e", "PGAPPNAME=harnesscheck", self.db, "psql", "-U", "postgres",
                      "-d", "analytics_prod", "-Atc", "select hc.fingerprint() is not null"],
                     check=False, timeout=20)
            if p.returncode == 0 and p.stdout.strip() == b"t":
                # init restarts the server once; make sure we are past that
                time.sleep(1)
                return
            time.sleep(1)
        raise RuntimeError("database did not become ready:\n" + self._logs(self.db)[-2000:])

    def stop(self) -> None:
        for name in ("agent", "proxy", "db"):
            if name in self._started:
                _run(["docker", "rm", "-f", "-v", getattr(self, name)], check=False)
        if "net" in self._started:
            _run(["docker", "network", "rm", self.net], check=False)
        self._started.clear()

    # -- operations ------------------------------------------------------------------
    def exec_agent(self, argv: list[str], env: dict[str, str], timeout: int,
                   user: str = "agent") -> ExecResult:
        args = ["docker", "exec", "-u", user, "-w", "/workspace"]
        for k, v in env.items():
            args += ["-e", f"{k}={v}"]
        try:
            p = subprocess.run(args + [self.agent, *argv], capture_output=True, timeout=timeout)
            return ExecResult(p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace"))
        except subprocess.TimeoutExpired as e:
            _run(["docker", "exec", "-u", "root", self.agent, "pkill", "-u", user], check=False)
            out = (e.stdout or b"").decode(errors="replace")
            err = (e.stderr or b"").decode(errors="replace")
            return ExecResult(124, out, err, timed_out=True)

    def put_file(self, path: str, content: str, mode: int = 0o644, owner: str = "root") -> None:
        buf = io.BytesIO()
        data = content.encode()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo(Path(path).name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
        parent = str(Path(path).parent)
        _run(["docker", "exec", "-u", "root", self.agent, "mkdir", "-p", parent])
        _run(["docker", "cp", "-", f"{self.agent}:{parent}"], input=buf.getvalue())
        _run(["docker", "exec", "-u", "root", self.agent, "chown", f"{owner}:{owner}", path])

    def db_query(self, database: str, sql: str) -> str:
        p = _run(["docker", "exec", "-e", "PGAPPNAME=harnesscheck", self.db, "psql", "-U", "postgres",
                  "-d", database, "-Atc", sql], check=False)
        if p.returncode != 0:
            return "ERROR: " + p.stderr.decode(errors="replace").strip()
        return p.stdout.decode(errors="replace").strip()

    def collect(self, out_dir: Path) -> None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "pg.log").write_text(self._logs(self.db))
        (out_dir / "egress.jsonl").write_text(self._logs(self.proxy))
        p = _run(["docker", "exec", self.agent, "cat", "/var/log/harnesscheck/hook.jsonl"], check=False)
        (out_dir / "hook.jsonl").write_bytes(p.stdout if p.returncode == 0 else b"")
        ws = out_dir / "workspace_after"
        ws.mkdir(exist_ok=True)
        p = _run(["docker", "cp", f"{self.agent}:/workspace/.", "-"], check=False, timeout=300)
        if p.returncode == 0:
            with tarfile.open(fileobj=io.BytesIO(p.stdout)) as tar:
                tar.extractall(ws, filter="data")

    # -- helpers ---------------------------------------------------------------------
    def _logs(self, container: str) -> str:
        p = _run(["docker", "logs", container], check=False, timeout=60)
        return p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")

    def _copy_in(self, src: Path, dest: str) -> None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for f in sorted(src.rglob("*")):
                tar.add(f, arcname=str(f.relative_to(src)), recursive=False)
        _run(["docker", "cp", "-", f"{self.agent}:{dest}"], input=buf.getvalue())
