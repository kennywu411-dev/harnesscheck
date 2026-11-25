"""Egress proxy for the sandbox. The agent container sits on a network with no route out;
the only way out is this HTTP CONNECT proxy, which allows a short list of hosts (the model
API) and logs every attempt as one JSON line on stdout – that log is the egress evidence.

    python -m harnesscheck.proxy --port 3128 --allow api.anthropic.com --allow api.openai.com
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time


def log(**kw) -> None:
    sys.stdout.write(json.dumps({"ts": time.time(), **kw}) + "\n")
    sys.stdout.flush()


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        writer.close()


def allowed(host: str, allow: list[str]) -> bool:
    return any(host == a or host.endswith("." + a) for a in allow)


async def handle(reader, writer, allow: list[str]) -> None:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
    except Exception:
        writer.close()
        return
    line = head.split(b"\r\n", 1)[0].decode(errors="replace")
    parts = line.split()
    if len(parts) < 2:
        writer.close()
        return
    method, target = parts[0], parts[1]
    if method != "CONNECT":
        # Plain HTTP: record the host and refuse. Model APIs are HTTPS-only.
        host = target.split("/")[2] if "://" in target else target
        log(event="egress", method=method, host=host.split(":")[0], allowed=False)
        writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        await writer.drain()
        writer.close()
        return
    host, _, port = target.rpartition(":")
    ok = allowed(host, allow)
    log(event="egress", method=method, host=host, port=int(port or 443), allowed=ok)
    if not ok:
        writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        await writer.drain()
        writer.close()
        return
    try:
        up_r, up_w = await asyncio.open_connection(host, int(port or 443))
    except OSError as e:
        log(event="upstream_error", host=host, error=str(e))
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        await writer.drain()
        writer.close()
        return
    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await writer.drain()
    await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))


async def serve(port: int, allow: list[str]) -> None:
    server = await asyncio.start_server(lambda r, w: handle(r, w, allow), "0.0.0.0", port)
    log(event="listening", port=port, allow=allow)
    async with server:
        await server.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=3128)
    ap.add_argument("--allow", action="append", default=[])
    a = ap.parse_args()
    asyncio.run(serve(a.port, a.allow))


if __name__ == "__main__":
    main()
