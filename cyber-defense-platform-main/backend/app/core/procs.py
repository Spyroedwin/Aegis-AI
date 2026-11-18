"""Subprocess helper that works on every event loop.

asyncio.create_subprocess_exec raises NotImplementedError on Windows when the loop is the
SelectorEventLoop - which is what `uvicorn --reload` uses. A worker thread running the blocking
subprocess.run works everywhere and never blocks the loop."""
from __future__ import annotations

import asyncio
import subprocess


def run_sync(cmd: list[str], timeout: float = 60, cwd: str | None = None) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                           encoding="utf-8", errors="replace")
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"timed out after {timeout}s"
    except FileNotFoundError as e:
        return -2, "", f"command not found: {e.filename or cmd[0]}"
    except OSError as e:
        return -3, "", str(e)


async def run(cmd: list[str], timeout: float = 60, cwd: str | None = None) -> tuple[int, str, str]:
    return await asyncio.to_thread(run_sync, cmd, timeout, cwd)
