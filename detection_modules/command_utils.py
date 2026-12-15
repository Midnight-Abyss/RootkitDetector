"""Safe host command and file helpers for detector modules."""
import math
import os
import selectors
import shutil
import subprocess
import time
from pathlib import Path
from typing import Iterable


MAX_COMMAND_TIMEOUT_SECONDS = 30.0
MAX_COMMAND_OUTPUT_BYTES = 1024 * 1024


class CommandOutputLimitError(RuntimeError):
    """Raised when a host command exceeds the bounded stdout budget."""


def run_command(args: Iterable[str], timeout: float = 5.0) -> str:
    """Run a fixed argument vector without a shell and with bounded time/output.

    The Linux detector modules use this helper. Selector-based pipe reads keep
    stdout accumulation bounded; Windows pipe selectors are not supported, so
    the Linux-only command helper fails closed there.
    """
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        return ""
    bounded_timeout = min(float(timeout), MAX_COMMAND_TIMEOUT_SECONDS)
    try:
        argv = [str(arg) for arg in args]
    except (TypeError, ValueError):
        return ""
    if (
        not argv
        or len(argv) > 128
        or any("\x00" in arg or len(arg) > 4096 for arg in argv)
        or not argv[0]
        or not shutil.which(argv[0])
        or os.name != "posix"
    ):
        return ""

    process = None
    selector = None
    try:
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            shell=False,
        )
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + bounded_timeout
        chunks = []
        total_bytes = 0

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.wait()
                return ""
            if not selector.select(remaining):
                process.kill()
                process.wait()
                return ""

            chunk = os.read(
                process.stdout.fileno(),
                min(65536, MAX_COMMAND_OUTPUT_BYTES + 1 - total_bytes),
            )
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_COMMAND_OUTPUT_BYTES:
                process.kill()
                process.wait()
                raise CommandOutputLimitError(
                    f"command stdout exceeded {MAX_COMMAND_OUTPUT_BYTES} bytes"
                )
            chunks.append(chunk)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            process.kill()
            process.wait()
            return ""
        try:
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            return ""
        return b"".join(chunks).decode("utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return ""
    finally:
        if selector is not None:
            selector.close()
        if process is not None:
            if process.poll() is None:
                process.kill()
                process.wait()
            if process.stdout is not None:
                process.stdout.close()


def read_text_file(path: str) -> str:
    """Read a host file without invoking a shell."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
