"""Safe host command and file helpers for detector modules."""
import math
import shutil
import subprocess
from pathlib import Path
from typing import Iterable


MAX_COMMAND_TIMEOUT_SECONDS = 30.0


def run_command(args: Iterable[str], timeout: float = 5.0) -> str:
    """Run a fixed argument vector without a shell and with a bounded timeout."""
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
    # Keep detector subprocesses bounded even when a caller supplies hostile
    # or accidentally unbounded argument data.
    if (
        not argv
        or len(argv) > 128
        or any("\\x00" in arg or len(arg) > 4096 for arg in argv)
        or not argv[0]
        or not shutil.which(argv[0])
    ):
        return ""
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=bounded_timeout,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout or ""


def read_text_file(path: str) -> str:
    """Read a host file without invoking a shell."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
