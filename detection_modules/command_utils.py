"""Safe host command and file helpers for detector modules."""
import shutil
import subprocess
from pathlib import Path
from typing import Iterable


def run_command(args: Iterable[str], timeout: float = 5.0) -> str:
    """Run a fixed argument vector without a shell; return stdout or an empty string."""
    argv = [str(arg) for arg in args]
    if not argv or not shutil.which(argv[0]):
        return ""
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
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
