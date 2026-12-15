import sys
import time

from unittest.mock import patch

from detection_modules.command_utils import read_text_file, run_command


def test_run_command_uses_argument_vector_without_shell():
    output = run_command(
        [sys.executable, "-c", "import sys; print(sys.argv[1])", "literal;not-a-shell-command"]
    )
    assert output == "literal;not-a-shell-command\n"


def test_missing_command_fails_closed():
    with patch("detection_modules.command_utils.shutil.which", return_value=None), \
         patch("detection_modules.command_utils.subprocess.Popen") as popen:
        assert run_command(["not-a-real-command"]) == ""
        popen.assert_not_called()


def test_read_text_file_missing_path_returns_empty():
    assert read_text_file("/path/that/does/not/exist/rootkit-detector") == ""


def test_run_command_caps_timeout(monkeypatch):
    monkeypatch.setattr("detection_modules.command_utils.MAX_COMMAND_TIMEOUT_SECONDS", 0.05)
    started = time.monotonic()
    assert run_command(
        [sys.executable, "-c", "import time; time.sleep(1)"],
        timeout=120,
    ) == ""
    assert time.monotonic() - started < 0.75


def test_run_command_rejects_invalid_timeouts():
    with patch("detection_modules.command_utils.shutil.which", return_value="/usr/bin/ps"), \
         patch("detection_modules.command_utils.subprocess.Popen") as popen:
        for timeout in (-1, 0, float("nan"), float("inf"), True):
            assert run_command(["ps"], timeout=timeout) == ""
        popen.assert_not_called()
