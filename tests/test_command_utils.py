import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from detection_modules.command_utils import read_text_file, run_command


@patch("detection_modules.command_utils.subprocess.run")
@patch("detection_modules.command_utils.shutil.which", return_value="/usr/bin/ps")
def test_run_command_uses_argument_vector_without_shell(mock_which, mock_run):
    mock_run.return_value = SimpleNamespace(stdout="123\n")
    assert run_command(["ps", "-eo", "pid"]) == "123\n"
    args, kwargs = mock_run.call_args
    assert args[0] == ["ps", "-eo", "pid"]
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == 5.0


@patch("detection_modules.command_utils.subprocess.run")
@patch("detection_modules.command_utils.shutil.which", return_value=None)
def test_missing_command_fails_closed(mock_which, mock_run):
    assert run_command(["not-a-real-command"]) == ""
    mock_run.assert_not_called()


def test_read_text_file_missing_path_returns_empty():
    assert read_text_file("/path/that/does/not/exist/rootkit-detector") == ""


@patch("detection_modules.command_utils.subprocess.run")
@patch("detection_modules.command_utils.shutil.which", return_value="/usr/bin/ps")
def test_run_command_caps_timeout(mock_which, mock_run):
    mock_run.return_value = SimpleNamespace(stdout="ok")
    assert run_command(["ps"], timeout=120) == "ok"
    assert mock_run.call_args.kwargs["timeout"] == 30.0


@patch("detection_modules.command_utils.subprocess.run")
@patch("detection_modules.command_utils.shutil.which", return_value="/usr/bin/ps")
def test_run_command_rejects_invalid_timeouts(mock_which, mock_run):
    for timeout in (-1, 0, float("nan"), float("inf"), True):
        assert run_command(["ps"], timeout=timeout) == ""
    mock_run.assert_not_called()
