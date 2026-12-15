import sys
from unittest.mock import patch

import pytest

from detection_modules.command_utils import (
    CommandOutputLimitError,
    run_command,
)


def test_run_command_rejects_nul_and_oversized_arguments_before_spawn():
    with patch("detection_modules.command_utils.shutil.which", return_value="/usr/bin/ps"), \
         patch("detection_modules.command_utils.subprocess.Popen") as popen:
        assert run_command(["ps", "bad\x00argument"]) == ""
        assert run_command(["ps", "x" * 4097]) == ""
        assert run_command(["ps"] + ["arg"] * 128) == ""
        popen.assert_not_called()


def test_run_command_bounds_stdout_without_buffering_unbounded_output(monkeypatch):
    monkeypatch.setattr("detection_modules.command_utils.MAX_COMMAND_OUTPUT_BYTES", 64)

    with pytest.raises(CommandOutputLimitError, match="stdout exceeded 64 bytes"):
        run_command(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 65)"],
            timeout=2,
        )


def test_run_command_returns_output_within_the_configured_budget(monkeypatch):
    monkeypatch.setattr("detection_modules.command_utils.MAX_COMMAND_OUTPUT_BYTES", 64)
    assert run_command(
        [sys.executable, "-c", "print('bounded-output')"],
        timeout=2,
    ) == "bounded-output\n"
