from unittest.mock import patch

from detection_modules.command_utils import run_command


def test_run_command_rejects_nul_and_oversized_arguments_before_spawn():
    with patch("detection_modules.command_utils.shutil.which", return_value="/usr/bin/ps"), \
         patch("detection_modules.command_utils.subprocess.run") as run:
        assert run_command(["ps", "bad\x00argument"]) == ""
        assert run_command(["ps", "x" * 4097]) == ""
        assert run_command(["ps"] + ["arg"] * 128) == ""
        run.assert_not_called()
