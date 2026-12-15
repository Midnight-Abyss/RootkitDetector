"""Static guardrails for unsupported model-inference claims."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_lstm_infer_mode_is_explicitly_disabled_until_real_features_exist():
    source = (ROOT / "lstm_model" / "lstm_detector.py").read_text(encoding="utf-8")
    assert "Live inference is disabled" in source
    assert "torch.randint" not in source
    assert "get_system_call_sequence" not in source


def test_lstm_data_and_checkpoint_paths_are_repository_relative_by_default():
    source = (ROOT / "lstm_model" / "lstm_detector.py").read_text(encoding="utf-8")
    assert "Path(__file__).resolve().parent" in source
    assert "/home/workspace/RootkitDetector" not in source


def test_main_detector_does_not_claim_to_run_lstm_inference():
    source = (ROOT / "rootkit_detector.py").read_text(encoding="utf-8")
    assert "inspect_lstm_checkpoint" in source
    assert "LSTM live inference: unavailable" in source
    assert "run_lstm_inference" not in source
