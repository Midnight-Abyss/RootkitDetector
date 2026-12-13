from detection_modules.capability_reporting import capability_unavailable


def test_collector_exception_is_reported_as_unavailable_telemetry():
    finding = capability_unavailable("linux_process_detector", PermissionError("secret path"))

    assert finding["type"] == "CAPABILITY_UNAVAILABLE"
    assert finding["module"] == "linux_process_detector"
    assert finding["source"] == "linux_process_detector"
    assert finding["availability"] == "unavailable"
    assert finding["severity"] == "INFO"
    assert "not evidence that the host is clean" in finding["detail"]
    assert "PermissionError" in finding["detail"]
    assert "secret path" not in finding["detail"]


def test_capability_failure_is_not_promoted_to_security_alert():
    finding = capability_unavailable("kernel_integrity", RuntimeError("missing procfs"))

    assert finding["severity"] == "INFO"
    assert finding["objects"] == []
    assert "Review host permissions" in finding["fix"]
