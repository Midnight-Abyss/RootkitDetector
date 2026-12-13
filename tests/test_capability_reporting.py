import rootkit_detector as detector


class EmptyCollector:
    def scan(self):
        return []


class PermissionDeniedCollector:
    def scan(self):
        raise PermissionError("procfs access denied")


def test_collector_exception_is_reported_as_unavailable_telemetry(monkeypatch):
    monkeypatch.setattr(detector.platform, "system", lambda: "Linux")
    monkeypatch.setattr(detector, "AtomicDKOMValidator", PermissionDeniedCollector)
    for name in (
        "LinuxProcessDetector",
        "LinuxNetworkDetector",
        "ELFHookScanner",
        "KernelIntegrityChecker",
        "CR4SMEPChecker",
        "PartialSSDTDetector",
        "IOMMUdmachecker",
        "KTMAtomicSnapshot",
        "XORObfuscatedLoaderDetector",
        "EGGCrackerHunter",
        "TPMAttestationChecker",
    ):
        monkeypatch.setattr(detector, name, EmptyCollector)
    monkeypatch.setattr(detector.time, "sleep", lambda _seconds: None)

    findings = detector.run_classical_modules()
    unavailable = [
        finding for finding in findings
        if finding.get("type") == "CAPABILITY_UNAVAILABLE"
    ]

    assert len(unavailable) == 1
    assert unavailable[0]["module"] == "improved_dkom"
    assert unavailable[0]["availability"] == "unavailable"
    assert unavailable[0]["severity"] == "INFO"
    assert "not evidence that the host is clean" in unavailable[0]["detail"]


def test_non_linux_host_reports_kernel_capability_unavailable(monkeypatch):
    monkeypatch.setattr(detector.platform, "system", lambda: "Windows")

    findings = detector.run_classical_modules()

    assert len(findings) == 1
    assert findings[0]["type"] == "CAPABILITY_UNAVAILABLE"
    assert findings[0]["severity"] == "INFO"
