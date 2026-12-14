import pytest

import detection_modules.linux_network_detector as network_detector


def test_network_detectors_use_argument_vector_reader(monkeypatch):
    outputs = iter([
        'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
        'ESTAB 0 0 10.0.0.2:40000 45.1.2.3:443 users:(("app",pid=1,fd=2))\n',
        'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
        'ESTAB 0 0 10.0.0.2:40000 192.0.2.10:23 users:(("app",pid=1,fd=2))\n',
    ])
    calls = []

    def fake_run_command(args):
        calls.append(args)
        return next(outputs)

    monkeypatch.setattr(network_detector, "run_command", fake_run_command)
    detector = network_detector.LinuxNetworkDetector(suspicious_destinations=["45.1.2.3"])
    detector._check_suspicious_destinations()
    detector._check_insecure_protocols()

    assert calls == [["ss", "-tnp"], ["ss", "-tnp"]]
    assert any("operator-supplied exact IP indicator" in finding.detail
               for finding in detector.findings)
    assert any("Telnet port 23" in finding.detail for finding in detector.findings)


def test_network_detector_does_not_treat_broad_address_prefixes_as_c2(monkeypatch):
    monkeypatch.setattr(
        network_detector,
        "run_command",
        lambda args: (
            'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
            'ESTAB 0 0 10.0.0.2:40000 45.1.2.3:443 users:(("app",pid=1,fd=2))\n'
        ),
    )
    detector = network_detector.LinuxNetworkDetector()
    detector._check_suspicious_destinations()
    assert detector.findings == []


def test_network_detector_rejects_invalid_configured_indicator():
    with pytest.raises(ValueError, match="valid IP addresses"):
        network_detector.LinuxNetworkDetector(suspicious_destinations=["not-an-ip"])
