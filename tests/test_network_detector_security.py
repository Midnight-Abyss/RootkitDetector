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


@pytest.mark.parametrize(
    "indicators",
    [
        "45.1.2.3",
        [None],
        [""],
        [123],
        ["fe80::1%eth0"],
    ],
)
def test_network_detector_rejects_ambiguous_or_unbounded_indicator_inputs(indicators):
    with pytest.raises(ValueError, match="suspicious destinations"):
        network_detector.LinuxNetworkDetector(suspicious_destinations=indicators)


def test_network_detector_deduplicates_and_bounds_exact_indicators():
    detector = network_detector.LinuxNetworkDetector(
        suspicious_destinations=["45.1.2.3", "45.1.2.3", "2001:db8::1"]
    )
    assert detector.suspicious_destinations == frozenset({"45.1.2.3", "2001:db8::1"})
    with pytest.raises(ValueError, match="1024-indicator limit"):
        network_detector.LinuxNetworkDetector(
            suspicious_destinations=[f"192.0.2.{index % 255 + 1}" for index in range(1025)]
        )


def test_network_detector_stops_consuming_unbounded_indicator_iterators():
    consumed = []

    def unbounded_indicators():
        index = 0
        while True:
            consumed.append(index)
            yield "192.0.2.1"
            index += 1

    with pytest.raises(ValueError, match="1024-indicator limit"):
        network_detector.LinuxNetworkDetector(suspicious_destinations=unbounded_indicators())
    assert len(consumed) == 1025


def test_repeated_network_scans_return_fresh_findings_without_duplicates(monkeypatch):
    detector = network_detector.LinuxNetworkDetector()

    def add_one_finding():
        detector.findings.append(network_detector.NetAnomaly("fixture anomaly"))

    monkeypatch.setattr(detector, "_check_hidden_listeners", add_one_finding)
    monkeypatch.setattr(detector, "_check_hidden_connections", lambda: None)
    monkeypatch.setattr(detector, "_check_suspicious_destinations", lambda: None)
    monkeypatch.setattr(detector, "_check_insecure_protocols", lambda: None)
    monkeypatch.setattr(detector, "_check_arp_anomalies", lambda: None)

    first = detector.scan()
    second = detector.scan()

    assert len(first) == 1
    assert len(second) == 1
    assert second[0]["detail"] == "fixture anomaly"


def test_unavailable_proc_network_file_is_reported_as_inconclusive():
    detector = network_detector.LinuxNetworkDetector()
    assert detector._read_file("/definitely-missing-cairn-proc-entry") is None
    assert len(detector.findings) == 1
    finding = detector.findings[0]
    assert finding.severity == "MEDIUM"
    assert "inconclusive" in finding.detail
    assert "FileNotFoundError" in finding.detail


def test_unavailable_ss_listener_telemetry_is_not_silently_ignored(monkeypatch):
    detector = network_detector.LinuxNetworkDetector()

    def unavailable(_args):
        raise PermissionError("permission denied")

    monkeypatch.setattr(network_detector, "run_command", unavailable)
    detector._check_hidden_listeners()

    assert any(
        finding.module == "LinuxNetworkTelemetry"
        and "ss -tlnp" in finding.detail
        and "PermissionError" in finding.detail
        for finding in detector.findings
    )


def test_all_network_command_failures_are_reported_as_telemetry_gaps(monkeypatch):
    detector = network_detector.LinuxNetworkDetector()

    def denied(_args):
        raise PermissionError("restricted by host policy")

    monkeypatch.setattr(network_detector, "run_command", denied)
    detector._check_hidden_listeners()
    detector._check_hidden_connections()
    detector._check_suspicious_destinations()
    detector._check_insecure_protocols()
    detector._check_arp_anomalies()

    telemetry = [
        finding.detail
        for finding in detector.findings
        if finding.module == "LinuxNetworkTelemetry"
    ]
    assert any("ss -tlnp" in detail for detail in telemetry)
    assert any("ss -tnp" in detail for detail in telemetry)
    assert any("ip neigh show" in detail for detail in telemetry)
    assert all("inconclusive" in detail for detail in telemetry)


def test_hidden_listener_comparison_is_inconclusive_with_partial_procfs(monkeypatch):
    detector = network_detector.LinuxNetworkDetector()
    tcp_data = (
        "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        "0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1\n"
    )

    def read_proc(path):
        if path.endswith("/tcp"):
            return tcp_data
        if path.endswith("/tcp6"):
            detector._record_telemetry_gap(path, "PermissionError")
            return None
        raise AssertionError(f"unexpected procfs source: {path}")

    monkeypatch.setattr(detector, "_read_file", read_proc)
    monkeypatch.setattr(
        network_detector,
        "run_command",
        lambda _args: (
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            "LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:((\"fixture\",pid=1,fd=3))\n"
        ),
    )

    detector._check_hidden_listeners()

    assert not any(finding.severity == "CRITICAL" for finding in detector.findings)
    assert any(
        finding.module == "LinuxNetworkTelemetry" and "/proc/net/tcp6" in finding.detail
        for finding in detector.findings
    )


def test_udp_procfs_ports_are_not_compared_to_tcp_listener_output(monkeypatch):
    detector = network_detector.LinuxNetworkDetector()
    tcp_data = "sl local_address rem_address st\n"
    tcp6_data = "sl local_address rem_address st\n"
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda path: tcp_data if path.endswith("/tcp") else tcp6_data,
    )
    monkeypatch.setattr(
        network_detector,
        "run_command",
        lambda _args: "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n",
    )

    detector._check_hidden_listeners()
    assert not any("hidden listener" in finding.detail for finding in detector.findings)


def test_proc_established_tcp_socket_is_not_reported_as_hidden_listener(monkeypatch):
    detector = network_detector.LinuxNetworkDetector()
    # State 01 is ESTABLISHED, not LISTEN (0A).
    tcp_data = (
        "sl local_address rem_address st\n"
        "0: 00000000:0050 0100007F:C350 01\n"
    )
    tcp6_data = "sl local_address rem_address st\n"
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda path: tcp_data if path.endswith("/tcp") else tcp6_data,
    )
    monkeypatch.setattr(
        network_detector,
        "run_command",
        lambda _args: "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n",
    )

    detector._check_hidden_listeners()
    assert not any("hidden listener" in finding.detail for finding in detector.findings)
