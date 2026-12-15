import detection_modules.linux_process_detector as process_detector


def test_procfs_text_reads_are_bounded(tmp_path):
    source = tmp_path / "large-proc-entry"
    source.write_bytes(b"x" * (process_detector.MAX_PROC_TEXT_BYTES + 4096))

    detector = process_detector.LinuxProcessDetector()
    result = detector._read_file(source)

    assert len(result.encode("utf-8")) < process_detector.MAX_PROC_TEXT_BYTES + 128
    assert result.endswith("[TRUNCATED: procfs input exceeded 64 KiB]")


def test_command_line_redaction_covers_flag_assignment_bearer_and_url_secrets():
    command = (
        "agent --password hunter2 --token=abc123 "
        "API_KEY=key-value Authorization: Bearer eyJhbGciOiJ "
        "https://example.invalid/?access_token=url-secret"
    )

    redacted = process_detector.redact_command_line(command)

    for secret in ["hunter2", "abc123", "key-value", "eyJhbGciOiJ", "url-secret"]:
        assert secret not in redacted
    assert redacted.count("[REDACTED]") >= 5


def test_redaction_covers_prefixed_environment_names_and_provider_flags():
    command = (
        "AWS_SECRET_ACCESS_KEY=aws-cred-123 "
        "GITHUB_TOKEN=github-secret OPENAI_API_KEY=openai-secret "
        "--aws-secret-access-key cli-secret --client-secret=client-cred-123"
    )

    redacted = process_detector.redact_command_line(command)

    for secret in ["aws-cred-123", "github-secret", "openai-secret", "cli-secret", "client-cred-123"]:
        assert secret not in redacted
    assert redacted.count("[REDACTED]") == 5
    assert redacted.endswith("--aws-secret-access-key [REDACTED] --client-secret=[REDACTED]")


def test_ps_procfs_disagreement_is_inconclusive_not_a_hidden_process(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector, "run_command", lambda _args: "777" + chr(10))
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: [])

    def unexpected_read(path, default=""):
        if str(path).endswith("/cmdline"):
            raise AssertionError("a process-churn gap must not read or expose argv")
        return default

    monkeypatch.setattr(detector, "_read_file", unexpected_read)
    detector._check_hidden_via_procfs()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert finding["severity"] == "MEDIUM"
    assert finding["pid"] == 0
    assert "ProcessExitedOrProcfsUnavailable" in finding["detail"]
    assert "HIDDEN_PROCESS" not in str(finding)

def test_zombie_process_finding_does_not_emit_raw_command_line_secrets(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(
        process_detector,
        "run_command",
        lambda _args: "root 777 Z 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
    )
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda path, default="": (
            "PPid: 2" if str(path).endswith("/status")
            else "--token=super-secret-zombie" if str(path).endswith("/cmdline")
            else default
        ),
    )

    detector._check_zombies()
    finding = detector.findings[0].to_dict()

    assert "super-secret-zombie" not in str(finding)
    assert "[REDACTED]" in str(finding)

def test_multiple_ps_procfs_disagreements_are_aggregated_as_telemetry(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector, "run_command", lambda _args: "777" + chr(10) + "888" + chr(10))
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: [])

    detector._check_hidden_via_procfs()

    assert len(detector.findings) == 2
    assert all(finding.module == "LinuxProcessTelemetry" for finding in detector.findings)
    assert all(finding.severity == "MEDIUM" for finding in detector.findings)
    assert all("ProcessExitedOrProcfsUnavailable" in finding.detail for finding in detector.findings)

def test_redaction_consumes_quoted_multiword_credential_values():
    command = (
        'agent API_KEY="secret value with spaces" '
        "AWS_SECRET_ACCESS_KEY='another credential value' "
        '--client-secret "third secret value"'
    )

    redacted = process_detector.redact_command_line(command)

    for secret in [
        "secret value with spaces",
        "another credential value",
        "third secret value",
    ]:
        assert secret not in redacted
    assert redacted.count("[REDACTED]") == 3

def test_redaction_consumes_escaped_quotes_inside_credential_values():
    command = r"""agent API_KEY="alpha \"quoted\" omega" GITHUB_TOKEN='bravo \'quoted\' delta' --client-secret "charlie \"quoted\" echo" """

    redacted = process_detector.redact_command_line(command)

    for secret in ["alpha", "omega", "bravo", "delta", "charlie", "echo"]:
        assert secret not in redacted
    assert redacted.count("[REDACTED]") == 3


def test_malformed_procfs_uid_is_reported_as_inconclusive_not_crash(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["777"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda _path, _default="": "Name:\todd\nUid:\t0 nope 0 0\n",
    )

    detector._check_credential_anomalies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "inconclusive" in finding["detail"]


def test_malformed_procfs_ppid_is_reported_as_inconclusive_not_crash(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["778"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda _path, _default="": "Name:\tworker\nPPid:\tinvalid\n",
    )

    detector._check_orphans()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "inconclusive" in finding["detail"]


def test_process_scan_discards_stale_findings_between_runs(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    detector.findings.append(
        process_detector.ProcessAnomaly(999, "stale", "previous scan finding")
    )
    for method_name in (
        "_check_hidden_via_procfs",
        "_check_credential_anomalies",
        "_check_zombies",
        "_check_orphans",
        "_check_suspicious_names",
    ):
        monkeypatch.setattr(detector, method_name, lambda: None)

    assert detector.scan() == []
    assert detector.findings == []


def test_process_detector_reports_command_output_limit_as_inconclusive(monkeypatch):
    detector = process_detector.LinuxProcessDetector()

    def oversized_command(_args):
        raise process_detector.CommandOutputLimitError("stdout exceeded configured limit")

    monkeypatch.setattr(process_detector, "run_command", oversized_command)
    detector._check_hidden_via_procfs()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "inconclusive" in finding["detail"]
    assert "CommandOutputLimitError" in finding["detail"]


def test_zombie_detector_reports_command_output_limit_as_inconclusive(monkeypatch):
    detector = process_detector.LinuxProcessDetector()

    def oversized_command(_args):
        raise process_detector.CommandOutputLimitError("stdout exceeded configured limit")

    monkeypatch.setattr(process_detector, "run_command", oversized_command)
    detector._check_zombies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "inconclusive" in finding["detail"]
    assert "CommandOutputLimitError" in finding["detail"]


def test_process_scan_surfaces_procfs_enumeration_permission_failure(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector, "run_command", lambda _args: "")

    def denied(_path):
        raise PermissionError("procfs access denied")

    monkeypatch.setattr(process_detector.os, "listdir", denied)
    findings = detector.scan()

    telemetry = [item for item in findings if item["module"] == "LinuxProcessTelemetry"]
    assert len(telemetry) == 4
    assert all("inconclusive" in item["detail"] for item in telemetry)
    assert {item["title"] for item in telemetry} >= {
        "PID 0 (/proc process enumeration) — /proc process enumeration",
        "PID 0 (/proc credential enumeration) — /proc credential enumeration",
        "PID 0 (/proc orphan enumeration) — /proc orphan enumeration",
        "PID 0 (/proc suspicious-name enumeration) — /proc suspicious-name enumeration",
    }


def test_orphan_analysis_exception_is_reported_as_inconclusive(monkeypatch):
    detector = process_detector.LinuxProcessDetector()

    def denied(_path):
        raise PermissionError("sensitive host path must not leak")

    monkeypatch.setattr(process_detector.os, "listdir", denied)
    detector._check_orphans()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "inconclusive" in finding["detail"]
    assert "sensitive host path" not in finding["detail"]


def test_suspicious_name_analysis_exception_is_reported_as_inconclusive(monkeypatch):
    detector = process_detector.LinuxProcessDetector()

    def denied(_path):
        raise PermissionError("sensitive host path must not leak")

    monkeypatch.setattr(process_detector.os, "listdir", denied)
    detector._check_suspicious_names()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "inconclusive" in finding["detail"]
    assert "sensitive host path" not in finding["detail"]


def test_missing_procfs_uid_is_inconclusive_not_assumed_root(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["779"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda _path, _default="": "Name:\tworker\nGid:\t1000 1000 1000 1000\n",
    )

    detector._check_credential_anomalies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "Missing procfs Uid field" in finding["detail"]
    assert "inconclusive" in finding["detail"]


def test_missing_procfs_ppid_is_inconclusive(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["780"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda _path, _default="": "Name:\tworker\nUid:\t1000 1000 1000 1000\n",
    )

    detector._check_orphans()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "Missing procfs PPid field" in finding["detail"]
    assert "inconclusive" in finding["detail"]


def test_zombie_analysis_reports_missing_or_malformed_ppid_as_inconclusive(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(
        process_detector,
        "run_command",
        lambda _args: "root 781 Z 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
    )
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda _path, _default="": "Name:\tzombie\nPPid:\tinvalid\n",
    )

    detector._check_zombies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "PPid field" in finding["detail"]
    assert "inconclusive" in finding["detail"]


def test_procfs_uid_65535_is_not_misclassified_as_invalid(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["782"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda _path, _default="": "Name:\tworker\nUid:\t65535 65535 65535 65535\n",
    )

    detector._check_credential_anomalies()

    assert detector.findings == []


def test_procfs_uid_outside_unsigned_32_bit_range_is_inconclusive(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["783"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda _path, _default="": "Name:\tworker\nUid:\t4294967296 0 0 0\n",
    )

    detector._check_credential_anomalies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "inconclusive" in finding["detail"]



def test_credential_scan_reports_process_exit_during_status_read(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["784"])
    monkeypatch.setattr(detector, "_read_file", lambda _path, _default="": "")

    detector._check_credential_anomalies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "ProcessExitedOrProcfsUnavailable" in finding["detail"]
    assert "PID 784" in finding["title"]


def test_orphan_scan_reports_process_exit_during_status_read(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["785"])
    monkeypatch.setattr(detector, "_read_file", lambda _path, _default="": "")

    detector._check_orphans()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "ProcessExitedOrProcfsUnavailable" in finding["detail"]


def test_suspicious_name_scan_reports_process_exit_during_status_read(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["786"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda path, _default="": "worker --token=not-a-secret\x00" if str(path).endswith("/cmdline") else "",
    )

    detector._check_suspicious_names()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert "ProcessExitedOrProcfsUnavailable" in finding["detail"]


def test_process_name_containing_deleted_is_not_misclassified_as_unlinked_executable(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector, "run_command", lambda _args: "")
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["777"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda path, default="": "777 (deleted-worker) S 1 0 0" if str(path).endswith("/stat") else default,
    )
    monkeypatch.setattr(process_detector.os, "readlink", lambda _path: "/usr/bin/worker")

    detector._check_hidden_via_procfs()

    assert detector.findings == []


def test_unlinked_executable_is_a_medium_triage_indicator(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector, "run_command", lambda _args: "")
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["778"])
    monkeypatch.setattr(detector, "_read_file", lambda _path, default="": "")
    monkeypatch.setattr(
        process_detector.os,
        "readlink",
        lambda _path: "/usr/bin/worker (deleted)",
    )

    detector._check_hidden_via_procfs()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcess"
    assert finding["severity"] == "MEDIUM"
    assert "unlinked file" in finding["detail"]



def test_effective_root_with_unprivileged_real_uid_is_triage_not_proof(monkeypatch):
    detector = process_detector.LinuxProcessDetector()
    monkeypatch.setattr(process_detector.os, "listdir", lambda _path: ["789"])
    monkeypatch.setattr(
        detector,
        "_read_file",
        lambda _path, _default="": "Name:\tsetuid-helper\nUid:\t1000 0 0 0\n",
    )

    detector._check_credential_anomalies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["severity"] == "MEDIUM"
    assert finding["module"] == "LinuxProcess"
    assert "set-user-ID programs" in finding["detail"]
    assert "executable provenance" in finding["detail"]



def test_procfs_root_override_supports_isolated_credential_fixture(tmp_path):
    proc_root = tmp_path / "proc"
    suspicious = proc_root / "101"
    ordinary = proc_root / "202"
    suspicious.mkdir(parents=True)
    ordinary.mkdir()
    (suspicious / "status").write_text(
        "Name:\tsuid-fixture\nUid:\t1000\t0\t0\t0\n",
        encoding="utf-8",
    )
    (ordinary / "status").write_text(
        "Name:\tordinary-fixture\nUid:\t1000\t1000\t1000\t1000\n",
        encoding="utf-8",
    )

    detector = process_detector.LinuxProcessDetector(proc_root=proc_root)
    detector._check_credential_anomalies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["pid"] == 101
    assert finding["module"] == "LinuxProcess"
    assert finding["severity"] == "MEDIUM"
    assert "set-user-ID programs" in finding["detail"]


def test_isolated_procfs_disappearance_is_reported_as_telemetry_gap(tmp_path):
    proc_root = tmp_path / "proc"
    (proc_root / "303").mkdir(parents=True)
    detector = process_detector.LinuxProcessDetector(proc_root=proc_root)

    detector._check_credential_anomalies()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert finding["module"] == "LinuxProcessTelemetry"
    assert finding["severity"] == "MEDIUM"
    assert "ProcessExitedOrProcfsUnavailable" in finding["detail"]



def test_full_process_scan_runs_against_isolated_procfs_without_host_process_reads(tmp_path, monkeypatch):
    proc_root = tmp_path / "proc"
    process = proc_root / "101"
    process.mkdir(parents=True)
    (process / "status").write_text(
        "Name:\tworker\nState:\tS (sleeping)\nPPid:\t2\nUid:\t1000\t1000\t1000\t1000\n",
        encoding="utf-8",
    )
    (process / "cmdline").write_bytes(b"python\x00app.py\x00--config\x00/etc/app.conf")

    calls = []

    def fake_run_command(args):
        calls.append(args)
        if args == ["ps", "-eo", "pid", "--no-headers"]:
            return "101\n"
        if args == ["ps", "aux", "--state", "Z", "--no-headers"]:
            return ""
        raise AssertionError(f"unexpected host command: {args}")

    monkeypatch.setattr(process_detector, "run_command", fake_run_command)
    detector = process_detector.LinuxProcessDetector(proc_root=proc_root)

    findings = detector.scan()

    assert findings == []
    assert calls == [
        ["ps", "-eo", "pid", "--no-headers"],
        ["ps", "aux", "--state", "Z", "--no-headers"],
    ]



def test_python_config_flag_is_not_misclassified_as_inline_code(tmp_path):
    proc_root = tmp_path / "proc"
    process = proc_root / "404"
    process.mkdir(parents=True)
    (process / "status").write_text("Name:\tpython\n", encoding="utf-8")
    cmdline = process / "cmdline"

    cmdline.write_bytes(b"python\x00app.py\x00--config\x00/etc/app.conf")
    ordinary = process_detector.LinuxProcessDetector(proc_root=proc_root)
    ordinary._check_suspicious_names()
    assert ordinary.findings == []

    cmdline.write_bytes(b"python\x00-c\x00print(1)")
    inline = process_detector.LinuxProcessDetector(proc_root=proc_root)
    inline._check_suspicious_names()
    assert len(inline.findings) == 1
    assert inline.findings[0].severity == "HIGH"


def test_suspicious_process_finding_redacts_credential_arguments(tmp_path):
    proc_root = tmp_path / "proc"
    process = proc_root / "909"
    process.mkdir(parents=True)
    (process / "status").write_text("Name:\tpython\n", encoding="utf-8")
    (process / "cmdline").write_bytes(
        b"python\x00-c\x00curl https://example.test --api-key super-secret-value"
    )

    detector = process_detector.LinuxProcessDetector(proc_root=proc_root)
    detector._check_suspicious_names()

    assert len(detector.findings) == 1
    finding = detector.findings[0].to_dict()
    assert "super-secret-value" not in finding["detail"]
    assert "[REDACTED]" in finding["detail"]
