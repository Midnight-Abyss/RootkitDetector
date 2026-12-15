#!/usr/bin/env python3
"""
Linux process triage using procfs and process metadata.

These userspace heuristics identify anomalies for investigation. A comparison
between ps and /proc is not independent kernel visibility evidence and cannot
by itself establish DKOM-style process hiding.
"""

import os
import re
from detection_modules.command_utils import CommandOutputLimitError, run_command
import pwd
import json
from pathlib import Path


MAX_PROC_TEXT_BYTES = 64 * 1024
_SECRET_ARGUMENT = re.compile(
    r"""(?i)(?<!\S)(--?[A-Za-z0-9_-]*(?:password|passwd|token|secret|api[-_]?key|access[-_]?key|authorization|client[-_]?secret)[A-Za-z0-9_-]*(?:=|\s+))(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s]+)"""
)
_SECRET_ASSIGNMENT = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:password|passwd|token|secret|api[-_]?key|access[-_]?key|authorization|client[-_]?secret)[A-Z0-9_]*)\s*=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s]+)"""
)
_BEARER_VALUE = re.compile(r"""(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+""")
_URL_SECRET = re.compile(r"""(?i)([?&](?:access_token|token|api_key|key|secret|password)=)[^&\s]+""")


def redact_command_line(value):
    """Remove common credential-shaped argv values before emitting findings."""
    if not isinstance(value, str):
        return ""
    value = _SECRET_ARGUMENT.sub(lambda match: match.group(1) + "[REDACTED]", value)
    value = _SECRET_ASSIGNMENT.sub(lambda match: match.group(1) + "=[REDACTED]", value)
    value = _BEARER_VALUE.sub(lambda match: match.group(1) + "[REDACTED]", value)
    return _URL_SECRET.sub(lambda match: match.group(1) + "[REDACTED]", value)


class ProcessAnomaly:
    def __init__(self, pid, name, detail, severity="HIGH", module="LinuxProcess"):
        self.pid = pid
        self.name = name
        self.detail = detail
        self.severity = severity
        self.module = module

    def to_dict(self):
        return {
            "type": "PROCESS_ANOMALY",
            "module": self.module,
            "severity": self.severity,
            "title": f"PID {self.pid} ({self.name}) — {self.name}",
            "detail": self.detail,
            "pid": self.pid,
            "fix": "Inspect with 'cat /proc/<pid>/status' and 'ls -la /proc/<pid>/'",
            "objects": [f"pid:{self.pid}", self.name],
        }


class LinuxProcessDetector:
    def __init__(self, proc_root="/proc"):
        """Initialize with a procfs root; alternate roots enable isolated lab fixtures."""
        self.proc = Path(proc_root)
        self.findings = []

    def scan(self):
        """Run all process detection heuristics and return only this scan's findings."""
        self.findings = []
        self._check_hidden_via_procfs()
        self._check_credential_anomalies()
        self._check_zombies()
        self._check_orphans()
        self._check_suspicious_names()
        return [f.to_dict() for f in self.findings]

    def _record_telemetry_gap(self, source, reason):
        self.findings.append(ProcessAnomaly(
            0,
            source,
            f"Process telemetry unavailable: {source} ({reason}); related checks are inconclusive",
            severity="MEDIUM",
            module="LinuxProcessTelemetry",
        ))

    def _list_proc_entries(self, source):
        try:
            return os.listdir(self.proc)
        except OSError as exc:
            self._record_telemetry_gap(source, type(exc).__name__)
            return None

    def _read_file(self, path, default=""):
        try:
            with open(path, "rb") as f:
                raw = f.read(MAX_PROC_TEXT_BYTES + 1)
            truncated = len(raw) > MAX_PROC_TEXT_BYTES
            content = raw[:MAX_PROC_TEXT_BYTES].decode("utf-8", errors="replace")
            return content + ("\n[TRUNCATED: procfs input exceeded 64 KiB]" if truncated else "")
        except (IOError, OSError):
            return default

    def _read_process_status(self, pid, source):
        """Read a live process status and report races/inaccessible procfs as telemetry gaps."""
        status = self._read_file(self.proc / str(pid) / "status", "")
        if not status:
            self._record_telemetry_gap(
                f"{source} (PID {pid})", "ProcessExitedOrProcfsUnavailable"
            )
        return status

    def _check_hidden_via_procfs(self):
        """Report ps/procfs disagreement as inconclusive, never proof of hiding.

        ps normally obtains its process inventory from procfs too, so the two
        observations are not independent sources of kernel process truth.
        A PID can also exit between the ps snapshot and /proc enumeration.
        """
        try:
            ps_output = run_command(["ps", "-eo", "pid", "--no-headers"])
            ps_pids = set()
            for line in ps_output.splitlines():
                value = line.strip()
                if value:
                    ps_pids.add(int(value))

            entries = self._list_proc_entries("/proc process enumeration")
            if entries is None:
                return
            proc_pids = set()
            for entry in entries:
                if entry.isdigit():
                    pid = int(entry)
                    # The comm field in /proc/<pid>/stat is process-controlled
                    # text; searching it for "deleted" is not evidence that the
                    # executable was unlinked. Inspect the exe symlink instead.
                    try:
                        executable = os.readlink(self.proc / str(pid) / "exe")
                    except OSError:
                        executable = ""
                    if executable.endswith(" (deleted)"):
                        self.findings.append(ProcessAnomaly(
                            pid,
                            "UnlinkedExecutable",
                            "The process executable points to an unlinked file; this can occur during normal package updates and requires triage",
                            severity="MEDIUM",
                            module="LinuxProcess",
                        ))
                    proc_pids.add(pid)

            # This difference is consistent with ordinary process churn and
            # cannot establish DKOM: ps and /proc are generally procfs-backed.
            for pid in sorted(ps_pids - proc_pids):
                self._record_telemetry_gap(
                    f"PID {pid} absent from /proc during visibility comparison",
                    "ProcessExitedOrProcfsUnavailable",
                )
        except CommandOutputLimitError as exc:
            self._record_telemetry_gap("ps -eo pid", type(exc).__name__)
        except Exception as exc:
            self._record_telemetry_gap("process visibility comparison", type(exc).__name__)

    def _check_credential_anomalies(self):
        """Check for negative UIDs, UID mismatches — common inprivilege escalation."""
        entries = self._list_proc_entries("/proc credential enumeration")
        if entries is None:
            return
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            status = self._read_process_status(pid, "credential analysis")
            if not status:
                continue
            lines = {}
            for line in status.splitlines():
                if ":" in line:
                    k, _, v = line.partition(":")
                    lines[k.strip()] = v.strip()

            uid_value = lines.get("Uid")
            name = lines.get("Name", str(pid))
            if uid_value is None:
                self.findings.append(ProcessAnomaly(
                    pid, name,
                    "Missing procfs Uid field; credential analysis is inconclusive",
                    severity="MEDIUM",
                    module="LinuxProcessTelemetry",
                ))
                continue
            uid = uid_value.split()
            if len(uid) != 4:
                self.findings.append(ProcessAnomaly(
                    pid, name,
                    "Expected four procfs Uid values; credential analysis is inconclusive",
                    severity="MEDIUM",
                    module="LinuxProcessTelemetry",
                ))
                continue
            try:
                real_uid, effective_uid, saved_uid, filesystem_uid = (
                    int(value) for value in uid
                )
            except ValueError:
                self.findings.append(ProcessAnomaly(
                    pid, name,
                    "Unable to parse procfs Uid fields; credential analysis is inconclusive",
                    severity="MEDIUM",
                    module="LinuxProcessTelemetry",
                ))
                continue
            uid_values = (real_uid, effective_uid, saved_uid, filesystem_uid)
            if any(value < 0 or value > 0xFFFFFFFF for value in uid_values):
                self.findings.append(ProcessAnomaly(
                    pid, name,
                    "Procfs Uid value is outside the Linux 32-bit uid_t range; credential analysis is inconclusive",
                    severity="MEDIUM",
                    module="LinuxProcessTelemetry",
                ))
                continue

            # Set-user-ID programs legitimately run with EUID 0 while
            # retaining the invoking user's real UID. This is a triage signal,
            # not proof of privilege escalation without executable provenance.
            if effective_uid == 0 and real_uid != 0:
                self.findings.append(ProcessAnomaly(
                    pid,
                    name,
                    (
                        f"EUID=0 (root) while RUID={real_uid}; this can be "
                        "expected for set-user-ID programs and requires "
                        "executable provenance and audit-log correlation"
                    ),
                    severity="MEDIUM",
                    module="LinuxProcess",
                ))

    def _check_zombies(self):
        """Detect zombie processes with non-zero parent (real zombies)."""
        try:
            zombie_output = run_command(["ps", "aux", "--state", "Z", "--no-headers"])
            for line in zombie_output.splitlines():
                parts = line.split(None, 10)
                if len(parts) >= 2:
                    pid = int(parts[1])
                    state = parts[2] if len(parts) > 2 else "Z"
                    # Zombies should have ppid=1 or init, otherwise parent died abnormally
                    status = self._read_file(self.proc / str(pid) / "status", "")
                    ppid_value = None
                    for line2 in status.splitlines():
                        if line2.startswith("PPid:"):
                            fields = line2.split()
                            ppid_value = fields[1] if len(fields) == 2 else ""
                            break
                    if ppid_value is None or not ppid_value.isdecimal():
                        self.findings.append(ProcessAnomaly(
                            pid, "zombie",
                            "Missing or malformed procfs PPid field; zombie analysis is inconclusive",
                            severity="MEDIUM",
                            module="LinuxProcessTelemetry",
                        ))
                        continue
                    ppid = int(ppid_value)
                    if ppid != 1 and ppid != 0:
                        cmdline = self._read_file(self.proc / str(pid) / "cmdline", "zombie").replace("\x00", " ")
                        safe_cmdline = redact_command_line(cmdline)
                        a = ProcessAnomaly(
                            pid, safe_cmdline[:40],
                            f"Zombie PID {pid} with non-init parent (PPid={ppid}) — parent may have crashed",
                            severity="MEDIUM"
                        )
                        self.findings.append(a)
        except CommandOutputLimitError as exc:
            self._record_telemetry_gap("ps aux --state Z", type(exc).__name__)
        except Exception as exc:
            self._record_telemetry_gap("zombie process collection", type(exc).__name__)

    def _check_orphans(self):
        """Processes whose parent is PID 1 but name is NOT init/systemd."""
        try:
            entries = self._list_proc_entries("/proc orphan enumeration")
            if entries is None:
                return
            for entry in entries:
                if not entry.isdigit():
                    continue
                pid = int(entry)
                status = self._read_process_status(pid, "orphan analysis")
                if not status:
                    continue
                lines = {}
                for line in status.splitlines():
                    if ":" in line:
                        k, _, v = line.partition(":")
                        lines[k.strip()] = v.strip()
                ppid_value = lines.get("PPid")
                if ppid_value is None:
                    name = lines.get("Name", str(pid))
                    self.findings.append(ProcessAnomaly(
                        pid, name,
                        "Missing procfs PPid field; orphan analysis is inconclusive",
                        severity="MEDIUM",
                        module="LinuxProcessTelemetry",
                    ))
                    continue
                try:
                    ppid = int(ppid_value)
                except ValueError:
                    name = lines.get("Name", str(pid))
                    self.findings.append(ProcessAnomaly(
                        pid, name,
                        "Unable to parse procfs PPid field; orphan analysis is inconclusive",
                        severity="MEDIUM",
                        module="LinuxProcessTelemetry",
                    ))
                    continue
                name = lines.get("Name", "")
                if ppid == 1 and name not in ("1", "init", "systemd", "[init]", "bash"):
                    a = ProcessAnomaly(
                        pid, name,
                        f"Orphan process with PPid=1 but name='{name}' — may be a detached backdoor",
                        severity="MEDIUM"
                    )
                    self.findings.append(a)
        except Exception as exc:
            self._record_telemetry_gap(
                "orphan process analysis", type(exc).__name__
            )

    def _check_suspicious_names(self):
        """Flag processes with obfuscated/look-alike names."""
        suspicious = ["xmr", "crypto", "nanocore", "emotet", "trickbot", "qbot",
                      "tor", "proxy", "nc ", "mkfifo", "curl", "wget", r"\\bpython(?:\\d+(?:\\.\\d+)*)?\\s+-c(?:\\s|$)",
                      "base64", "/dev/shm", "/tmp/"]
        try:
            entries = self._list_proc_entries("/proc suspicious-name enumeration")
            if entries is None:
                return
            for entry in entries:
                if not entry.isdigit():
                    continue
                pid = int(entry)
                cmdline = self._read_file(self.proc / str(pid) / "cmdline", "").replace("\x00", " ")
                safe_cmdline = redact_command_line(cmdline)
                status = self._read_process_status(pid, "suspicious-name analysis")
                name = ""
                for line in status.splitlines():
                    if line.startswith("Name:"):
                        name = line.split()[1]
                        break
                import re
                for pat in suspicious:
                    if re.search(pat, (cmdline + name).lower()):
                        a = ProcessAnomaly(
                            pid, name,
                            f"Suspicious cmdline pattern matched '{pat}': {safe_cmdline[:80]}",
                            severity="HIGH"
                        )
                        self.findings.append(a)
                        break
        except Exception as exc:
            self._record_telemetry_gap(
                "suspicious process-name analysis", type(exc).__name__
            )
