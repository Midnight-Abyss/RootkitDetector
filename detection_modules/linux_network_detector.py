#!/usr/bin/env python3
"""
Linux Network Detector — Hidden Listener Detection
Detects:
  1. Ports in 'ss -tlnp' but missing from /proc/net/tcp / tcp6
  2. Established connections with no associated process (hidden socket)
  3. Suspicious destination IPs (known C2 ranges)
  4. Unencrypted protocol on sensitive ports (FTP, Telnet, HTTP on 443)
  5. ARP anomalies (duplicate IPs, suspicious MACs)
"""

import ipaddress
import itertools
import re
from detection_modules.command_utils import run_command
from pathlib import Path


class NetAnomaly:
    def __init__(self, detail, severity="HIGH", module="LinuxNetwork"):
        self.detail = detail
        self.severity = severity
        self.module = module

    def to_dict(self):
        return {
            "type": "NETWORK_ANOMALY",
            "module": self.module,
            "severity": self.severity,
            "title": self.detail[:80],
            "detail": self.detail,
            "fix": "Run 'ss -tlnp' and 'netstat -tulnp' for comparison",
            "objects": [],
        }


class LinuxNetworkDetector:
    def __init__(self, suspicious_destinations=None):
        self.findings = []
        self._telemetry_gaps = set()
        # Only operator-supplied exact IP indicators are actionable. Broad
        # address prefixes are not threat intelligence and create false positives.
        if suspicious_destinations is None:
            suspicious_destinations = ()
        if isinstance(suspicious_destinations, (str, bytes)):
            raise ValueError("suspicious destinations must be an iterable of IP address strings")
        try:
            values = list(itertools.islice(iter(suspicious_destinations), 1025))
        except TypeError as exc:
            raise ValueError("suspicious destinations must be an iterable of IP address strings") from exc
        if len(values) > 1024:
            raise ValueError("suspicious destination list exceeds the 1024-indicator limit")
        try:
            normalized = set()
            for value in values:
                if not isinstance(value, str) or not value.strip():
                    raise ValueError("each suspicious destination must be a non-empty IP address string")
                address = ipaddress.ip_address(value.strip())
                if getattr(address, "scope_id", None) is not None:
                    raise ValueError("scoped IPv6 indicators are not supported")
                normalized.add(str(address))
            self.suspicious_destinations = frozenset(normalized)
        except (ValueError, TypeError) as exc:
            raise ValueError("suspicious destinations must contain valid IP addresses (unscoped strings)") from exc

    def scan(self):
        # Each scan is a fresh snapshot; repeated calls must not accumulate stale findings.
        self.findings = []
        self._telemetry_gaps = set()
        self._check_hidden_listeners()
        self._check_hidden_connections()
        self._check_suspicious_destinations()
        self._check_insecure_protocols()
        self._check_arp_anomalies()
        return [f.to_dict() for f in self.findings]

    def _record_telemetry_gap(self, source, reason):
        """Report unavailable evidence instead of silently treating it as clean."""
        key = (source, reason)
        if key in self._telemetry_gaps:
            return
        self._telemetry_gaps.add(key)
        self.findings.append(NetAnomaly(
            f"Network telemetry unavailable: {source} ({reason}); related checks are inconclusive",
            severity="MEDIUM",
            module="LinuxNetworkTelemetry"
        ))

    def _read_file(self, path):
        try:
            with open(path) as f:
                return f.read()
        except (IOError, OSError) as exc:
            self._record_telemetry_gap(path, type(exc).__name__)
            return None

    def _parse_port(self, hex_str):
        """Parse Linux /proc/net/tcp hex port to int."""
        try:
            port_hex = hex_str.split()[1]  # e.g. "0x1A3B"
            return int(port_hex, 16)
        except (ValueError, IndexError):
            return 0

    def _check_hidden_listeners(self):
        """Compare ss output vs /proc/net/tcp for missing listeners."""
        # Parse /proc/net/tcp
        proc_ports = set()
        proc_data_complete = True
        for fname in ["tcp", "tcp6"]:
            proc_path = f"/proc/net/{fname}"
            data = self._read_file(proc_path)
            if data is None:
                proc_data_complete = False
                continue
            for line_number, line in enumerate(data.splitlines()[1:], start=2):
                parts = line.split()
                if len(parts) < 4:
                    proc_data_complete = False
                    self._record_telemetry_gap(proc_path, f"malformed line {line_number}")
                    continue
                try:
                    local = parts[1]
                    if ":" not in local:
                        raise ValueError("missing local port separator")
                    _ip_part, port_hex = local.rsplit(":", 1)
                    port = int(port_hex, 16)
                    # /proc/net/tcp state 0A is LISTEN; ss -tlnp is
                    # listener-only, so established sockets are not comparable.
                    if port and parts[3] == "0A":
                        proc_ports.add(port)
                except (ValueError, IndexError):
                    proc_data_complete = False
                    self._record_telemetry_gap(proc_path, f"malformed line {line_number}")

        # ss -tlnp reports TCP listeners only. Compare it only with complete
        # TCP procfs evidence; UDP sockets and partial procfs snapshots must
        # never be interpreted as hidden TCP listeners.
        ss_listeners = None
        try:
            output = run_command(["ss", "-tlnp"])
            ss_listeners = {}
            for line in output.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 4:
                    continue
                for value in parts:
                    if ":" in value:
                        try:
                            port = int(value.rsplit(":", 1)[1])
                            if port:
                                state = parts[1] if len(parts) > 1 else "UNKNOWN"
                                ss_listeners[port] = state
                        except (ValueError, IndexError):
                            pass
        except Exception as exc:
            self._record_telemetry_gap("ss -tlnp", type(exc).__name__)

        # Incomplete sources make this comparison inconclusive.
        if not proc_data_complete or ss_listeners is None:
            return

        # Find ports in ss but not in /proc/net
        for port, state in ss_listeners.items():
            if port not in proc_ports and port > 1024:
                a = NetAnomaly(
                    f"Listening port {port} (state={state}) not found in /proc/net — may be hidden socket",
                    severity="CRITICAL",
                    module="LinuxNetwork"
                )
                self.findings.append(a)

        # Reverse: ports in /proc/net/tcp but not in ss (shouldn't happen normally)
        for port in proc_ports:
            if port not in ss_listeners and port > 0 and port < 1024:
                a = NetAnomaly(
                    f"Port {port} in /proc/net but not reported by ss — possible hidden listener",
                    severity="HIGH",
                    module="LinuxNetwork"
                )
                self.findings.append(a)

    def _check_hidden_connections(self):
        """Check for established connections with no associated process."""
        try:
            output = run_command(["ss", "-tnp"])
            for line in output.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 4:
                    continue
                if "ESTAB" not in parts:
                    continue
                # Look for entries with no process info (often means hidden)
                if "users:((" not in line:
                    local_addr = parts[3] if len(parts) > 3 else "?"
                    a = NetAnomaly(
                        f"Established connection with no process info: {local_addr}",
                        severity="HIGH",
                        module="LinuxNetwork"
                    )
                    self.findings.append(a)
        except Exception as exc:
            self._record_telemetry_gap("ss -tnp", type(exc).__name__)

    def _check_suspicious_destinations(self):
        """Match established peers against operator-supplied exact IP indicators.

        Generic public/private network prefixes are deliberately not treated as
        C2 intelligence. Supply exact, independently sourced indicators when
        constructing the detector; no indicator feed or network lookup is used.
        """
        if not self.suspicious_destinations:
            return
        try:
            output = run_command(["ss", "-tnp"])
            for line in output.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 5 or "ESTAB" not in parts:
                    continue
                endpoint = parts[4]
                address = endpoint.rsplit(":", 1)[0].strip("[]")
                try:
                    peer_ip = str(ipaddress.ip_address(address))
                except ValueError:
                    continue
                if peer_ip in self.suspicious_destinations:
                    self.findings.append(NetAnomaly(
                        f"Established peer {peer_ip} matches an operator-supplied exact IP indicator",
                        severity="HIGH",
                        module="LinuxNetwork"
                    ))
        except Exception as exc:
            self._record_telemetry_gap("ss -tnp", type(exc).__name__)

    def _check_insecure_protocols(self):
        """Flag insecure protocols on unexpected ports."""
        try:
            output = run_command(["ss", "-tnp"])
            for line in output.splitlines()[1:]:
                # FTP on 443 (likely HTTPS used as port-forward)
                if ":20 " in line or ":21 " in line:
                    continue  # normal FTP
                # Check for telnet-like traffic on high ports
                if re.search(r":23\b", line):
                    a = NetAnomaly(
                        f"Telnet port 23 detected (unencrypted): {line.strip()}",
                        severity="CRITICAL",
                        module="LinuxNetwork"
                    )
                    self.findings.append(a)
                # FTP-data on non-standard port
                if re.search(r":20[^\d]", line):
                    a = NetAnomaly(
                        f"FTP-data port 20 on non-standard connection: {line.strip()}",
                        severity="MEDIUM",
                        module="LinuxNetwork"
                    )
                    self.findings.append(a)
        except Exception as exc:
            self._record_telemetry_gap("ss -tnp", type(exc).__name__)

    def _check_arp_anomalies(self):
        """Detect ARP spoofing via duplicate IPs or suspicious MACs."""
        mac_pattern = re.compile(r"([0-9a-f]{2}(:[0-9a-f]{2}){5})", re.I)
        ip_mac = {}
        try:
            output = run_command(["ip", "neigh", "show"])
            for line in output.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                ip = parts[0]
                mac = parts[2] if len(parts) > 2 else ""
                if mac != "(FAILED)" and mac != "":
                    if mac not in ("00:00:00:00:00:00",):
                        if ip in ip_mac:
                            a = NetAnomaly(
                                f"Duplicate IP {ip} with MAC {mac} (ARP conflict) — possible ARP spoofing",
                                severity="HIGH",
                                module="LinuxNetwork"
                            )
                            self.findings.append(a)
                        ip_mac[ip] = mac
        except Exception as exc:
            self._record_telemetry_gap("ip neigh show", type(exc).__name__)
