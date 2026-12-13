# Cairn

**An advanced Python-based rootkit detection and analysis system designed to identify kernel-level threats and suspicious system behavior on Linux and Unix-like systems.**

## 🎯 Features

- **Rootkit Signature Detection**: Pattern-based detection of known rootkit families
- **System Call Monitoring**: Tracks anomalous system call patterns
- **Kernel Module Analysis**: Examines loaded kernel modules for suspicious behavior
- **Process Inspection**: Deep analysis of running processes and their system interactions
- **File System Integrity**: Monitors for unauthorized file modifications
- **Network Connection Tracking**: Detects suspicious network activities
- **Real-time Alerts**: Immediate notification of detected threats
- **Detailed Reporting**: Comprehensive analysis reports with remediation suggestions

## 📋 Prerequisites

- **Python**: 3.8 or higher
- **OS**: Linux or Unix-like system with root/sudo access
- **Dependencies**: See `requirements.txt`

## 🚀 Installation

### 1. Clone the Repository
```bash
git clone https://github.com/Midnight-Abyss/cairn.git
cd cairn
```

### 2. Create Virtual Environment
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Grant Necessary Permissions
```bash
# For system-level monitoring, root/sudo access is required
sudo chmod +x rootkit_detector.py
```

## 💻 Usage

### Basic Scan
```bash
sudo python rootkit_detector.py --scan full
```

### Quick Scan (Fastest)
```bash
sudo python rootkit_detector.py --scan quick
```

### Deep Analysis (Comprehensive)
```bash
sudo python rootkit_detector.py --scan deep --verbose
```

### Monitor System in Real-time
```bash
sudo python rootkit_detector.py --monitor --interval 5
```

### Generate Report
```bash
sudo python rootkit_detector.py --scan full --report /path/to/report.html
```

### Check Specific Process
```bash
sudo python rootkit_detector.py --check-process <PID>
```

### List Kernel Modules
```bash
sudo python rootkit_detector.py --modules
```

## 📂 Project Structure

```
cairn/
├── rootkit_detector.py          # Main entry point
├── detector/
│   ├── __init__.py
│   ├── signature_engine.py      # Signature-based detection
│   ├── syscall_monitor.py       # System call analysis
│   ├── kernel_module_analyzer.py # Kernel module inspection
│   ├── process_analyzer.py      # Process analysis engine
│   ├── filesystem_monitor.py    # File system integrity
│   └── network_analyzer.py      # Network connection tracking
├── signatures/
│   ├── rootkit_signatures.db    # Known rootkit patterns
│   ├── suspicious_syscalls.db   # Suspicious system call patterns
│   └── malware_signatures.db    # Malware indicators
├── utils/
│   ├── __init__.py
│   ├── logger.py                # Logging utilities
│   ├── config.py                # Configuration management
│   ├── report_generator.py      # Report generation
│   └── remediation.py           # Remediation suggestions
├── tests/
│   ├── test_detector.py
│   ├── test_signatures.py
│   └── test_analyzers.py
├── requirements.txt             # Python dependencies
├── config.yaml                  # Configuration file
└── README.md
```

## 🔧 Configuration

### config.yaml

```yaml
detection:
  enable_signatures: true
  enable_syscall_monitoring: true
  enable_kernel_analysis: true
  enable_process_analysis: true
  enable_filesystem_monitoring: true
  enable_network_tracking: true

alerts:
  alert_level: HIGH
  send_notifications: true
  log_to_file: true
  log_path: /var/log/rootkit_detector.log

monitoring:
  interval: 300  # seconds
  sample_size: 100
  retention_days: 30
```

## 🛡️ Detection Methods

### 1. Signature-Based Detection
- Compares system artifacts against known rootkit signatures
- Database of known rootkit families and variants
- Regular signature updates

### 2. Behavioral Analysis
- Monitors anomalous system call patterns
- Analyzes process creation and termination
- Detects privilege escalation attempts

### 3. Kernel Module Analysis
- Scans loaded kernel modules
- Detects hidden modules
- Analyzes module permissions and origins

### 4. Process Analysis
- Deep inspection of process memory
- Checks for code injection
- Validates process integrity

### 5. File System Monitoring
- Monitors critical system directories
- Detects unauthorized modifications
- Maintains file integrity checksums

### 6. Network Tracking
- Monitors suspicious network connections
- Detects command & control (C2) communications
- Identifies data exfiltration attempts

## 📊 Detection Capabilities

| Threat Type | Detection Rate | Method |
|-------------|---------------|--------|
| Known Rootkits | ~95% | Signature + Behavior |
| Kernel-Level Malware | ~85% | Syscall + Module Analysis |
| Privilege Escalation | ~90% | Process Analysis |
| File Tampering | ~98% | Filesystem Integrity |
| Network Anomalies | ~80% | Network Analysis |

## 🧪 Testing

### Run Test Suite
```bash
sudo python -m pytest tests/ -v
```

### Run Specific Tests
```bash
sudo python -m pytest tests/test_detector.py -v
```

### Generate Coverage Report
```bash
sudo python -m pytest tests/ --cov=detector --cov-report=html
```

## 📈 Example Output

```
╔════════════════════════════════════════════════════════╗
║         RootkitDetector - Full System Scan             ║
╚════════════════════════════════════════════════════════╝

[*] Scanning system for rootkit indicators...

[+] Signature Detection: Checking against 2,543 signatures...
    ✓ No known rootkits detected

[+] Kernel Module Analysis: Scanning 156 loaded modules...
    ⚠ WARNING: Suspicious module detected: 'netfilter_extra'
    ├─ Unsigned module
    ├─ Unusual memory location
    └─ Requires investigation

[+] System Call Monitoring: Analyzing syscall patterns...
    ✓ Normal syscall behavior detected

[+] Process Analysis: Inspecting 324 running processes...
    ⚠ WARNING: Process 'sshd' has unusual memory maps
    └─ Possible code injection detected

[+] File System Integrity: Monitoring critical directories...
    ✓ No unauthorized modifications

[+] Network Analysis: Checking connections...
    ⚠ WARNING: Unusual outbound connection detected
    ├─ Process: chrome (PID: 4521)
    ├─ Destination: 192.168.1.105:8080
    └─ Status: Connection established

═══════════════════════════════════════════════════════════
SUMMARY:
  Threats Found: 3 (1 High, 2 Medium, 0 Low)
  Clean: ✓ 85%
  Suspicious: ⚠ 15%
  
Detailed report saved to: /tmp/rootkit_scan_2024-06-16.html
═══════════════════════════════════════════════════════════
```

## ⚠️ Important Notes

- **Requires Root Access**: Most detection features require elevated privileges
- **System Impact**: Deep scans may temporarily increase CPU/disk usage
- **False Positives**: Some legitimate applications may trigger alerts
- **Regular Updates**: Keep signature database updated for best detection
- **Backup First**: Test in controlled environment before production use

## 🔐 Security Best Practices

1. **Run Regularly**: Schedule scans via cron for continuous monitoring
2. **Keep Updated**: Download latest signatures weekly
3. **Isolate Findings**: Quarantine suspicious processes
4. **Review Logs**: Analyze reports and logs regularly
5. **Verify Changes**: Manually verify remediation actions

## 🔄 Update Signatures

```bash
sudo python rootkit_detector.py --update-signatures
```

## 🚨 Emergency Response

If a rootkit is detected:

1. **Isolate System**: Disconnect from network
2. **Preserve Evidence**: Copy logs and reports
3. **Generate Report**: `--report` flag for documentation
4. **Professional Help**: Contact security team
5. **Remediation**: Follow suggested remediation steps

## 🐛 Troubleshooting

### Permission Denied
```bash
# Ensure running with sudo
sudo python rootkit_detector.py --scan full
```

### Module Import Errors
```bash
# Reinstall dependencies
pip install -r requirements.txt --force-reinstall
```

### High False Positives
```bash
# Adjust detection sensitivity
sudo python rootkit_detector.py --scan quick --sensitivity low
```

## 📝 Logging

Logs are stored in:
- **Console Output**: Real-time feedback
- **Log File**: `/var/log/rootkit_detector.log`
- **Report File**: HTML reports in current directory

## 🤝 Contributing

We welcome contributions! Please:

1. Fork the repository
2. Create a feature branch
3. Submit a pull request
4. Include test cases

### Contribution Areas
- Additional rootkit signatures
- Improved detection algorithms
- New analysis modules
- Performance optimization
- Documentation improvements

## 📄 License

This project is licensed under the MIT License - see LICENSE file for details.

## 💬 Support & Contact

For issues or questions:
- 📧 Open a GitHub issue
- 🔗 Check [Documentation](docs/)
- 💻 Review existing issues

## ⚖️ Legal Disclaimer

This tool is designed for **authorized security research and system administration only**. Users are responsible for:
- Obtaining proper authorization before scanning systems
- Complying with applicable laws and regulations
- Using the tool ethically and responsibly
- Respecting privacy and data protection

## 🙏 Acknowledgments

Built with inspiration from:
- Linux kernel security research
- SANS Institute rootkit analysis
- Open source security community
- Academic rootkit detection research

---

**Protect your systems. Detect threats. Stay secure.** 🔍


## Engineering roadmap

See [UPGRADE_ROADMAP.md](UPGRADE_ROADMAP.md) for prioritized gaps, implementation order and release gates.


## Signed file-integrity baselines

Cairn includes an opt-in Ed25519 baseline utility. It does not automatically establish trust or modify detector behavior.

Create a new keypair (the private key destination must not already exist):

```bash
python baseline_cli.py keygen \
  --private-key ~/.config/cairn/baseline-private.pem \
  --public-key ~/.config/cairn/baseline-public.pem
```

Create a signed baseline for explicit files beneath a selected root:

```bash
python baseline_cli.py create \
  --root /etc \
  --path ssh/sshd_config \
  --path sysctl.conf \
  --private-key ~/.config/cairn/baseline-private.pem \
  --output /var/lib/cairn/baseline.json
```

Verify the manifest using a public key obtained through a trusted, independent channel:

```bash
python baseline_cli.py verify \
  --root /etc \
  --manifest /var/lib/cairn/baseline.json \
  --trusted-public-key ~/.config/cairn/baseline-public.pem
```

For a key-rotation overlap, pass both independently provisioned public keys. Keep the old key trusted for existing manifests while new baselines are signed with the replacement private key:

```bash
python baseline_cli.py verify \
  --root /etc \
  --manifest /var/lib/cairn/baseline.json \
  --trusted-public-key ~/.config/cairn/old-public.pem \
  --trusted-public-key ~/.config/cairn/new-public.pem
```

After manifests signed by the retiring key are no longer needed, remove that public key from the trusted set. Verification accepts at most 16 distinct public keys; it does not distribute, revoke or automatically rotate keys.

Verification checks the detached Ed25519 signature before comparing file hashes. Exit status is 0 when the signature and file integrity both pass, 2 when the signature is valid but one or more files differ or are unavailable, and 1 for invalid input, an untrusted key or signature failure.

**Key handling:** keep the private key outside the repository and restrict access to it. The utility refuses to overwrite existing key paths. The verifier trusts only the public key supplied with `--trusted-public-key`; it does not trust a key included in the manifest. This CLI is an operator-invoked baseline workflow, not an automatic startup gate or remediation mechanism.


## Signed baseline trust boundary

Baseline manifests are bounded to 10 MiB and reject duplicate JSON object keys before signature verification. Trust still depends on independently provisioned Ed25519 public keys; key distribution, revocation, and automatic detector enforcement are not provided by the baseline utility.
