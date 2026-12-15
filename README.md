# Cairn

Cairn is an experimental Linux host-inspection and rootkit-indicator research tool. It combines selected `/proc` process and network inspection, ELF-related checks, kernel/module integrity checks, and optional LSTM-based scoring of collected findings.

## Current implementation

- Linux-only classical inspection modules for process, network, ELF and selected kernel-integrity indicators.
- A process telemetry path that reports an inconclusive finding when a process disappears or procfs data cannot be read after enumeration. A `ps`/`/proc` PID-set mismatch is not treated as proof of DKOM: `ps` is generally procfs-backed too, and ordinary process churn can explain the difference.
- Effective UID 0 with a non-root real UID is a medium-severity triage indicator, not proof of privilege escalation; legitimate set-user-ID programs can produce this state, so executable provenance and audit-log correlation are required.
- Optional LSTM inference when a compatible model is present and loadable.
- Finding aggregation, deduplication, incident/campaign grouping and JSON output.
- Capability-unavailable findings when a platform or inspection module cannot run.

Cairn is not a kernel-resident monitor, a complete syscall tracing system, or a guarantee of rootkit detection. Its checks depend on the host kernel, procfs visibility, privileges, configuration and the specific indicators implemented by each module. A clean result does not establish that a host is uncompromised.

## Requirements

- Linux for the Linux inspection modules
- Python 3 and the dependencies installed for the project
- Elevated privileges may be required for particular host-inspection sources; run with the minimum permissions needed for the intended checks

## Install

```bash
git clone https://github.com/Midnight-Abyss/cairn.git
cd cairn
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

## Run

The current CLI exposes these options:

```bash
# Classical inspection only; skips optional LSTM inference.
python rootkit_detector.py --fast

# Run the normal inspection path; LSTM inference is attempted if configured.
python rootkit_detector.py

# Suppress normal finding output.
python rootkit_detector.py --silent

# Run the expert critique/reporting routine.
python rootkit_detector.py --critique
```

The normal scan writes findings to the path configured by `ROOTKIT_DETECTOR_FINDINGS_PATH`, defaulting to `data/findings_improved.json`. Runtime data location can be changed with `ROOTKIT_DETECTOR_DATA_DIR`; the model path can be changed with `ROOTKIT_DETECTOR_MODEL_PATH`.

The CLI does not currently expose the historical README flags such as `--scan`, `--monitor`, `--modules`, `--check-process`, `--report` or `--update-signatures`. Those commands are not supported by the current entry point.

## Validation and interpretation

- Treat every finding as an indicator requiring triage, not proof of malicious activity.
- Process exit and procfs access restrictions can produce the same telemetry gap; they are not evidence of process hiding by themselves.
- LSTM output is optional and depends on a compatible model. Model accuracy figures are not published here because no reproducible benchmark protocol and labeled evaluation corpus are documented.
- The project does not claim the historical detection-rate percentages or synthetic example output previously shown in this README.
- Tests validate implemented code paths and fixtures; they do not prove coverage of all rootkits, kernel tampering techniques or live host configurations.

## Tests

```bash
python -m pytest tests/ -v
```

## Security and operational guidance

Use only on systems you own or are explicitly authorized to assess. Preserve findings and relevant host evidence before attempting remediation. Do not treat automated remediation suggestions as safe to execute without operator review.

See [UPGRADE_ROADMAP.md](UPGRADE_ROADMAP.md) for remaining engineering and validation gates.
