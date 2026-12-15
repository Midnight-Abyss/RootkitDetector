# Cairn — Build and Capability Status

## Repository layout

The repository root is the application root. The Docker build context is the repository root; there is no nested `RootkitDetector/` directory.

- `rootkit_detector.py` — orchestrates the userspace detection modules and report generation.
- `detection_modules/` — Linux process, network, ELF, kernel-integrity, correlation and capability-reporting modules.
- `lstm_model/` — synthetic syscall-sequence dataset builder, BiLSTM training/evaluation code and a research checkpoint.
- `expert_critiques.py` — heuristic review/reporting helper.
- `tests/` — unit and security regression tests.
- `Dockerfile` — unprivileged development/test image, not a privileged host-monitor image.

## Build and test

Run from the repository root:

```bash
python3 -m compileall -q .
python3 -m pip install pytest
python3 -m pytest -q

docker build --tag cairn-dev .
docker run --rm cairn-dev
```

The container runs as an unprivileged user and validates that the Python sources compile. It does **not** receive host PID, mount, network, or kernel access. Host inspection requires a separately designed and reviewed deployment profile; do not run this image privileged merely to make a detector report more findings.

## Current model capability

The BiLSTM research model was trained/evaluated against a **synthetic syscall-sequence dataset**. The perfect per-class metrics recorded in earlier notes describe that synthetic experiment only. They are not evidence of real-world rootkit detection accuracy, generalization, or a measured false-positive rate.

The current orchestration code can inspect checkpoint metadata. It does not feed live system-call telemetry into the model. The standalone `--mode infer` path previously generated a random sequence; that behavior has been disabled so it cannot be mistaken for live inference.

Default detector execution performs the configured classical/userspace checks and may inspect the checkpoint metadata. `--fast` skips that metadata inspection. There is no `--lstm` live-inference mode.

## Capability boundaries

| Area | Current defensible claim | Not established |
|---|---|---|
| Process/network checks | Userspace observations and configured command outputs can be compared for anomalies. | Kernel-level visibility, complete DKOM detection, or resistance to a compromised kernel. |
| ELF and module checks | Heuristic checks over the data sources available to the process. | Complete memory integrity or proof that a hook is malicious. |
| Simulated scanners | Useful fixtures and interface prototypes. | Live SSDT/IDT/GDT or hypervisor-level inspection. |
| Correlation/reporting | Findings can be grouped and emitted with provenance fields. | Independent forensic validation or guaranteed chain-of-custody integrity. |
| BiLSTM | Synthetic-data research model and checkpoint metadata. | Live inference, field accuracy, or detection coverage. |
| Expert critique helper | A repeatable review aid. | Independent human review or certification. |

A userspace comparison involving `/proc`, command output, or module listings is not by itself proof of DKOM or kernel compromise. A clean result is not proof of a clean host.

## Tier 4 production-readiness gates

Cairn is **not Tier 4 qualified**. Remaining qualification work includes:

1. A documented host-collection architecture with least-privilege access, platform/version support and explicit failure states.
2. Independent ground-truth datasets containing benign and malicious cases, with provenance, holdout separation and reproducible evaluation.
3. Measured false-positive/false-negative rates across supported kernel versions and distributions.
4. Validated live telemetry-to-model feature extraction before enabling inference.
5. Fault-injection, tamper-resistance, concurrency and resource-exhaustion tests.
6. Signed/reproducible releases, dependency pinning, SBOM and vulnerability triage.
7. Operational runbooks for collection failures, evidence retention, upgrades and rollback.

Passing CI establishes that the checked-in tests pass on the tested runner. It does not qualify the detector's kernel visibility or detection efficacy.
