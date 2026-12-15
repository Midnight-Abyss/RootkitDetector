# Production Readiness Assessment

**Status: NOT TIER 4 QUALIFIED**  
**Assessment scope:** public repository, default branch `master`.

See [BUILD.md](BUILD.md) for the current build instructions and capability boundaries.

## What is established
- CI compiles the Python sources, runs focused security tests and builds the unprivileged development image.
- Process inspection accepts an injectable procfs root. Lab fixtures exercise the complete process-scan path against an isolated proc tree with host process commands stubbed.
- Regression tests cover EUID/RUID triage, process-disappearance telemetry and the distinction between Python inline execution (`python -c`) and ordinary `--config` arguments. The test suite also checks that temporary-path indicators are not accidentally conflated with Python's command-line option parsing.
- The detector reports userspace observations and capability limitations rather than claiming complete kernel visibility.
- Suspicious-process findings redact API-key-shaped command-line arguments before details are emitted; exact-head CI run `49658083300` passed the process credential-redaction regression test.
- The synthetic LSTM checkpoint is inspected as metadata only; live inference is disabled until a validated telemetry-to-feature pipeline exists.
- Exact-head CI run `49661669433` passed the focused security suite and unprivileged image build, including command-line credential redaction.
- Assessed source revision: `e867a38892f79659a6da09dc9fc72627110c2f8c`.

## Remaining Tier 4 gates
1. Design and independently review a least-privilege host collector with explicit kernel/distribution support.
2. Establish a provenance-backed real-world benign/malicious ground-truth corpus and publish measured false-positive/false-negative rates.
3. Validate cross-view detection against kernel-level instrumentation; userspace `/proc` comparisons alone cannot prove DKOM.
4. Implement and test live model feature extraction before enabling inference.
5. Add tamper/fault/resource-exhaustion tests, signed reproducible releases, SBOM and operational evidence-retention/rollback runbooks.

## Release boundary
The Docker image is a development/test image. It is unprivileged and does not inspect the host kernel. A clean scan is not proof of a clean host.
