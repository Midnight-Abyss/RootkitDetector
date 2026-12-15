# Production Readiness Assessment

**Status: NOT TIER 4 QUALIFIED**  
**Assessment scope:** public repository, default branch `master`.

See [BUILD.md](BUILD.md) for the current build instructions and capability boundaries.

## What is established
- CI compiles the Python sources, runs focused security tests and builds the unprivileged development image.
- Process inspection accepts an injectable procfs root, enabling isolated filesystem fixtures for credential-anomaly triage and process-disappearance telemetry without reading the host's live `/proc`.
- Regression tests verify that EUID/RUID differences remain medium-severity triage signals and missing procfs data is reported as inconclusive telemetry, not as proof of hiding or compromise.
- The detector reports userspace observations and capability limitations rather than claiming complete kernel visibility.
- The synthetic LSTM checkpoint is inspected as metadata only; live inference is disabled until a validated telemetry-to-feature pipeline exists.
- CI run `49648196924` passed after the procfs path consistency correction.
- Assessed source revision: `663fe6673e5bcecca1ec38922d7c23e7be6c6c67`.

## Remaining Tier 4 gates
1. Design and independently review a least-privilege host collector with explicit kernel/distribution support.
2. Establish a provenance-backed real-world benign/malicious ground-truth corpus and publish measured false-positive/false-negative rates.
3. Validate cross-view detection against kernel-level instrumentation; userspace `/proc` comparisons alone cannot prove DKOM.
4. Implement and test live model feature extraction before enabling inference.
5. Add tamper/fault/resource-exhaustion tests, signed reproducible releases, SBOM and operational evidence-retention/rollback runbooks.

## Release boundary
The Docker image is a development/test image. It is unprivileged and does not inspect the host kernel. A clean scan is not proof of a clean host.
