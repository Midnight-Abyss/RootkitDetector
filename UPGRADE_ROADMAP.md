# RootkitDetector Upgrade Roadmap

## Objective
Make Linux rootkit detection reliable, auditable and explicit about capability limits. Do not present heuristic indicators as proof of compromise.

## Priority map (each tier ordered easiest → hardest)

### P0 — Collector safety and correctness
1. Replace shell-based reads with fixed argument-vector helpers or direct procfs reads. **Done:** kallsyms and network collectors now avoid `os.popen`.
2. Bound collector command execution time and reject invalid timeout configuration. **Implemented:** host commands cap at 30 seconds and reject non-finite/non-positive timeouts.
3. Load model checkpoints with safe weights-only deserialization. **Done.**
4. Add regression tests for collector behavior and unavailable permissions. **Done:** CI covers shell-free kernel and network collection plus command timeout bounds.
5. Keep remediation advisory-only; never auto-delete, unload or kill based on a heuristic finding.

### P1 — Evidence and detection quality
1. Normalize findings with detector version, kernel version, source path, timestamp and confidence.
2. Distinguish unavailable telemetry from suspicious telemetry.
3. Add signed baseline manifests and hash verification.
4. Add false-positive fixtures for common kernel modules, container hosts and restricted procfs.

### P2 — Platform and deployment
1. Make data/model paths configurable and portable.
2. Add Linux distribution and kernel capability profiles.
3. Add Windows and macOS adapters behind platform interfaces; unsupported checks must return capability status, not false negatives.
4. Add privilege separation so read-only checks do not require root unnecessarily.

### P3 — Advanced detection
1. Integrate optional eBPF telemetry with strict resource limits.
2. Add hardware attestation and secure-boot evidence adapters.
3. Add longitudinal integrity baselines and signed evidence bundles.

## Non-linear implementation workflow
Prioritize fixes that reduce false positives or unsafe collection first. Implement a full detector slice with fixtures and a regression run, then move to independent modules rather than waiting for every platform adapter.

## Exit criteria
No shell injection surface in collectors, safe model loading, deterministic tests, explicit capability reporting and evidence-backed severity.


## Implementation update — 2026-12-13

### Kernel diagnostic safety
- Removed remediation text that instructed operators to set kptr_restrict to 0. Findings now direct operators to review existing lockdown policy without weakening symbol restrictions.

This slice is committed to `main`. CI and regression-test status are tracked in the implementation batch report; unresolved higher-priority roadmap items remain open.


## Implementation update — 2026-12-13 (collector capability reporting)

- Exceptions from classical and expert collectors now produce explicit `CAPABILITY_UNAVAILABLE` informational findings rather than disappearing from the result set.
- The report records the collector and exception class without copying exception messages that may contain host paths or other sensitive details.
- The finding explicitly states that incomplete telemetry is not evidence of a clean host.
- Added focused tests and included them in the CI test command.


## Implementation update — 2026-12-13 (host diagnostic redaction)

- Classical detector exception logs now report the exception class rather than the raw exception message, preventing host paths and other environment details from being echoed to stdout.
- LSTM model-load diagnostics now use the exception class for the same reason.
- Structured `CAPABILITY_UNAVAILABLE` findings continue to identify the failing collector without treating missing telemetry as a clean-host result.


## Implementation update — 2026-12-13 (masked kernel symbol false-positive guard)

- Syscall address checks now skip zero-valued kallsyms entries, which are commonly masked by kernel pointer restrictions and do not provide address evidence.
- Non-zero low addresses remain suspicious and retain the existing finding behavior.
- Added regression fixtures for a fully masked syscall symbol set and a non-zero low-address control case. This does not replace a signed baseline or broader false-positive corpus.

- Follow-up: fixed a latent undefined `uname` reference in the non-zero low-address diagnostic so the detection path emits its finding instead of degrading into `SYSCALL_SCAN_FAILED`.


## Implementation update — 2026-12-13 (Ed25519 baseline foundation)

- Added a detached Ed25519 baseline module for explicit operator-selected files. The manifest records relative paths, SHA-256 digests, byte sizes, algorithm, key identifier and creation time.
- Verification trusts only an independently configured public key; it does not trust a key embedded in the manifest. Signature verification precedes file-integrity comparison.
- Private-key files are written owner-only (0600 on POSIX); paths must be relative, remain under the selected root, refer to regular files and may not traverse symlinks. File metadata is checked before and after hashing to detect concurrent changes.
- Regression tests cover round-trip verification, tampering, wrong-key rejection, malformed paths and symlinks.
- This is a reusable baseline primitive, not yet wired into detector startup or any automatic remediation path. Rotation requires operators to retain old trusted public keys during a transition; the verifier currently accepts one explicitly selected key per invocation.


## Implementation update — 2026-12-13 (operator baseline workflow)

- Added `baseline_cli.py` with explicit `keygen`, `create` and `verify` subcommands so the signed-baseline primitive can be used without importing or changing the normal detector startup path.
- Key generation now refuses identical private/public destinations and never overwrites existing key files. Creation uses exclusive file creation, owner-only private-key mode on POSIX and cleanup if the second key file cannot be created.
- Added CLI tests for key generation, baseline creation, successful verification, modified-file exit status and key overwrite rejection.
- Verification remains opt-in and operator-invoked; the detector does not automatically trust or apply a baseline. Key rotation remains a manual trusted-public-key transition.


### Signed-baseline key-loading hardening
- Private-key loading now rejects symbolic links, non-regular files, oversized key files and POSIX permissions that grant group/other access. Reads are bounded and use a no-follow file descriptor where supported.
- Added regression tests for insecure private-key mode bits and symlinked private/public key paths.


### Signed-baseline trusted-key rotation
- Verification now accepts a bounded set of 1–16 independently supplied trusted Ed25519 public keys and selects the signer by the manifest's key identifier.
- Duplicate trusted keys and untrusted signer IDs are rejected. The CLI accepts repeated `--trusted-public-key` arguments.
- This enables an explicit overlap window: distribute and verify the replacement public key independently, trust both old and new keys during migration, create new manifests with the replacement private key, then remove the retiring public key after old manifests are no longer required.
- The utility does not automate trust distribution, revoke compromised keys, or manage a key registry. Operators remain responsible for securely provisioning the trusted key set.
- Regression tests cover old-key verification during overlap, rejection after retiring the old key, duplicate keys, the 16-key bound and CLI multi-key operation.

## Implementation update — 2026-12-14 (signed baseline parser hardening)

- Signed baseline manifests are now size-bounded to 10 MiB and parsed with duplicate-JSON-key rejection before schema or signature processing.
- This removes ambiguous JSON representations from the trust boundary; trusted-key distribution, revocation, and detector-startup enforcement remain operator-managed/open.


## Cloud experimentation plan — 2026-12-14

A project-specific alternatives matrix and prioritized, non-linear implementation path is maintained in [docs/EXPERIMENTAL_ALTERNATIVES.md](docs/EXPERIMENTAL_ALTERNATIVES.md). The plan separates low-risk local contract work, opt-in cloud prototypes, and production-only validation. No paid AWS resources or external provider accounts were provisioned as part of this planning commit. Local/offline behavior remains the baseline; provider migrations require parity tests and explicit operational approval.


## Cloud experiment implementation — 2026-12-14

- Added an S3 transport for detached signed baselines. The adapter checks transport SHA-256 and path safety; Ed25519 verification against an operator-pinned key remains a separate mandatory trust decision.
