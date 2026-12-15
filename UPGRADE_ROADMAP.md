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


## Implementation update — 2026-12-14 (deterministic collection)

- Removed randomized per-detector sleep jitter from the classical scan pipeline. It did not improve detection or safety and made scan timing less reproducible.
- Collection order and findings remain unchanged; this is a determinism/latency cleanup, not a detection-coverage increase.
- Validation is pending the CI run for commit `18329cea7312bbb5bc844bf30c204d8cfcd02947`.

## Implementation update — 2026-12-14 (network indicator precision)

- Removed broad public/private address-prefix matching from the network detector. Those prefixes are not authoritative C2 intelligence and generated unsupported high-severity findings.
- The detector now matches established peer addresses only against explicitly supplied, exact IP indicators; invalid indicator configuration fails closed. No feed, DNS lookup or external network request is introduced.
- Added regression coverage for exact-match detection, unconfigured broad-prefix non-matches and invalid indicator rejection. Detection quality still depends on the provenance and freshness of indicators supplied by the operator.


## Network indicator configuration hardening (2026-12-15)

- Exact operator-supplied indicators must now be an iterable of non-empty IP-address strings; bare strings, bytes, numeric coercions, scoped IPv6 values and malformed addresses are rejected.
- Configuration is bounded to 1,024 entries and normalized/deduplicated before matching, preventing accidental unbounded configuration and inconsistent textual representations.
- Added regression coverage for invalid input types, scoped IPv6, duplicates and the configured maximum.
- This does not establish indicator provenance, freshness, reputation, or feed integrity. Indicators remain operator-supplied and are not downloaded or trusted automatically.

- Follow-up: consume at most 1,025 iterator values before enforcing the 1,024-entry cap, so a lazy or unbounded indicator generator cannot force unbounded materialization.


## Implementation update — 2026-12-15 (procfs resource and finding-data hygiene)

- Linux process detection now reads at most 64 KiB from each procfs text file and marks truncated input rather than materializing arbitrary-length content.
- Command-line values are scanned in their original form but common password, token, API-key, authorization, bearer and URL credential shapes are redacted before findings are serialized.
- Added regression tests for bounded reads, common secret patterns and hidden-process finding output.
- Redaction is best-effort pattern filtering, not a guarantee that every application-specific secret format is recognized. Procfs is kernel-backed; this cap primarily bounds scanner memory and output volume.

## Implementation update — 2026-12-15 (zombie process finding redaction)

- Extended command-line credential redaction to the zombie-process detector. Its finding title previously embedded the raw `/proc/<pid>/cmdline` value, bypassing the redaction already used by other process-finding paths.
- Added a regression test proving a token passed in a zombie process command line is absent from the serialized finding and replaced with the redaction marker.
- Redaction remains best-effort pattern filtering; unknown application-specific secret formats may still require additional detectors.

## Implementation update — 2026-12-15 (credential-name coverage)

- Expanded process command-line redaction to cover prefixed credential flags and environment variable names such as AWS secret-access keys, provider tokens and API keys, not only bare names like TOKEN or API_KEY.
- Added regression coverage for prefixed environment assignments and command flags. This remains best-effort pattern-based redaction and is not a substitute for avoiding secrets in process arguments or applying structured secret classification.

## Implementation update — 2026-12-15 (per-process finding identity)

- Fixed hidden-process finding serializers to bind each finding to its own redacted command line instead of a loop-scoped value. The serializer no longer retains an unused raw command-line default argument.
- Added a two-process regression proving that each serialized finding reports its own PID and redacted argv, with no cross-process secret leakage or attribution mix-up.

## Validation update — 2026-12-15 (process detector CI coverage)

- Added tests/test_process_detector_security.py to the CI pytest command. The process-detector redaction and procfs-bound regression suite had existed but was not part of the workflow's executed test set.
- Future green CI runs now include these process-detector tests; prior green runs did not validate them.

## Validation correction — 2026-12-15 (credential flag token boundaries)

- The expanded credential-redaction regression exposed a token-boundary bug: a hyphenated value such as `aws-secret` could be mistaken for a flag and consume the following argument, leaving a later secret flag's value exposed.
- Anchored credential-flag matching at argv token boundaries and strengthened the regression to assert the expected redacted output shape, not only the absence of known secret strings.
- The initial CI run correctly failed on this case (1 failed, 25 passed). The fix is committed; the new exact-HEAD workflow run must pass before this slice is marked validated.

## Test-fixture correction — 2026-12-15

- The follow-up run confirmed argv token-boundary matching was fixed; the remaining assertion failure was a fixture collision because the test searched for `aws-secret`, which also appears in the non-secret flag name `--aws-secret-access-key`.
- Replaced that fixture value with a unique credential sentinel so the regression tests secret-value leakage rather than flag-name presence.
- A second fixture collision was corrected: the test used the literal `client-secret` as both the flag name and the asserted secret value. The fixture now uses a distinct sentinel (`client-cred-123`) so only an actual unredacted value can fail the assertion.


## Implementation update — 2026-12-15 (quoted credential-value redaction)

- Fixed command-line secret redaction for environment-style assignments whose values are quoted and contain whitespace. The previous token-based pattern could redact only the first whitespace-delimited fragment and leave the remainder visible in findings.
- Added coverage for double-quoted and single-quoted multiword assignments and quoted credential flags.
- Redaction remains pattern-based and best-effort; unknown application-specific formats, escaped quoting conventions and secrets split across argv tokens still require separate handling.

## Implementation update — 2026-12-15 (escaped credential delimiters)

- Extended command-line credential redaction to consume backslash-escaped quote characters inside quoted values rather than stopping at the first escaped delimiter.
- Added regressions for double-quoted and single-quoted values containing escaped quotes, including trailing words that must not remain visible.
- Redaction remains pattern-based and best-effort; shell-specific encodings, multiline values, and application-specific secret formats may require additional rules.


## Implementation update — 2026-12-15 (network scan snapshot semantics)

- Reset the network detector's finding collection at the start of each scan. Repeated scans now return the current scan's findings rather than accumulating stale or duplicate entries from earlier runs.
- Added a regression that invokes the scan twice and verifies stable one-scan output.
- This is a result-lifecycle correction; it does not improve detection coverage or validate the underlying host telemetry.

 
## Implementation update — 2026-12-15 (network telemetry availability)

- Network detector file reads now preserve unavailable state instead of substituting an empty string. Missing or permission-denied `/proc/net` sources emit medium-severity telemetry findings marked inconclusive.
- A failed `ss -tlnp` collection now emits an explicit telemetry finding rather than being silently treated as no listeners.
- Added regressions for missing procfs input and denied socket-listener collection.
- This is partial coverage: other network checks still need consistent per-source availability reporting, and successful command output is not proof that the host kernel or command is trustworthy.


## Implementation follow-up — 2026-12-15 (network collector failure visibility)

- Extended explicit telemetry-gap reporting to all network command collectors: `ss -tlnp`, `ss -tnp`, and `ip neigh show`.
- Permission errors and command failures now produce deduplicated medium-severity inconclusive findings rather than silent clean results.
- Added a regression that denies each command source and verifies all three source gaps are surfaced.
- This still cannot prove the integrity of a successful command response or the completeness of kernel telemetry.


## Implementation update — 2026-12-15 (network listener evidence completeness)

- Hidden-listener comparisons now use TCP procfs tables only, matching the TCP-only listener collector; UDP ports are no longer incorrectly compared against TCP listener output.
- If either TCP procfs table is unavailable or malformed, the comparison is marked inconclusive and hidden-listener alerts are suppressed for that scan rather than treating partial evidence as complete.
- Added regressions for partial procfs availability and TCP/UDP protocol mismatch.
- Boundary: this remains a port-level comparison and does not prove address-level equivalence, kernel integrity, or complete host visibility.


## Implementation refinement — 2026-12-15 (TCP listener state matching)

- Procfs comparison now includes only TCP entries in kernel LISTEN state (0A), matching the listener-only ss collection. Established and other TCP states are excluded.
- Added a regression for an established socket whose local port would otherwise have been misreported as a hidden listener.
- Detection remains port-level; address-level comparison and trusted-kernel assumptions remain open.


## Implementation update — 2026-12-15 (malformed process metadata handling)

- Credential and orphan-process analysis now catches malformed procfs UID/PPID fields per process instead of allowing a conversion error to abort the detector pass.
- Malformed fields produce explicit medium-severity inconclusive telemetry findings; the detector does not infer a clean state from invalid evidence.
- Added deterministic tests for malformed UID and PPID metadata.
- This improves parser fault isolation but does not authenticate procfs or prove process-list completeness.


## Implementation update — 2026-12-15 (process scan result isolation)

- Each process-detector scan now starts with a fresh findings collection, preventing stale or duplicate anomalies from prior runs from contaminating current results.
- Added a deterministic repeated-scan regression without invoking host process enumeration.


## Implementation update — 2026-12-15 (bounded detector subprocess output)

- Replaced unbounded `subprocess.run(capture_output=True)` buffering with selector-driven stdout reads capped at 1 MiB. The helper kills a command that crosses the output ceiling and raises an explicit `CommandOutputLimitError`; timeout and spawn failures remain fail-closed.
- Standard error is discarded because detector consumers use stdout evidence only. The helper is explicitly POSIX-only; unsupported platforms return no command evidence rather than invoking an unbounded fallback.
- Added regressions for oversized output rejection and normal output below the configured budget.
- Boundary: the output ceiling bounds retained stdout, not the subprocess's own internal memory or kernel pipe buffers. Network detector callers surface output-limit exceptions as inconclusive telemetry; broad exception suppression in some process-detector paths remains a separate audit item. Existing command-helper tests were migrated from mocking subprocess.run to exercising the Popen pipe-reader contract.


## Implementation follow-up — 2026-12-15 (process telemetry output-limit handling)

- Process visibility and zombie-process collectors now convert the command helper's explicit stdout-limit exception into medium-severity inconclusive telemetry findings rather than silently treating missing command output as an empty process set.
- Generic collector failures in these two checks are also surfaced as inconclusive telemetry instead of being swallowed.
- Added regressions for both process command-output-limit paths.
- This does not establish completeness or trustworthiness of `ps`/procfs data; it prevents a known collection failure from being misrepresented as a clean result.


## Implementation update — 2026-12-15 (procfs enumeration availability)

- Process visibility, credential, orphan and suspicious-name checks now report explicit inconclusive telemetry when the /proc directory cannot be enumerated, rather than silently returning no findings or aborting the full scan.
- Added a scan-level permission-denial regression proving all four independent collection gaps are surfaced.
- Per-process file disappearance and permission behavior remains best-effort because processes can exit or change visibility during a live scan; this does not establish a complete or kernel-trusted process inventory.


## Implementation update — 2026-12-15 (process analysis exception visibility)

- Removed broad exception suppression from orphan-process and suspicious-process-name analysis. Unexpected collector/parser failures now produce medium-severity `LinuxProcessTelemetry` findings with only the exception class, preserving the distinction between missing evidence and a clean result.
- Added permission-failure regressions confirming both checks report inconclusive status without leaking exception text or host paths.
- This closes two silent failure paths; per-process procfs read races and kernel trust assumptions remain separate limits.


## Implementation follow-up — 2026-12-15 (required procfs fields)

- Credential analysis no longer substitutes a fabricated all-zero UID tuple when `/proc/<pid>/status` lacks `Uid`; it requires exactly four UID values and marks missing or malformed data inconclusive.
- Orphan analysis likewise reports a missing `PPid` as inconclusive rather than interpreting it as PID 0.
- Added regression tests for both absent fields. This prevents incomplete procfs records from being interpreted as valid credential or parent-process evidence.


## Implementation update — 2026-12-15 (procfs process-churn telemetry)

- Credential, orphan, and suspicious-name scans now emit an explicit medium-severity telemetry-gap finding when a PID disappears or its `/proc/<pid>/status` becomes unreadable between directory enumeration and status collection.
- Added regression tests for the three scan paths. This avoids silently treating an incomplete per-process sample as a clean result.
- This is intentionally reported as inconclusive telemetry, not as evidence of process hiding: normal process exit and access restrictions can produce the same observation. The scan still cannot establish kernel integrity or complete process visibility.


## Implementation update — 2026-12-15 (process visibility false-positive correction)

- The `ps` versus `/proc` PID-set difference is no longer emitted as a critical hidden-process finding. A PID can exit between snapshots, and `ps` generally reads the same procfs-backed process inventory; these are not independent observations capable of proving DKOM.
- Disagreements now produce medium-severity `LinuxProcessTelemetry` findings marked `ProcessExitedOrProcfsUnavailable`. The check no longer reads or publishes command-line arguments for a PID absent from the procfs enumeration.
- Added regressions for a single PID race and multiple simultaneous gaps.
- This deliberately narrows the detector's claim: userspace `ps`/procfs comparison alone cannot establish kernel-level process hiding. Independent kernel telemetry or trusted external observation is required for that claim.


## Implementation update — 2026-12-15 (unlinked executable signal accuracy)

- Removed the `"deleted"` substring heuristic over `/proc/<pid>/stat`. Its comm field is process-controlled text, so a process named `deleted-worker` could trigger a false high-severity tampering finding.
- The detector now checks the `/proc/<pid>/exe` symlink suffix ` (deleted)` and reports it only as a medium-severity triage indicator. Unlinked executables can result from legitimate package updates and are not proof of compromise.
- Added regressions for both a misleading process name and a genuinely unlinked executable link.
