# Audit Report: RootkitDetector
**Date:** 2026-04-21T13:43:51.583315 | **Auditor:** v2

## Summary

| Metric | Value |
|--------|-------|
| Files Analyzed | 19 |
| Tests | 0 PASS / 1 FAIL |
| Mutation Score | 83% |
| Security Issues | 13 |
| Logic Bugs | 1 |

## Security (13)

- CRITICAL: Cmd Inj: os.popen() L60
- CRITICAL: Cmd Inj: os.popen() L104
- CRITICAL: Cmd Inj: os.popen() L84
- CRITICAL: Cmd Inj: os.popen() L64
- CRITICAL: Cmd Inj: os.popen() L148
- CRITICAL: Cmd Inj: os.popen() L91
- CRITICAL: Cmd Inj: os.popen() L131
- CRITICAL: Cmd Inj: os.popen() L157
- CRITICAL: Cmd Inj: os.popen() L176
- CRITICAL: Cmd Inj: os.popen() L205
- CRITICAL: Dangerous eval() L64
- CRITICAL: Dangerous eval() L86
- CRITICAL: Dangerous eval() L125

## Logic (1)

- LOW: range(len) L74

*Multi-Test Auditor v2*

## Security scan triage and remediation status

The original heuristic scan reported `os.popen()` and `eval()` patterns as critical. Those matches require context:
- The reported `eval()` occurrences were PyTorch `model.eval()` calls, not Python's dynamic `eval()` builtin.
- The reported `os.popen()` calls used fixed command strings without interpolated user input. They were still unnecessary shell invocations and have now been replaced with argument-vector `subprocess.run(..., shell=False)` calls or direct file reads in the identified Linux detector modules.

This is not a declaration that the entire project is vulnerability-free. Remaining work includes review of every subprocess call, privilege requirements, evidence integrity, platform-specific behavior, and false-positive calibration. Run a fresh static and dynamic audit after the current changes.

