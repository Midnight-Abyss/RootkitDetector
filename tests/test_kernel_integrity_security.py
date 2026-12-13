import pytest

import detection_modules.kernel_integrity as kernel_integrity


def test_kallsyms_inspection_uses_direct_file_reader(monkeypatch):
    monkeypatch.setattr(kernel_integrity, "read_text_file", lambda _path: "0 T sys_read\n")
    monkeypatch.setattr(
        kernel_integrity.os,
        "popen",
        lambda *_args, **_kwargs: pytest.fail("shell execution must not be used"),
    )

    findings = kernel_integrity.KernelIntegrityChecker()._check_kallsyms()

    assert len(findings) == 1
    assert findings[0]["type"] == "KALLSYMS_OK"


def test_kallsyms_unavailable_is_reported_without_shell(monkeypatch):
    monkeypatch.setattr(kernel_integrity, "read_text_file", lambda _path: "")
    monkeypatch.setattr(
        kernel_integrity.os,
        "popen",
        lambda *_args, **_kwargs: pytest.fail("shell execution must not be used"),
    )

    findings = kernel_integrity.KernelIntegrityChecker()._check_kallsyms()

    assert findings[0]["type"] == "KALLSYMS_HIDDEN"


def test_kallsyms_recommendation_does_not_weaken_kernel_pointer_restrictions(monkeypatch):
    monkeypatch.setattr(kernel_integrity, "read_text_file", lambda _path: "")
    findings = kernel_integrity.KernelIntegrityChecker()._check_kallsyms()
    assert findings[0]["type"] == "KALLSYMS_HIDDEN"
    assert "kptr_restrict" in findings[0]["fix"]
    assert "echo 0" not in findings[0]["fix"]


def test_masked_zero_kallsyms_addresses_are_not_reported_as_tampering(monkeypatch):
    output = "\\n".join(
        f"0000000000000000 T {name}"
        for name in ("sys_read", "sys_write", "sys_open", "sys_execve",
                     "sys_kill", "sys_mmap", "sys_mprotect", "sys_brk")
    )
    monkeypatch.setattr(kernel_integrity, "read_text_file", lambda _path: output)
    findings = kernel_integrity.KernelIntegrityChecker()._check_syscall_table()
    assert findings == []


def test_nonzero_low_kallsyms_address_remains_a_detection(monkeypatch):
    output = "0000000010000000 T sys_read\\n"
    monkeypatch.setattr(kernel_integrity, "read_text_file", lambda _path: output)
    findings = kernel_integrity.KernelIntegrityChecker()._check_syscall_table()
    assert findings
    assert findings[0]["type"] == "SYSCALL_LOW_ADDR"
