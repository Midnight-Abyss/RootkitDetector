import json
import os
from pathlib import Path

import pytest

from detection_modules.signed_baseline import (
    create_baseline,
    generate_keypair,
    verify_baseline,
)


def _fixture(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "kernel.conf").write_text("kernel lockdown=integrity\n", encoding="utf-8")
    (root / "modules").mkdir()
    (root / "modules" / "trusted.ko").write_bytes(b"known module bytes")
    private_key = tmp_path / "keys" / "baseline-private.pem"
    public_key = tmp_path / "keys" / "baseline-public.pem"
    key_id = generate_keypair(private_key, public_key)
    return root, private_key, public_key, key_id


def test_ed25519_baseline_round_trip_and_private_key_permissions(tmp_path):
    root, private_key, public_key, key_id = _fixture(tmp_path)
    assert key_id
    if os.name == "posix":
        assert private_key.stat().st_mode & 0o777 == 0o600
    manifest = tmp_path / "baseline.json"
    create_baseline(root, ["kernel.conf", "modules/trusted.ko"], private_key, manifest)
    result = verify_baseline(root, manifest, public_key)
    assert result["valid_signature"] is True
    assert result["integrity_ok"] is True
    assert result["checked_files"] == 2


def test_baseline_detects_file_tampering_after_signature_verification(tmp_path):
    root, private_key, public_key, _ = _fixture(tmp_path)
    manifest = tmp_path / "baseline.json"
    create_baseline(root, ["kernel.conf"], private_key, manifest)
    (root / "kernel.conf").write_text("kernel lockdown=none\n", encoding="utf-8")
    result = verify_baseline(root, manifest, public_key)
    assert result["valid_signature"] is True
    assert result["integrity_ok"] is False
    assert result["mismatches"] == [{"path": "kernel.conf", "status": "modified"}]


def test_baseline_rejects_wrong_trusted_key_and_modified_manifest(tmp_path):
    root, private_key, public_key, _ = _fixture(tmp_path)
    manifest = tmp_path / "baseline.json"
    create_baseline(root, ["kernel.conf"], private_key, manifest)
    other_private = tmp_path / "other-private.pem"
    other_public = tmp_path / "other-public.pem"
    generate_keypair(other_private, other_public)
    with pytest.raises(ValueError, match="trusted key"):
        verify_baseline(root, manifest, other_public)

    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["files"][0]["sha256"] = "0" * 64
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="signature verification failed"):
        verify_baseline(root, manifest, public_key)


@pytest.mark.parametrize("unsafe", ["../outside", "/etc/passwd", "folder/../file", "folder\\file"])
def test_baseline_rejects_unsafe_relative_paths(tmp_path, unsafe):
    root, private_key, _, _ = _fixture(tmp_path)
    with pytest.raises(ValueError, match="paths|unsafe"):
        create_baseline(root, [unsafe], private_key, tmp_path / "baseline.json")


def test_baseline_rejects_symlinks(tmp_path):
    root, private_key, _, _ = _fixture(tmp_path)
    (root / "linked.conf").symlink_to(root / "kernel.conf")
    with pytest.raises(ValueError, match="symbolic links"):
        create_baseline(root, ["linked.conf"], private_key, tmp_path / "baseline.json")
