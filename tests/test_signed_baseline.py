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


def test_private_key_loader_rejects_group_or_world_readable_permissions(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX mode-bit enforcement is not available on Windows")
    root, private_key, _, _ = _fixture(tmp_path)
    os.chmod(private_key, 0o644)
    with pytest.raises(ValueError, match="permissions"):
        create_baseline(root, ["kernel.conf"], private_key, tmp_path / "baseline.json")


def test_key_loader_rejects_symlink_paths(tmp_path):
    root, private_key, public_key, _ = _fixture(tmp_path)
    alias = tmp_path / "private-alias.pem"
    alias.symlink_to(private_key)
    with pytest.raises(ValueError, match="symbolic links"):
        create_baseline(root, ["kernel.conf"], alias, tmp_path / "baseline.json")
    public_alias = tmp_path / "public-alias.pem"
    public_alias.symlink_to(public_key)
    manifest = tmp_path / "baseline.json"
    create_baseline(root, ["kernel.conf"], private_key, manifest)
    with pytest.raises(ValueError, match="symbolic links"):
        verify_baseline(root, manifest, public_alias)


def test_baseline_verifies_during_trusted_key_rotation(tmp_path):
    root, old_private, old_public, _ = _fixture(tmp_path)
    manifest = tmp_path / "baseline.json"
    create_baseline(root, ["kernel.conf"], old_private, manifest)

    new_private = tmp_path / "keys" / "new-private.pem"
    new_public = tmp_path / "keys" / "new-public.pem"
    generate_keypair(new_private, new_public)

    # During rotation, both the retiring and replacement public keys are trusted.
    result = verify_baseline(root, manifest, [old_public, new_public])
    assert result["valid_signature"] is True
    assert result["integrity_ok"] is True

    with pytest.raises(ValueError, match="not in the configured trusted key set"):
        verify_baseline(root, manifest, [new_public])


def test_baseline_rejects_duplicate_or_excessive_trusted_keys(tmp_path):
    root, private_key, public_key, _ = _fixture(tmp_path)
    manifest = tmp_path / "baseline.json"
    create_baseline(root, ["kernel.conf"], private_key, manifest)
    with pytest.raises(ValueError, match="duplicate trusted public key"):
        verify_baseline(root, manifest, [public_key, public_key])
    with pytest.raises(ValueError, match="between 1 and 16"):
        verify_baseline(root, manifest, [public_key] * 17)


def test_baseline_rejects_non_string_signer_key_identifier(tmp_path):
    root, private_key, public_key, _ = _fixture(tmp_path)
    manifest = tmp_path / "baseline.json"
    create_baseline(root, ["kernel.conf"], private_key, manifest)
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["key_id"] = {"unexpected": "object"}
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="schema is invalid"):
        verify_baseline(root, manifest, public_key)


def test_baseline_rejects_duplicate_json_keys_before_signature_validation(tmp_path):
    root, _, public_key, _ = _fixture(tmp_path)
    manifest = tmp_path / "ambiguous.json"
    manifest.write_text('{"format":"cairn-signed-baseline","format":"other"}', encoding="utf-8")
    with pytest.raises(ValueError, match="unambiguous bounded JSON"):
        verify_baseline(root, manifest, public_key)


def test_baseline_rejects_oversized_manifest_before_parsing(tmp_path):
    root, _, public_key, _ = _fixture(tmp_path)
    manifest = tmp_path / "oversized.json"
    manifest.write_bytes(b" " * (10 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="unambiguous bounded JSON"):
        verify_baseline(root, manifest, public_key)
