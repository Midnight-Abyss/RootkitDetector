import json
from pathlib import Path

from baseline_cli import main


def test_cli_keygen_create_and_verify_round_trip(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    (root / "config").write_text("secure=1\n", encoding="utf-8")
    private_key = tmp_path / "keys" / "private.pem"
    public_key = tmp_path / "keys" / "public.pem"
    manifest = tmp_path / "baseline.json"

    assert main(["keygen", "--private-key", str(private_key),
                 "--public-key", str(public_key)]) == 0
    key_result = json.loads(capsys.readouterr().out)
    assert key_result["algorithm"] == "Ed25519"
    assert private_key.exists() and public_key.exists()

    assert main(["create", "--root", str(root), "--path", "config",
                 "--private-key", str(private_key), "--output", str(manifest)]) == 0
    create_result = json.loads(capsys.readouterr().out)
    assert create_result["file_count"] == 1

    assert main(["verify", "--root", str(root), "--manifest", str(manifest),
                 "--trusted-public-key", str(public_key)]) == 0
    verify_result = json.loads(capsys.readouterr().out)
    assert verify_result["valid_signature"] is True
    assert verify_result["integrity_ok"] is True


def test_cli_returns_nonzero_for_modified_file(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    target = root / "config"
    target.write_text("secure=1\n", encoding="utf-8")
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    manifest = tmp_path / "baseline.json"

    assert main(["keygen", "--private-key", str(private_key),
                 "--public-key", str(public_key)]) == 0
    capsys.readouterr()
    assert main(["create", "--root", str(root), "--path", "config",
                 "--private-key", str(private_key), "--output", str(manifest)]) == 0
    capsys.readouterr()
    target.write_text("secure=0\n", encoding="utf-8")

    assert main(["verify", "--root", str(root), "--manifest", str(manifest),
                 "--trusted-public-key", str(public_key)]) == 2
    assert json.loads(capsys.readouterr().out)["integrity_ok"] is False


def test_keygen_refuses_to_overwrite_existing_private_key(tmp_path, capsys):
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    private_key.write_text("preserve-existing-key", encoding="utf-8")

    assert main(["keygen", "--private-key", str(private_key),
                 "--public-key", str(public_key)]) == 1
    assert private_key.read_text(encoding="utf-8") == "preserve-existing-key"
    assert not public_key.exists()
    assert "FileExistsError" in capsys.readouterr().err


def test_keygen_rejects_same_private_and_public_path(tmp_path, capsys):
    key_path = tmp_path / "same.pem"
    assert main(["keygen", "--private-key", str(key_path),
                 "--public-key", str(key_path)]) == 1
    assert not key_path.exists()
    assert "must be different" in capsys.readouterr().err


def test_cli_accepts_multiple_trusted_keys_during_rotation(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    (root / "config").write_text("secure=1\n", encoding="utf-8")
    old_private, old_public = tmp_path / "old-private.pem", tmp_path / "old-public.pem"
    new_private, new_public = tmp_path / "new-private.pem", tmp_path / "new-public.pem"
    manifest = tmp_path / "baseline.json"

    assert main(["keygen", "--private-key", str(old_private),
                 "--public-key", str(old_public)]) == 0
    capsys.readouterr()
    assert main(["keygen", "--private-key", str(new_private),
                 "--public-key", str(new_public)]) == 0
    capsys.readouterr()
    assert main(["create", "--root", str(root), "--path", "config",
                 "--private-key", str(old_private), "--output", str(manifest)]) == 0
    capsys.readouterr()

    assert main(["verify", "--root", str(root), "--manifest", str(manifest),
                 "--trusted-public-key", str(old_public),
                 "--trusted-public-key", str(new_public)]) == 0
    assert json.loads(capsys.readouterr().out)["valid_signature"] is True
