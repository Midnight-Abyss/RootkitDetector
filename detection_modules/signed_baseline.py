"""Detached Ed25519 baselines for operator-managed file integrity checks.

The verifier trusts only the public key supplied by the operator. A public key
embedded in a baseline is never treated as a trust anchor.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

FORMAT = "cairn-signed-baseline"
VERSION = 1
CHUNK_SIZE = 1024 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        Path(temporary).unlink(missing_ok=True)
        raise


def _write_new_file(path: Path, data: bytes, mode: int) -> None:
    """Create a key file without replacing an existing path or following a symlink."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, mode)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        path.unlink(missing_ok=True)
        raise


def generate_keypair(private_key_path: str | Path, public_key_path: str | Path) -> str:
    """Generate an Ed25519 keypair without overwriting pre-existing key files."""
    private_path = Path(private_key_path).expanduser()
    public_path = Path(public_key_path).expanduser()
    if private_path.resolve() == public_path.resolve():
        raise ValueError("private and public key paths must be different")
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    created = []
    try:
        _write_new_file(private_path, private_pem, 0o600)
        created.append(private_path)
        _write_new_file(public_path, public_pem, 0o644)
        created.append(public_path)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return _key_id(public_key)


def _read_key_file(path: str | Path, *, private: bool) -> bytes:
    key_path = Path(path).expanduser()
    if key_path.is_symlink():
        raise ValueError("key files must not be symbolic links")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(key_path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("key path must be a regular file")
        if private and os.name == "posix" and info.st_mode & 0o077:
            raise ValueError("private key permissions must not grant group or other access")
        if info.st_size > 65536:
            raise ValueError("key file exceeds the 64 KiB limit")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > 65536:
                raise ValueError("key file exceeds the 64 KiB limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_private_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(
        _read_key_file(path, private=True), password=None
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key must be Ed25519")
    return key


def _load_public_key(path: str | Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(_read_key_file(path, private=False))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("trusted public key must be Ed25519")
    return key


def _relative_path(value: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("baseline paths must be non-empty POSIX-relative paths")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError(f"unsafe baseline path: {value!r}")
    return path


def _hash_file(root: Path, relative: PurePosixPath) -> tuple[str, int]:
    root = root.resolve(strict=True)
    candidate = root.joinpath(*relative.parts)
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root):
        raise ValueError(f"baseline path escapes root: {relative}")
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"symbolic links are not accepted: {relative}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(candidate, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"baseline path is not a regular file: {relative}")
        digest = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(fd, CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ) or size != after.st_size:
            raise RuntimeError(f"file changed while hashing: {relative}")
        return digest.hexdigest(), size
    finally:
        os.close(fd)


def create_baseline(
    root: str | Path,
    paths: list[str],
    private_key_path: str | Path,
    output_path: str | Path,
) -> dict:
    """Hash explicit relative files and sign the canonical manifest with Ed25519."""
    if not isinstance(paths, list) or not paths or len(paths) > 10000:
        raise ValueError("provide between 1 and 10000 baseline paths")
    normalized = sorted({_relative_path(item).as_posix() for item in paths})
    if len(normalized) != len(paths):
        raise ValueError("duplicate baseline paths are not accepted")
    root_path = Path(root)
    files = []
    for item in normalized:
        digest, size = _hash_file(root_path, PurePosixPath(item))
        files.append({"path": item, "sha256": digest, "size": size})
    private_key = _load_private_key(private_key_path)
    public_key = private_key.public_key()
    payload = {
        "format": FORMAT,
        "version": VERSION,
        "algorithm": "Ed25519",
        "key_id": _key_id(public_key),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": files,
    }
    payload["signature"] = base64.b64encode(private_key.sign(_canonical(payload))).decode("ascii")
    _atomic_write(
        Path(output_path),
        (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        0o600,
    )
    return payload



def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def verify_baseline(
    root: str | Path,
    manifest_path: str | Path,
    trusted_public_key_path: str | Path | list[str | Path] | tuple[str | Path, ...],
) -> dict:
    """Verify a manifest against one or more independently trusted Ed25519 keys."""
    try:
        manifest_file = Path(manifest_path)
        if manifest_file.stat().st_size > 10 * 1024 * 1024:
            raise ValueError("baseline manifest exceeds the 10 MiB limit")
        manifest = json.loads(
            manifest_file.read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("baseline manifest cannot be read as unambiguous bounded JSON") from exc
    if not isinstance(manifest, dict):
        raise ValueError("baseline manifest must be an object")
    signature_text = manifest.get("signature")
    payload = {key: value for key, value in manifest.items() if key != "signature"}
    if (
        payload.get("format") != FORMAT
        or payload.get("version") != VERSION
        or payload.get("algorithm") != "Ed25519"
        or not isinstance(payload.get("files"), list)
        or not payload["files"]
        or len(payload["files"]) > 10000
        or not isinstance(signature_text, str)
        or not isinstance(payload.get("key_id"), str)
        or not re.fullmatch(r"[0-9a-f]{16}", payload["key_id"])
    ):
        raise ValueError("baseline manifest schema is invalid")

    key_paths = (
        list(trusted_public_key_path)
        if isinstance(trusted_public_key_path, (list, tuple))
        else [trusted_public_key_path]
    )
    if not key_paths or len(key_paths) > 16:
        raise ValueError("provide between 1 and 16 trusted public keys")
    trusted_keys = {}
    for key_path in key_paths:
        public_key = _load_public_key(key_path)
        key_id = _key_id(public_key)
        if key_id in trusted_keys:
            raise ValueError("duplicate trusted public key")
        trusted_keys[key_id] = public_key
    signing_key_id = payload.get("key_id")
    public_key = trusted_keys.get(signing_key_id)
    if public_key is None:
        raise ValueError("baseline signing key is not in the configured trusted key set")
    try:
        signature = base64.b64decode(signature_text, validate=True)
        public_key.verify(signature, _canonical(payload))
    except Exception as exc:
        raise ValueError("baseline signature verification failed") from exc

    seen = set()
    mismatches = []
    for record in payload["files"]:
        if not isinstance(record, dict):
            raise ValueError("baseline file record must be an object")
        relative = _relative_path(record.get("path"))
        name = relative.as_posix()
        if name in seen:
            raise ValueError("duplicate baseline file record")
        seen.add(name)
        expected = record.get("sha256")
        expected_size = record.get("size")
        if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
            raise ValueError(f"invalid SHA-256 digest for {name}")
        if not isinstance(expected_size, int) or isinstance(expected_size, bool) or expected_size < 0:
            raise ValueError(f"invalid file size for {name}")
        try:
            actual, actual_size = _hash_file(Path(root), relative)
        except (OSError, ValueError, RuntimeError):
            mismatches.append({"path": name, "status": "unavailable"})
            continue
        if actual != expected or actual_size != expected_size:
            mismatches.append({"path": name, "status": "modified"})
    return {
        "valid_signature": True,
        "key_id": payload["key_id"],
        "checked_files": len(payload["files"]),
        "mismatches": mismatches,
        "integrity_ok": not mismatches,
    }
