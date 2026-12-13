"""Optional S3 transport for detached signed baselines.

Transport integrity is checked here; authenticity is still established only by
signed_baseline.verify_baseline with an operator-pinned public key.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any


class BaselineTransportIntegrityError(RuntimeError):
    pass


class S3BaselineTransport:
    def __init__(self, client: Any, bucket: str, prefix: str = "cairn/baselines"):
        if not isinstance(bucket, str) or not bucket.strip():
            raise ValueError("An S3 bucket is required")
        if not isinstance(prefix, str) or prefix.startswith("/") or ".." in prefix.split("/"):
            raise ValueError("Prefix must be a safe relative object prefix")
        self.client = client
        self.bucket = bucket.strip()
        self.prefix = prefix.strip("/")

    def _key(self, name: str) -> str:
        if not isinstance(name, str) or not name or name.startswith("/"):
            raise ValueError("Baseline object name is required")
        parts = name.split("/")
        if any(part in {"", ".", ".."} or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", part) for part in parts):
            raise ValueError("Baseline object name contains an unsafe path segment")
        return "/".join(part for part in (self.prefix, name) if part)

    def put_signed_baseline(self, name: str, signed_bytes: bytes) -> dict[str, str | None]:
        if not isinstance(signed_bytes, bytes) or not signed_bytes:
            raise ValueError("Signed baseline must be non-empty bytes")
        digest = hashlib.sha256(signed_bytes).hexdigest()
        key = self._key(name)
        response = self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=signed_bytes,
            Metadata={"sha256": digest, "content-kind": "signed-integrity-baseline"},
            ServerSideEncryption="AES256",
        )
        return {"key": key, "sha256": digest, "version_id": response.get("VersionId")}

    def get_signed_baseline(self, name: str) -> bytes:
        response = self.client.get_object(Bucket=self.bucket, Key=self._key(name))
        payload = response["Body"].read()
        expected = response.get("Metadata", {}).get("sha256")
        if not expected or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise BaselineTransportIntegrityError("Baseline transport digest is missing or malformed")
        if hashlib.sha256(payload).hexdigest() != expected:
            raise BaselineTransportIntegrityError("Baseline transport digest mismatch")
        return payload
