import hashlib
from io import BytesIO

import pytest

from detection_modules.s3_baseline_transport import (
    BaselineTransportIntegrityError,
    S3BaselineTransport,
)


class FakeS3:
    def __init__(self):
        self.data = {}

    def put_object(self, **kwargs):
        self.data[kwargs["Key"]] = {
            "body": kwargs["Body"],
            "metadata": kwargs["Metadata"],
        }
        return {"VersionId": "baseline-version-1"}

    def get_object(self, Bucket, Key):
        item = self.data[Key]
        return {"Body": BytesIO(item["body"]), "Metadata": item["metadata"]}


def test_signed_baseline_transport_checks_digest_without_claiming_signature_validity():
    client = FakeS3()
    transport = S3BaselineTransport(client, "private-baselines")
    payload = b"signed-baseline-envelope"
    result = transport.put_signed_baseline("host-a.json", payload)
    assert result["sha256"] == hashlib.sha256(payload).hexdigest()
    assert result["version_id"] == "baseline-version-1"
    assert transport.get_signed_baseline("host-a.json") == payload


def test_transport_rejects_path_traversal_and_corrupted_objects():
    client = FakeS3()
    transport = S3BaselineTransport(client, "private-baselines")
    with pytest.raises(ValueError):
        transport.put_signed_baseline("../escape", b"payload")
    transport.put_signed_baseline("host-a.json", b"payload")
    client.data["cairn/baselines/host-a.json"]["body"] = b"tampered"
    with pytest.raises(BaselineTransportIntegrityError):
        transport.get_signed_baseline("host-a.json")
