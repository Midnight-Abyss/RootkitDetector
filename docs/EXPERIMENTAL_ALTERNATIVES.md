# Cloud experiment map

## P0 — Trust and operator safety
- Easy: document remote baseline transport as untrusted; Ed25519 verification remains mandatory.
- Easy: transport interface and fake object-store tests.
- Medium: S3 retrieval with version IDs and digest pinning; never trust an embedded public key.
- Hard: key registry, rotation/revocation and fleet rollout.

## P1 — Fleet telemetry
- Easy: normalize collector output into a stable finding envelope.
- Medium: Systems Manager Inventory/Run Command for authorized collection; EventBridge/SQS delivery.
- Hard: Security Hub/OCSF aggregation and cross-account rollout.

## P2 — Alternatives
Systems Manager + Security Hub vs Wazuh/Velociraptor/osquery; S3 vs MinIO; CloudWatch vs OpenTelemetry/Grafana.

## Non-absolute path
Start with transport contract and offline tests. Add S3 after key lifecycle is settled. Fleet collection follows host enrollment, scoped IAM and retention policy.

## Acceptance
Invalid signatures fail closed; transport cannot change trust anchors; missing telemetry is not clean; least-privilege IAM; no unapproved host execution.