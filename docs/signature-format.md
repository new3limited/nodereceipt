# NodeReceipt Signature & Bundle Format (v1)

> Format version v1 (receipt schema 1.0.0) is the evidence-bundle format; it
> is independent of the app version (current app: 2.1.0). App 2.1 dispatch
> still seals format-v1 receipts.

Public specification for agents and developers verifying NodeReceipt evidence
bundles offline. Contact: gaofeng@new3.win · https://nodereceipt.com

## Bundle layout (ZIP evidence bundle)

The export format is a plain **ZIP** file (there is no `.nrec` extension in v1):

```
receipt.json     seven-column receipt, evidence manifest, device public key, signatures
README.txt       human-readable verification notes and honest boundary
evidence/        evidence files at the bundle-relative paths recorded in receipt.json
```

## receipt.json structure (schema_version 1.0.0)

Top-level fields: `schema_version`, `receipt_id`, `created_at_utc`, `device`,
`evidence[]`, `evidence_manifest`, `evidence_manifest_sha256`,
`human_receipt`, `seal`, `optional_proofs`, `caveats`, and optionally `task`
(present only when the receipt answers a dispatched `task.json`).

- `device`: `key_storage` (`secure_enclave` in production;
  `software_key_test_only` only in published samples),
  `public_key_spki_base64` (DER SubjectPublicKeyInfo, P-256),
  `public_key_fingerprint_sha256` (SHA-256 hex of the SPKI bytes),
  `app_attest_status` (`not_provided` in v1).
- `evidence[]`: each item is an evidence core plus `attestation`.
  Core fields: `evidence_id`, `type` (photo/video/audio/document/
  payment_record/note), `source` (captured_in_app/imported/manual_entry/
  manual_entry_with_attachment), `verification_status` (device_signed/
  hash_only/self_asserted/externally_verified), `captured_at_utc`,
  optional `monotonic_ms`, `file` (`path`, `mime`, `size_bytes`, `sha256`,
  or `null` for record-only evidence), `sensors`, `details`.
- `human_receipt`: the seven columns — `matter`, `checked[]`,
  `not_checked[]` (required, non-empty), `conclusion {status, text}`,
  `basis`, `responsible_person {display_name, identity_status:
  self_asserted_not_verified}`, `date` — plus `evidence_manifest_sha256`
  and optionally `task`.
- `task` (task binding): `task_id`, optional `issued_by`,
  `checklist_reconciliation[]` (`checklist_id`, `item`, `status`
  done/not_done, `evidence_ids[]`). The authoritative copy is sealed inside
  `human_receipt.task`; the top-level `task` is a mirror for agent readers
  and verifiers require both copies to match. Receipts without a task omit
  both and report the task check as `NOT_PROVIDED`.
- `optional_proofs`: `c2pa`, `rfc3161_timestamp`, `app_attest`, each
  `{status: not_provided}` in v1 — reported as NOT_PROVIDED, never passed
  silently.

## Canonical JSON

All hashes and signatures are computed over deterministic canonical JSON:
object keys sorted by UTF-16 code-unit order (JavaScript `Object.keys().sort()`),
no whitespace, JS string escaping, JS number formatting
(`JSON.stringify(canonicalize(value))`). Signed/hashed payloads are
domain-separated wrappers:

```json
{"domain":"<domain>","payload":<payload>}
```

canonicalised the same way, encoded UTF-8.

Domains:

| Domain | Payload |
|---|---|
| `nodereceipt.evidence-attestation.v1` | one evidence core (item without `attestation`) |
| `nodereceipt.evidence-manifest.v1` | `evidence_manifest` object |
| `nodereceipt.human-seal.v1` | `human_receipt` object |

## Signatures

- Algorithm: **ES256** — ECDSA over P-256 with SHA-256, exactly as
  CryptoKit `P256.Signing` / Node `crypto.sign('sha256', …)`.
- Encoding: `base64-raw-r||s` — base64 of the raw 64-byte `r||s`
  (IEEE P1363), **not** DER. Signature object:
  `{algorithm:"ES256", curve:"P-256", hash:"SHA-256",
  encoding:"base64-raw-r||s", value:"<base64>"}`.
- Each evidence item: `attestation.payload_sha256` is the SHA-256 hex of the
  canonical domain bytes for `nodereceipt.evidence-attestation.v1`, and
  `attestation.signature` signs those same bytes.
- `evidence_manifest_sha256` is the SHA-256 hex of the canonical domain
  bytes for `nodereceipt.evidence-manifest.v1` over `evidence_manifest`
  (`{items:[{evidence_id,type,source,verification_status,file_sha256,
  attestation_payload_sha256}]}`). Adding, removing or reclassifying
  evidence changes this hash.
- `seal.signature` signs the canonical domain bytes for
  `nodereceipt.human-seal.v1` over `human_receipt` (which itself binds
  `evidence_manifest_sha256` and, when present, the task reconciliation).
- Production private keys are generated inside the iOS Secure Enclave and
  never leave it. There is no certificate chain in v1; the public key in
  `device.public_key_spki_base64` is self-asserted by the bundle, so a
  verifier proves internal consistency and key possession at capture/seal
  time — not a PKI identity. App Attest is `not_provided` in v1.

## Sensors

- GPS: `sensors.gps` is either `{status:"provided", source:"device_reported",
  latitude, longitude, horizontal_accuracy_m, captured_at_utc}` or
  `{status:"not_provided", reason}`. Coordinates are device-reported.
  **v1 defines no target-coordinate rule**: `task.json` has no target
  coordinate field, and verifiers must not FAIL a bundle for GPS deviation
  from a target. (An earlier website illustration showing ">50 m deviation"
  was illustrative only and has been removed.)
- LiDAR depth: when captured, the raw depth map is stored as
  `evidence/<evidence_id>-depth.bin` and `sensors.lidar_depth` records
  `{status:"provided", source:"built_in_lidar_depth_camera", path, mime,
  size_bytes, sha256, width, height, pixel_format, layout:
  "tightly_packed_rows_no_padding"}` inside the attested evidence core, so
  swapping the depth file breaks the attestation. `pixel_format` is e.g.
  `depth_float32_metres` / `depth_float16_metres` (tightly packed rows, no
  padding). When depth was not captured: `{status:"not_provided", reason}`
  and verifiers report NOT_PROVIDED.
- Imported files are labelled `source:"imported"`,
  `verification_status:"hash_only"` with GPS/LiDAR `not_provided`
  (`imported_file_no_device_sensors`); they are never presented as device
  capture. Manual payment records are `self_asserted`; the app never
  handles funds.

## Verification rules

Per-check discrete results: `PASS` / `FAIL` / `NOT_PROVIDED`. Any single
FAIL makes the bundle `VERIFICATION_FAILED`; failures are never offset by
passes and no composite score is produced. Checks include: required fields,
public-key fingerprint, evidence IDs unique, each file present with matching
`size_bytes` and SHA-256 (including the LiDAR depth file when provided),
attestation payload hash and ES256 signature per item, manifest hash,
human-receipt manifest binding, `not_checked` non-empty, seal signature,
task mirror match (NOT_PROVIDED when no task), and optional proofs
(NOT_PROVIDED in v1).

Reference verifier (Node, zero dependencies):
https://nodereceipt.com/tools/verify.mjs

## Sample bundles

- PASS: https://nodereceipt.com/samples/nodereceipt-sample-pass.zip
- FAIL (intentionally tampered after sealing):
  https://nodereceipt.com/samples/nodereceipt-sample-fail.zip
- Sample task: https://nodereceipt.com/samples/sample-task.json

Samples use synthetic evidence signed with a software test key
(`key_storage:"software_key_test_only"`) because real exports contain
personal photos/audio and precise GPS that must not be published, and any
redaction would break the signatures. Format and rules are identical.

## Honest boundary

Verification proves file integrity, device-key signatures, and
device-reported sensor snapshots at capture time. It does **not** prove a
scene was unstaged, identities are genuine, or unchecked matters are true.
The responsible person is self-asserted. Read `not_checked` together with
the conclusion.
