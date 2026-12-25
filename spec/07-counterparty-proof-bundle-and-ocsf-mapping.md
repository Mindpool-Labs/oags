# 07. Counterparty Proof Bundle and OCSF Mapping

**Version:** 1.0.0-draft
**Status:** Normative
**Schemas:** [Disclosure](../schemas/v1/counterparty-disclosure.schema.json),
[verification report](../schemas/v1/counterparty-proof-report.schema.json),
[governance event](../schemas/v1/ocsf-v1.3-governance-event.schema.json)

## 1. Scope

A Task Runtime can disclose selected outcomes of one task to another party. The signer
attests to the disclosed fields. A recipient can check the signature offline. The recipient
cannot reconstruct the [evidence bundle](03-tamper-evident-evidence-bundle.md), check every
approval, or determine whether the signer left out an outcome.

Before it selects or signs any data, every writer of a CounterpartyDisclosureV1 MUST run
[Spec 03 offline verification](03-tamper-evident-evidence-bundle.md#10-verification)
on the source bundle with `require_signature = true`. It MUST use a trusted source key
pinned to the task's `org_id`. It MUST stop without an export unless the exit code is
`0`, `signature == valid`, and `key_trust == valid`.

The event mapping in section 5 is a separate export. A valid disclosure alone MUST NOT
give an event the status of a verified local evidence bundle.

## 2. CounterpartyDisclosureV1

The writer MUST use only the source bundle that passed section 1. The proof bundle contains
one regular file, `disclosure.json`. It MUST contain one RFC 8785 JCS object in UTF-8 with
no trailing line feed. A reader MUST use `StrictMode::NoFloats`. It MUST reject duplicate
keys, invalid Unicode, floating-point or exponent notation, and integers outside the exact
range from −9007199254740991 to 9007199254740991. It MUST compare the input bytes with
the canonical bytes.

The disclosure MUST be at most 1 MiB (1,048,576 bytes). JSON nesting MUST be at most
16 levels, counting the outer object as level 1 and each nested array or object as one
more level. Ancestry depth MUST be at most 8 (a root and up to eight descendants).
A reader MUST enforce these limits before schema validation and MUST NOT follow symlinks.
Malformed or non-canonical JSON, a limit violation, an I/O error, or a symlink is a fault (exit 5).

| Member | Value |
| --- | --- |
| `schema_version`, `profile` | `"1.0"` and `"counterparty_disclosure"`. |
| `org_id`, `disclosure_id`, `task_id` | Respectively `org_`, `dsc_`, and `task_` followed by 32 lowercase hexadecimal digits. |
| `exported_at`, `software_version` | Export time and the writer's software version. The version MUST match `^[a-z0-9][a-z0-9._+-]{0,63}$` in full. Reject dotted hostnames with a final label of two or more letters. |
| `source_manifest_digest`, `source_chain_head` | Copy the verified manifest digest and chain head. The head is null for an empty chain. Otherwise it contains a positive integer `seq` and digest `hash`. |
| `grant_lineage` | Grants in order from root to leaf. |
| `outcomes` | One or more selected actions in source chain order. |
| `disclosure_digest` | The digest in section 3. |
| `signature` | A required, non-null object with `key_id` and `ed25519_hex`. |

All timestamps MUST be valid RFC 3339 instants with three fractional digits and an
explicit offset (`Z` or `±HH:MM`). All digests use `sha-256:` and 64 lowercase hexadecimal digits.

Each grant gives its `grant_id`, `parent_grant_id` (null at the root), `root_grant_id`,
`depth`, `not_before`, `expires_at`, `policy_digest`, nullable `org_unit_id`, `budget_limits`
(a map of non-negative integer limits), and `actions` (an array of methods).
The only permitted budget keys are `operations`, `tokens`, `usd_cents`, and `budget_units`.
The root has depth zero and names itself as root. Each child names its parent, retains
the root identifier, and increases depth by one.

Each outcome gives `action_id`, `grant_id`, `method`, `runtime_outcome` (`succeeded`, `failed`,
`denied`, `reconcile_needed`, or `cancelled`), `approver_count`, `approver_refs`,
`policy_check_stage`, `org_policy`, and `receipt_digest`. The count MUST equal the number
of distinct references. The stage is `commit_marker` for a check at the commit marker
or `intent_recorded` for a check at the recorded intent. A writer MUST NOT infer a commit
from an intent. If organization policy applies, give its positive `policy_revision`,
`bundle_sha256`, `org_unit_id`, non-negative `org_budget_ceiling`, and array of
`satisfied_threshold_ids`. Otherwise set `org_policy` to null.

Each method MUST be `merge` or `mcp.<svc>.<op>`. Both components MUST match
`^[a-z0-9_-]{1,32}$` in full. The service and operation pair MUST exactly match
an entry in the runtime's signed service catalog. Reject invalid input, including a
final line feed. Do not trim, truncate, or change case.

For each export the writer MUST generate a fresh random 32-byte key with a cryptographically
secure random generator. For each distinct approver it MUST compute
`"sha-256:" + hex(HMAC-SHA256(key, UTF8(approver_id)))` over the exact stored identifier. Use lowercase
hexadecimal, sort the references in ascending byte order, and use the same key only within
this bundle. The writer MUST discard the key after export. It MUST NOT disclose the key or
the identifiers. The references permit equality checks within one export.

The writer MUST omit `args_sha256`, `normalized_target`, `endpoint_url`, `credential_ref`,
`response_digest`, `bounded_result`, `canonical_parameters`, chain `details`, raw prompts,
diffs, secrets, tokens, emails, and hostnames. It MUST NOT put these values in identifiers,
method names, reports, or events. It MUST reject a record that cannot meet these rules.

## 3. Digest and Signature

The writer MUST complete section 1 before it computes the disclosure digest or signs.
Remove only the two top-level members shown below. The plus sign between objects adds a
member to a copy. The file itself MUST NOT have a `domain` member.

```text
unsigned = disclosure - {disclosure_digest, signature}
disclosure_digest = "sha-256:" + hex(SHA-256(JCS(unsigned + {"domain": "oags.counterparty-disclosure.v1"})))
message = "oags.counterparty-disclosure.v1\n" + disclosure_digest
```

Use lowercase hexadecimal. Sign the UTF-8 bytes of `message` with Ed25519. The separator
is one byte `0a`. The digest includes its prefix. There is no final line feed. Encode the
64 signature bytes as 128 lowercase hexadecimal characters. The
[signing vector](../tests/counterparty-signing-vector.json) gives both JCS byte sequences
in hexadecimal. It tests signing only. Its legacy budget key `calls` is invalid in a
disclosure. Its seed is public test data and MUST NOT be used for real disclosures.

## 4. CounterpartyVerificationReportV1

The verifier MUST obtain a TOML trust file outside the bundle. Each entry has this form.

```toml
[[trusted_signers]]
org_id = "org_00000000000000000000000000000001"
key_id = "test_1"
purpose = "counterparty_disclosure"
ed25519_pub_hex = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
```

This example is for the test vector only. Match the signed `org_id`, the signature's
`key_id`, and the exact purpose above together. The caller MUST check the expected
organization. A verifier MUST reject duplicate triples and malformed trust entries as
faults. It MUST use strict Ed25519 verification with a canonical 32-byte public key of
non-small order. It MUST NOT use a key supplied by the bundle or fall back to another purpose.

The report gives `schema_version` of `"1.0"`, `profile` of `"counterparty_disclosure"`,
`verdict`, `org_id`, `signer_key_id`,
`signer_key_fingerprint` (SHA-256 of the raw public key), `source_manifest_digest`,
`source_chain_head`, `outcomes`, and an array of codes in `diagnostics`. Use only codes from the report schema.
For exits 2 through 5, use null for any unavailable organization, signer, or source
field. Never invent a value. A missing trusted key gives a null fingerprint. Treat all
fields from unauthenticated input as untrusted. Set `expected_head_matched` to null if
there is no expected head or the verifier cannot authenticate the source head.
Otherwise give the Boolean result of comparing the expected and signed heads.
The report MUST always give
`completeness: "unknown"`, `revocation_freshness: "unknown_offline"`, and
`threshold_attestation: "signer_attested"`. The last field identifies the source of the
threshold claim. It gives no assurance on a failed verification.

For each authenticated outcome, copy `action_id`, `grant_id`, `method`, `runtime_outcome`,
`approver_count`, and `policy_check_stage` in source order. Copy the policy revision and
ceiling to `org_policy_revision` and `org_budget_ceiling`. Set both to null if there is
no organization policy. Determine `attenuation_status` as follows.

Follow the outcome's grant through every disclosed ancestor. Check that the method is
in the grant's actions. Check the root, parent links, order, and depths. Reject cycles,
duplicate grants, and contradictory links. For every child and parent, check all six rules.

- `child.actions ⊆ parent.actions`.
- `child.not_before >= parent.not_before`, comparing instants.
- `child.expires_at <= parent.expires_at`, comparing instants.
- `child.budget_limits <= parent.budget_limits` for each limit. A child MUST NOT drop a parent limit.
- `child.org_unit_id == parent.org_unit_id`, including null.
- `child.policy_digest == parent.policy_digest`.

A wider grant, a change of organization unit, or a method outside the grant is
`invalid` (exit 2). This takes precedence over incomplete evidence. A missing grant or
ancestor, or a different policy digest, gives `unverified` (exit 7). Check all available
links even if one link is unverified. Otherwise a grant at depth zero gives
`not_applicable`. A grant at depth greater than zero gives `disclosed_fields_consistent`
only if the complete path passes all checks.

Use the first applicable row. Codes 2 through 5 MUST return an empty outcome array.
Code 6 is reserved and MUST NOT be emitted.

| Exit code | Verdict | Condition |
| --- | --- | --- |
| 5 | `fault` | A limit violation, malformed or non-canonical JSON, symlink, I/O error, invalid trust configuration, or verifier failure prevents a check. |
| 4 | `unsupported_version` | A well-formed version or digest algorithm is unsupported. |
| 2 | `invalid` | The layout, schema, digest, or reference order fails a check, or the reference count differs from `approver_count`. An absent or null signature is invalid. |
| 3 | `untrusted_key` | The organization is unexpected or no trusted triple matches. |
| 2 | `invalid` | The signature fails verification, `expected_head_matched == false`, or the lineage or method is invalid. |
| 7 | `attenuation_unverified` | At least one outcome is `unverified`. |
| 0 | `signer_attested` | All preceding checks pass and no outcome is `unverified`. |

## 5. OCSF v1.3.0 Governance Events

This profile uses the OCSF v1.3.0 definitions for
[User Access Management](https://github.com/ocsf/ocsf-schema/blob/1.3.0/events/iam/user_access.json),
[API Activity](https://github.com/ocsf/ocsf-schema/blob/1.3.0/events/application/api.json), and
[Detection Finding](https://github.com/ocsf/ocsf-schema/blob/1.3.0/events/findings/detection_finding.json).

Emit one event per mapped source record in input order. Use the recorded event time in
Unix milliseconds as `time`, `metadata.version` `"1.3.0"`,
and `metadata.product` equal to `{"name":"Task Runtime","vendor_name":"OAGS"}`.
Use the source's opaque identifiers without substitution. A writer MUST reject a mapped
record that lacks a required value. It MUST NOT emit other classes or a fallback class.

| Record | Class | category_uid | class_uid | activity_id | type_uid |
| --- | --- | --- | --- | --- | --- |
| Grant assigned | User Access Management | 3 | 3005 | 1 | 300501 |
| Grant revoked | User Access Management | 3 | 3005 | 2 | 300502 |
| Action attempt | API Activity | 6 | 6003 | 99 | 600399 |
| Policy violation detected | Detection Finding | 2 | 2004 | 1 | 200401 |

- For grants and actions, set `actor.user.uid` to the initiating principal identifier.
  Use severity 1. Principal identifiers contain 1 to 128 ASCII letters, digits, dots,
  underscores, colons, or hyphens and MUST start with a letter or digit.
  For grants, set `user.uid` to the grantee identifier and `privileges` to the sorted
  list of distinct affected methods. Set `status_id` to 1 for grants and revocations.
  Emit class 3005 only when `unmapped.verification_status` is `cryptographically_verified`.
- For actions, set `api.operation` to the method and `src_endpoint.uid` to the source
  endpoint identifier. The writer MAY include the service name in `api.service.name`.
  If present, the name MUST match `^[a-z0-9][a-z0-9_-]{0,63}$` in full.
  Set `status_id` to 1 for success, 2 for failure or denial, or 99 for
  any other outcome, including an unresolved intent or unconfirmed request.
- For detections, set `finding_info.uid` to the source finding identifier and
  `finding_info.title` to `"Policy violation"`. Use `severity_id` 4 or 5 and give at least one
  code in `finding_info.types`. Use only `policy_freeze`, `threshold_block`,
  `revocation_alert`, `budget_exceeded`, or `secret_echo_detected`.

The closed `unmapped` object MUST have six members. Give `oags_bundle_id` as a Spec 03
identifier (`^[a-z]+_[0-9a-f]{32}$`), `source_manifest_digest` and `policy_digest` as
SHA-256 digests, and `chain_seq` as an integer of at least 1. Use null for each
unavailable value, except that `local_verified_bundle` MUST provide non-null
`oags_bundle_id` and `source_manifest_digest`. The remaining two members MUST match one
row below.
Use the first row only for records bound to a local evidence bundle that passed
[offline verification](03-tamper-evident-evidence-bundle.md#10-verification) with a
required trusted signature. Reject failed local checks. A projected audit record always
uses the second row, even if it contains a digest.

| evidence_source | verification_status |
| --- | --- |
| `local_verified_bundle` | `cryptographically_verified` |
| `saas_projected_audit` | `projected_unverified` |
