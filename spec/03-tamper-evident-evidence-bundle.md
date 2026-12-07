# 03. Tamper-Evident Evidence Bundle

**Version:** 1.0.0-draft
**Status:** Normative
**Schema:** [`schemas/v1/evidence-bundle-manifest.schema.json`](../schemas/v1/evidence-bundle-manifest.schema.json)
**Conformance cases:** OAGS-TC-026 to OAGS-TC-029

## 1. Scope

An evidence bundle holds the stored records of one task, the chain rows about those records, and
a manifest that lists every file with its digest. A runtime MAY sign the manifest. A third party
checks the bundle offline, with no service, no network, and no clock beyond the time it reads
itself. This specification defines the layout, the hashes, the signature, and the verification
result.

A bundle proves integrity of what it contains. It does not prove that the bundle is complete.
Section 11 lists what a bundle does not prove.

## 2. Layout

```text
bundle/
  manifest.json              RFC 8785 bytes, no trailing line feed
  chain.jsonl                one RFC 8785 object and one line feed per row
  records/<kind>/<nnnnnn>.json   RFC 8785 bytes of one stored record each
```

The `kind` directory is one of these twelve names: `tasks`, `actions`, `receipts`, `approvals`,
`grants`, `context_refs`, `placements`, `admission_evidence`, `leases`, `profiles`,
`acceptances`, `policies`.

The number `nnnnnn` is six digits, starting at `000001` for each kind. The records of one kind
are numbered in the order of their key parts. A file path MUST NOT contain any text that comes
from a stored value.

A bundle MUST hold no other file. A verifier MUST report a file that the manifest does not list,
and a listed file that is missing, as a schema failure.

A link, a non-regular file, or a directory entry that the verifier cannot read is a fault. The
verifier stops with status 5.

## 3. Record Files

A record file holds the stored record as RFC 8785 bytes, with no trailing line feed. A verifier
MUST refuse a file whose bytes differ from the canonical form of its own parsed value.

The records of the task are: each attempt of each action, the receipt of each attempt that has
one, each approval, each version of each grant, each version of each context reference, each
placement, the admission evidence and lease of each run epoch, each profile and acceptance that
the task names, and each policy that an attempt, a lease, or a grant names.

A record is *own* when it belongs to the task of the bundle. The kinds `profiles`,
`acceptances`, and `policies` are *shared*. A shared record can be older than the task.

## 4. Manifest

The manifest is one object with these members.

| Member | Value |
| --- | --- |
| `schema_version` | A text of the form `1.0` or `1.N`. A major version other than 1 gives status 4. |
| `bundle_id`, `task_id`, `database_epoch` | Identifiers with a lowercase prefix and 32 hexadecimal characters. |
| `exported_at` | A time with a millisecond and an explicit offset. |
| `software_version` | The version of the writer, as text. |
| `redaction` | `{"class":"default","records":[{"path","members"}]}`, sorted by path. |
| `records` | One entry for each record file, sorted by path. |
| `chain` | `{"path","sha256","bytes","rows","head"}`, or `null` when the bundle holds no chain row. |
| `manifest_digest` | The digest defined in section 9. |
| `signature` | `null`, or `{"key_id","ed25519_hex"}`. |

Each record entry holds `path`, `object` (the table and the key parts), `object_version`,
`sha256`, `bytes`, and `entry_seq`. The value `entry_seq` is the sequence number of the last
chain row about that record, or `null` for a policy.

Every digest in the manifest has the form `sha-256:` followed by 64 lowercase hexadecimal
characters. A digest in any other form is refused.

## 5. Record Digest

The digest of a record is computed over the record with one member added:

```text
record_digest = "sha-256:" + hex( SHA-256( RFC8785_bytes( record + {"domain": D} ) ) )
```

The domain `D` depends on the kind:

| Kind | Domain `D` |
| --- | --- |
| `tasks`, `actions`, `receipts`, `approvals`, `grants`, `context_refs`, `placements`, `profiles`, `policies` | `task-runtime.row.<kind>` |
| `acceptances` | `task-runtime.record.execution-profile-acceptance` |
| `admission_evidence` | `task-runtime.record.execution-admission-evidence` |
| `leases` | `task-runtime.record.execution-lease` |

The domain labels are fixed. They match the public Task Runtime v0.2.1 wire form, so its fixtures
verify without change.

## 6. Chain File

Each row of `chain.jsonl` is one object with exactly the members `seq`, `prev_hash`, `hash`, and
`entry`. The `entry` member holds the stored entry: `actor`, `at`, `details`, `kind`, `object`
(with `kind` and `key`), `object_digest`, `object_version`, and `reason`. A null `details` or
`reason` is written as `null`, never left out.

### 6.1 Row Hash

```text
hash = "sha-256:" + hex( SHA-256( RFC8785_bytes( entry + {"prev_hash": P, "domain": "task-runtime.evidence-entry"} ) ) )
```

`P` is the `hash` of the row before. The first row of a database chain uses `sha-256:` followed by 64 zeros as
its `prev_hash`.

### 6.2 Links

Rows MUST have strictly rising `seq` values. When two rows have neighbouring `seq` values, the
`prev_hash` of the later row MUST equal the `hash` of the earlier row. When `seq` values differ
by more than one, the verifier cannot check the link, and it MUST NOT report a gap as valid.

The `head` in the manifest MUST equal the `seq` and `hash` of the last row.

## 7. Binding Records to the Chain

For each record with an `entry_seq`:

1. The row at that `seq` MUST exist.
2. The row's `object` MUST equal the record's `object`.
3. The row's `object_version` MUST equal the record's `object_version`.
4. The row's `object_digest` MUST equal the record digest from section 5, unless the record is
   redacted (section 8).
5. No later row in the file may be about the same object.

A policy has no `entry_seq`. Each policy is named by an attempt, a lease, or a grant, and the
bundle holds only the policies that those records name.

## 8. Redaction

A record can hold a redacted member. The manifest names the record and the JSON Pointer paths of
its redacted members. Each named member MUST hold the text `redacted:` followed by a digest in
the form of section 4. A verifier MUST refuse a named member with any other value. A redacted
record is not checked against its row digest, because the redacted value is not in the bundle.

## 9. Manifest Digest and Signature

```text
manifest_digest = "sha-256:" + hex( SHA-256( RFC8785_bytes( manifest - {manifest_digest, signature} + {"domain": "task-runtime.evidence-bundle-manifest"} ) ) )
```

The manifest digest covers every manifest member except itself and the signature. The manifest
lists the digest of every other file, so the manifest digest binds every file.

When the manifest is signed, the signature is Ed25519 over these bytes:

```text
"task-runtime/evidence-bundle/v1" + LF + manifest_digest
```

A verifier MUST use strict Ed25519 verification. It MUST refuse a key that is not canonical or
that has small order. The bundle holds the `key_id` and the signature, and never the public key.
The verifier reads the public key from a trust table that the verifier holds outside the bundle.

The trust table is a flat TOML file. Each key is a key identifier. Each value is the public key as
64 lowercase hexadecimal characters.

## 10. Verification

A verifier runs the steps of this section and reports one result for each axis.

| Axis | Valid when |
| --- | --- |
| `schema` | The manifest matches its schema, the files on disk match the listing, each size and digest matches, the numbering and sort order hold, and the manifest digest recomputes. |
| `chain` | Each row hashes, the rows link, the head matches, and each bound record matches its row (section 7). |
| `key_trust` | The key identifier names a key in the trust table. `not_applicable` when unsigned. |
| `signature` | The signature verifies over the signing input. `not_applicable` when unsigned, and `unknown` when no trusted key decides it. |
| `completeness` | Never `valid` in this version. The chain file does not mark gaps, so the verifier reports `unknown`. |

The exit status follows the first rule that applies:

| Status | Condition |
| --- | --- |
| 5 | An unreadable, oversized, malformed, or unsafe file, or a bad command line value. |
| 4 | A schema major version other than 1, or an unknown digest form. |
| 2 | `schema`, `chain`, or `signature` is `invalid`. |
| 3 | The bundle is signed and `key_trust` is not `valid`. |
| 0 | Otherwise. |

A verifier MAY offer a policy that requires a trusted signature. Under that policy, an unsigned
bundle has the `signature` result `invalid` and status 2. A caller that accepts evidence on the
exit status SHOULD use that policy, because an unsigned bundle proves no origin (section 12).

Status 6 is reserved for the dispatch-judgement axes of the Task Runtime v0.2.1 verifier. Those
axes are outside the scope of this version.

## 11. Limits

| Limit | Bound |
| --- | --- |
| Record files | 100000 |
| Record files, total size | 1 GiB |
| Chain rows | 250000 |
| Chain row size, with its line feed | 1 MiB |
| Manifest size | 64 MiB |
| Record file size | 1 MiB |
| Chain file size | 1 GiB |
| Input file size (trust table, use record) | 16 MiB |

A verifier MUST read no more bytes than a bound allows, whatever the file says about its own size.

## 12. What the Bundle Does Not Prove

- **Completeness.** A row removed from the middle of the chain file is not detected. A reader
  that keeps a `(seq, hash)` pair outside the bundle can detect a removal only up to that row.
- **Origin.** An unsigned bundle proves no origin. A party that can rewrite the bundle can rewrite
  every digest in it.
- **Key age.** A trust table lists keys for all times. The verifier does not know when a key was
  valid.
- **Business correctness.** The bundle shows state transitions. It does not show that the
  business outcome was correct or lawful.
- **Exactly-once effects.** The bundle shows what the runtime recorded. It does not prove that an
  external system acted only once.
