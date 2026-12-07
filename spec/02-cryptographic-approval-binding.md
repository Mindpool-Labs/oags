# 02. Cryptographic Approval Binding

**Version:** 1.0.0-draft
**Status:** Normative
**Schema:** [`schemas/v1/approval-binding.schema.json`](../schemas/v1/approval-binding.schema.json)
**Conformance cases:** OAGS-TC-016 to OAGS-TC-025

## 1. Scope

A human approval covers one exact operation. This specification defines the object that the
approval covers (the binding), the digest of that object, the checks that run when the approval
is used, the statement that the approver signs, and the offline check of the signature.

## 2. The Approval Binding

The binding is one JSON object. It holds the scope, the execution profile, the actor, the context,
the adapter, the typed action, the grant, the policy, the budget, and the approval member.

| Member | Content |
| --- | --- |
| `domain` | The fixed text `task-runtime.approval-binding`. |
| `version` | The integer `1`. |
| `scope` | Organization, task, operation, action, and run epoch. |
| `execution_profile` | Profile identifier, version, acceptance reference, and digest. |
| `actor` | The audience and the effective subject. |
| `context` | The context version (`1`) and its digest. |
| `adapter` | The adapter identifier and version. |
| `action` | The method, the normalized target, the parameters, and the schema version. |
| `grant` | Grant identifier, version, and digest. |
| `policy` | Policy identifier, version, and digest. |
| `budget` | The budget mode and the list of amounts by unit. |
| `approval` | Either a human approval member or a policy rule member. |

The `domain` label and the `version` value are fixed. A reader MUST refuse any other value with
`INPUT_AMBIGUOUS`.

### 2.1 Approval Member

Two forms are allowed.

**Human approval.** The member holds `required` set to `true`, and the fields `id`, `nonce`,
`approved_at`, `expires_at`, `assertion_ref`, `identity_source`, and `approver_subject`.

**Policy removal.** The member holds `required` set to `false` and `policy_rule_ref`. The value
MUST start with the policy identifier, then `@`, then the policy version, then `#`, then a
non-empty rule name. Any other value is refused with `INPUT_AMBIGUOUS`.

## 3. Canonical Form

The binding digest is computed over RFC 8785 (JSON Canonicalization Scheme) bytes. A writer and
a reader MUST apply these rules:

1. Object members sort by their UTF-16 code units. Sorting by code point is wrong.
2. Strings use the minimal escapes of RFC 8785. Text is UTF-8.
3. An integer MUST be within the exact binary64 range, from -9007199254740991 to 9007199254740991.
   A larger integer is refused with `INPUT_AMBIGUOUS`.
4. A number that is not an integer uses the ECMAScript number form. A non-finite number is refused.
5. An object with a duplicate member name is refused with `INPUT_AMBIGUOUS`.

## 4. Binding Digest

```text
binding_digest = "sha-256:" + lowercase_hex( SHA-256( RFC8785_bytes(binding) ) )
```

The digest has 64 hexadecimal characters after the prefix. A verifier MUST compare the digest
with the digest that the approval names. A mismatch is refused with `APPROVAL_DIGEST_MISMATCH`.

The golden values for five bindings are in
[`conformance/vectors/golden/approval-binding-v1.json`](../conformance/vectors/golden/approval-binding-v1.json).
They cover a required approval, a policy removal, a Unicode target, a maximum budget, and nested
parameters.

## 5. Checks at Use

An approval is checked again at each use. A verifier MUST run these checks in this order:

| Order | Check | Refusal |
| --- | --- | --- |
| 1 | The presented digest equals the binding digest. | `APPROVAL_DIGEST_MISMATCH` |
| 2 | The current time is before `expires_at`. The time at `expires_at` is already expired. | `APPROVAL_EXPIRED` |
| 3 | The nonce is not in the list of nonces already consumed. | `APPROVAL_CONSUMED` |

Each approval is single use. A runtime MUST record the nonce when it consumes the approval.

## 6. Statement and Challenge

The approver signs a statement. The statement is a JSON object with these members:
`statement_kind`, `tenant_id`, `unit_id`, `approval_id`, `decision`, and `expected_core_digest`.
The `decision` value is `approve` or `reject`. The `expected_core_digest` value is the binding
digest.

The WebAuthn challenge is the unpadded base64url text of the SHA-256 digest of the canonical
statement bytes:

```text
challenge = base64url_unpadded( SHA-256( RFC8785_bytes(statement) ) )
```

## 7. Offline Assertion Check

An approver proves presence and user verification with a WebAuthn `get` ceremony. A verifier
MUST check the assertion without a network call. The checks run in this order.

```text
 client data JSON           authenticator data (37+ bytes)      signature
 +----------------------+   +-------------------------------+   +------------------+
 | type = webauthn.get  |   | RP ID hash = SHA-256(rp_id)   |   | over:            |
 | challenge = expected |   | flags: UP set, UV set         |   |  authData ||     |
 | origin = expected    |   | sign counter rises when       |   |  SHA-256(client) |
 | crossOrigin absent   |   |  either count is above zero   |   |                  |
 |   or false           |   |                               |   |                  |
 +----------------------+   +-------------------------------+   +------------------+
```

1. The client data type is `webauthn.get`. The challenge and the origin equal the expected values.
   A `crossOrigin` member that is `true`, or that is not a boolean, is refused.
2. The authenticator data holds at least 37 bytes. Its first 32 bytes equal SHA-256 of the RP ID.
3. The user-present flag (`0x01`) and the user-verified flag (`0x04`) are both set.
4. The sign counter, a 32-bit big-endian value, rises above the stored counter when either value
   is above zero. Equal or lower values are refused.
5. The signature verifies over `authenticatorData || SHA-256(clientDataJSON)`.

Any failure is refused with `STATEMENT_INVALID`. A verifier MUST support these algorithms:

| Algorithm | Key form | Signature form |
| --- | --- | --- |
| Ed25519 | 32 bytes | 64 bytes, strict RFC 8032 verification |
| ES256 | uncompressed P-256 point, 65 bytes, leading `0x04` | ASN.1 DER only |

A compressed point is refused with `CREDENTIAL_UNTRUSTED`. A strict Ed25519 verifier refuses a
non-canonical scalar and a small-order key.

## 8. Self-Acceptance

The person who owns a credential MUST NOT accept an approval for that same person. A verifier
MUST refuse a credential whose accepting subject equals its person subject, with
`CREDENTIAL_UNACCEPTED`.

## 9. Display-Safe Rendering

An approver sees a rendering of the binding. A renderer MUST:

1. Show the binding digest in full.
2. Escape every character whose Unicode category is `Cc`, `Cf`, `Zl`, or `Zp`, as `\uXXXX`.
3. Show the operation method and the normalized target, after escaping.

The approval covers the binding digest. The rendered text is a convenience for the approver. It
never replaces the digest.

## 10. Conformance

| Case | Tests |
| --- | --- |
| OAGS-TC-016 | Golden digests for five bindings. |
| OAGS-TC-017 | A changed field changes the digest. |
| OAGS-TC-018 | A policy rule must name the bound policy. |
| OAGS-TC-019 | Digest, expiry, and presented use. |
| OAGS-TC-020 | Nonce single use. |
| OAGS-TC-021 | Display escaping. |
| OAGS-TC-022 to OAGS-TC-024 | Offline assertion checks. |
| OAGS-TC-025 | Self-acceptance refusal. |
