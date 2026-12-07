# 05. Substrate Interfaces and Conformance

**Version:** 1.0.0-draft
**Status:** Normative for the interfaces, the profiles, and the case matrix
**Schemas:** [`substrate-admission`](../schemas/v1/substrate-admission.schema.json), [`conformance-report`](../schemas/v1/conformance-report.schema.json)
**Runner:** [`conformance/oags_conformance.py`](../conformance/oags_conformance.py)

## 1. Scope

This specification names the three interfaces that a runtime uses to reach its substrate. It
defines two self-certification profiles, and it gives the conformance case matrix for version 1.

The interfaces are named after the public Task Runtime v0.2.1 trait names, so an implementation
can use either name set. The method names below are the contract. The language binding is up to
the implementer.

## 2. Workspace Adapter

A workspace adapter starts and stops the isolated place where the agent runs.

| Method | Contract |
| --- | --- |
| `instance()` | Returns the identity of the workspace instance: its subject, its boot generation, and its configuration generation. |
| `start(spec)` | Starts a workspace from a specification. Returns a handle with one channel. The specification MUST NOT carry credential material (Spec 01, section 11). |
| `stop()` | Stops the workspace and returns the stop outcome. |

A workspace MUST NOT have a direct route to a credential. Each typed action goes through the
broker. An adapter that cannot prove isolation MUST report that it cannot be admitted.

## 3. Admission Evidence Source

An admission source supplies the observations that admit one run epoch. The admission record
has the form of the `substrate-admission` schema. It holds:

- the admission identifier, the organization, the task, and the run epoch,
- the execution profile reference and its acceptance reference,
- the task requirements digest,
- the host and workspace subjects, and the boot and configuration generations,
- the runtime identity, the optional model identity, and the adapter identities,
- the observations, each with an evidence type, a subject, an observation time, a validity window,
  a verifier result, and an assurance origin,
- the admission time, the expiry, the result, and a reason code.

An observation is usable only when all of these hold at the time that the runtime checks it:

1. Its validity window contains the time.
2. Its age does not pass the freshness limit of the requirement.
3. Its verifier result is `pass`.
4. Its assurance origin is allowed by the requirement.

A requirement with no usable observation is refused with `PROFILE_INCOMPATIBLE`. A usable
observation that is too old is refused with `PROFILE_EVIDENCE_STALE`.

Assurance origins are `verified_measurement` and `trusted_operator_report`.

## 4. Placement Adapter

A placement adapter asks where a workload should run. It returns a placement reference.

| Method | Contract |
| --- | --- |
| `place(request)` | Returns a placement decision reference. |

A placement reference is advisory. It MUST NOT grant authority, change a grant, or change an
approval. A runtime MUST NOT use a placement reference in place of the local authority check of
[Spec 01](01-authority-and-state-machine.md).

Placement decision wire forms are outside this standard. Implementers can use the Open
Intelligence Placement Standard (OIPS) for the placement decision itself, and they can refer to
its decision in an admission record. OAGS does not check the OIPS form.

## 5. Profiles

### 5.1 Conformant Runtime

A conformant runtime passes every case from OAGS-TC-001 to OAGS-TC-029. A runtime that also
supports the external coordinator MUST pass OAGS-TC-030 and OAGS-TC-031 too.

### 5.2 Conformant Coordinator

A conformant coordinator passes OAGS-TC-001 to OAGS-TC-004, OAGS-TC-016, OAGS-TC-030, and
OAGS-TC-031.

### 5.3 Self-Certification Report

A self-certification is a claim backed by a report in the `oags-conformance-report-v1` format.
The report names the implementation, its version, the digest of the vector file, and the result
for each case. The report is canonical JSON. It is checked against the `conformance-report`
schema.

The reference runner writes this report for the reference primitives:

```sh
python3 conformance/oags_conformance.py verify-offline --report report.json
```

An external implementation writes the same format. It runs each vector through its own code. It
does not reuse the reference primitives for the check under test.

Version 1.0.0-draft defines no live endpoint certification. Live checks are outside the scope of
this version.

## 6. Conformance Matrix

The vector file holds 94 vectors. Each case below has at least one vector. The vector identifiers
are in [`conformance/vectors/oags-v1-vectors.json`](../conformance/vectors/oags-v1-vectors.json).

| Case | Pillar | Tests | Spec |
| --- | --- | --- | --- |
| OAGS-TC-001 | Canonical form | Object members sort by UTF-16 code units. | 02 §3 |
| OAGS-TC-002 | Canonical form | String escapes and the ECMAScript number form. | 02 §3 |
| OAGS-TC-003 | Canonical form | Integers above the exact binary64 bound are refused. | 02 §3 |
| OAGS-TC-004 | Strict reading | Duplicate members and non-JSON constants are refused. | 02 §3 |
| OAGS-TC-005 | Security records | An unknown member in a security record is refused. | 02 §2 |
| OAGS-TC-006 | Authority | Listed task transitions reach a terminal state. The task schema holds. | 01 §4 |
| OAGS-TC-007 | Authority | An unlisted transition and an unknown state are refused. | 01 §4 |
| OAGS-TC-008 | Unknown outcome | An ambiguous outcome stops work until reconciliation. | 01 §4, §5, §10 |
| OAGS-TC-009 | Action lifecycle | Dispatch needs the intent and the marker. | 01 §5 |
| OAGS-TC-010 | Single send | One intent and one marker per attempt. | 01 §9 |
| OAGS-TC-011 | Budgets | A reservation within the available amount succeeds. | 01 §8 |
| OAGS-TC-012 | Budgets | An amount above the available budget, or a unit with no limit, is refused. | 01 §8.2 |
| OAGS-TC-013 | Budgets | A hard cap needs an enforceable bound. An estimate needs opt-in. | 01 §8.1 |
| OAGS-TC-014 | Admission | Fresh, passing observations admit. Stale, missing, or disallowed ones do not. The admission schema holds. | 05 §3, 01 §7 |
| OAGS-TC-015 | Broker separation | A workspace specification with credential material is refused. | 01 §11 |
| OAGS-TC-016 | Approval binding | Five golden binding digests reproduce exactly. | 02 §4 |
| OAGS-TC-017 | Approval binding | A changed field gives a digest mismatch. | 02 §4 |
| OAGS-TC-018 | Approval binding | A policy rule must name the bound policy. | 02 §2.1 |
| OAGS-TC-019 | Approval use | The window and the presented digest are checked at use. | 02 §5 |
| OAGS-TC-020 | Approval use | A consumed nonce is refused. | 02 §5 |
| OAGS-TC-021 | Display | Control and format characters are escaped. | 02 §9 |
| OAGS-TC-022 | Assertions | Valid Ed25519 and ES256 assertions are accepted, and the counter is returned. | 02 §7 |
| OAGS-TC-023 | Assertions | A wrong origin, challenge, relying party, or signature, and a cross-origin flag, are refused. | 02 §7 |
| OAGS-TC-024 | Assertions | A counter that does not rise, and missing user flags, are refused. | 02 §7 |
| OAGS-TC-025 | Credentials | A person cannot accept a credential for that person. | 02 §8 |
| OAGS-TC-026 | Evidence | A signed bundle verifies with every checked axis valid. | 03 §10 |
| OAGS-TC-027 | Evidence | A changed record, or a redacted member with clear text, is refused. | 03 §5, §8 |
| OAGS-TC-028 | Evidence | A changed record with a recomputed manifest fails the chain and the signature. | 03 §7, §9 |
| OAGS-TC-029 | Evidence | A removed row is refused. An untrusted key gives `unknown`. A wrong key is invalid. | 03 §6, §9, §10 |
| OAGS-TC-030 | Coordinator | RFC 9421 requests verify, and changed bodies, paths, windows, tags, methods, and keys are refused. | 04 §3 |
| OAGS-TC-031 | Coordinator | Envelope mapping, preflight deny, retryable errors, and the projection and grant forms. | 04 §4 to §8 |

## 7. Rules for the Matrix

1. A case identifier is never reused for another check.
2. A new check gets a new identifier. A removed check keeps its identifier, marked as retired.
3. A change that makes a passing implementation fail is a major version change.
4. Every vector names at least one case. Every case names at least one vector.
