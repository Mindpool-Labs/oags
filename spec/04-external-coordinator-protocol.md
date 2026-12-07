# 04. External Coordinator Protocol

**Version:** 1.0.0-draft
**Status:** Normative for runtimes and coordinators that implement the optional coordinator
**Schema:** [`schemas/v1/coordinator-protocol.schema.json`](../schemas/v1/coordinator-protocol.schema.json)
**Conformance cases:** OAGS-TC-030, OAGS-TC-031

## 1. Scope and Role

A coordinator is an optional network service. It can propose work, relay human decisions,
publish policy revisions, and answer preflight questions about authority. A coordinator never
replaces the local authority of the runtime. The runtime keeps the final decision, as
[Spec 01](01-authority-and-state-machine.md) defines.

```text
 runtime (customer-local)                          coordinator (optional)
 +------------------------------+   outbound only  +-------------------------+
 | polls feed                   |----------------->| GET  /items             |
 | asks current authority       |----------------->| POST /current-authority |
 | submits requests and events  |----------------->| POST /approval-requests |
 |                              |                  | POST /grant-requests    |
 | final local authority check  |                  | POST /projections       |
 +------------------------------+ <-- signed reply +-------------------------+
```

The runtime MUST open every connection. The coordinator MUST NOT open a connection to the runtime.
A coordinator's answer MUST NOT widen local authority.

## 2. Paths

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/v1/coordination/items` | Read the feed after a position. |
| POST | `/v1/coordination/current-authority` | Ask whether authority for a unit still stands. |
| POST | `/v1/coordination/approval-requests` | Ask for a human approval of one binding. |
| POST | `/v1/coordination/grant-requests` | Ask for a grant. |
| POST | `/v1/coordination/projections` | Send a batch of content-free events. |

## 3. Signed Requests

Every request MUST carry an RFC 9421 HTTP message signature. The profile is fixed:

| Element | Value |
| --- | --- |
| Covered components | `"@method" "@authority" "@path" "@query" "content-digest"`, in this order. |
| Algorithm | `alg="ed25519"`. |
| Tag | `tag="task-runtime-coordinator-v1"`. |
| Key identifier | 1 to 128 characters: letters, digits, `.`, `_`, `-`. |
| Nonce | 16 to 128 characters: letters, digits, `_`, `-`. |
| Window | `expires - created` is from 1 to 60 seconds. |
| Content-Digest | `sha-256=:` + standard base64 of the body SHA-256 + `:`. |

The signature base has five lines, one for each component, and a last line with the signature
parameters:

```text
"@method": POST
"@authority": <authority, lowercased>
"@path": /v1/coordination/approval-requests
"@query": ?<query text, empty when none>
"content-digest": sha-256=:<base64>:
"@signature-params": ("@method" "@authority" "@path" "@query" "content-digest");alg="ed25519";created=<n>;expires=<m>;keyid="<id>";nonce="<nonce>";tag="task-runtime-coordinator-v1"
```

### 3.1 Verification

A receiver MUST check these conditions, in this order:

1. The Content-Digest matches the exact body bytes.
2. The signature parameters have the profile form, with the tag and the algorithm above.
3. The window is from 1 to 60 seconds long.
4. The current time is at or after `created` and before `expires`.
5. The method is an uppercase ASCII token. A lowercase method is refused with `INPUT_AMBIGUOUS`. It is never rewritten.
6. The Ed25519 signature verifies with strict verification over the rebuilt base.

Any failure from step 1 to step 4, or from step 6, is refused with `COORDINATOR_AUTH_REJECTED`.

## 4. Response Envelope

Every response is one JSON object. A success has `ok: true` and `data`. A failure has `ok: false`
and `error`. An optional `meta` object may appear in either form.

| Status | Body | Runtime reads it as |
| --- | --- | --- |
| 200 | `ok: true` with `data` | The data. |
| Not 200 | `ok: false` with `error`, `retryable: true` | `COORDINATOR_UNAVAILABLE` |
| Not 200 | `ok: false`, code `SIGNATURE_INVALID` | `COORDINATOR_AUTH_REJECTED` |
| Not 200 | `ok: false`, code `COORDINATOR_REFUSED`, `TENANT_CLOSED`, or `TENANT_NOT_ACTIVE`, not retryable | `COORDINATOR_REFUSED` |
| Not 200 | `ok: false`, any other code | `COORDINATOR_UNAVAILABLE` |
| 200 | Any shape without `data` | `COORDINATOR_UNAVAILABLE` |
| Any | Not a JSON object | `COORDINATOR_UNAVAILABLE` |

An unknown answer pauses work. It never cancels work. A runtime MUST NOT treat any unknown
code as a refusal.

## 5. Feed

A feed item has a position `feed_seq` that rises by one for each item, an identifier `item_id`,
a type, a unit identifier `unit_id`, a payload, and a creation time `created_at`. The types are
`approval_decision`, `grant_decision`, `cancel_request`, and `policy_revision`.

A runtime reads the feed with a position and a limit. It applies the items in `feed_seq` order.
The response gives `last_seq` and `poll_after_seconds`. A runtime MUST wait at least
`poll_after_seconds` before the next poll.

An approval decision in the feed does not grant authority by itself. The runtime checks the
decision against the binding digest and the approver statement, as [Spec 02](02-cryptographic-approval-binding.md)
defines.

A cancel request asks the runtime to cancel the unit. The runtime applies it through its own task
transitions in [Spec 01](01-authority-and-state-machine.md). An ambiguous external outcome
keeps the task in `reconcile_needed` until reconciliation.

## 6. Current-Authority Preflight

Before a guarded effect, a runtime MAY ask whether the authority for the unit still stands. The
answer has these members:

| Member | Value |
| --- | --- |
| `decision` | `allow` or `deny`. |
| `retryable` | Whether a later check may succeed without a change. |
| `reason_code` | A coordinator reason as text. The runtime keeps it for its evidence. |
| `valid_until` | The Unix time until which the answer holds, or `null`. |

A `deny` stops the guarded work. The runtime MUST NOT send the effect. A response that is
neither `allow` nor `deny` is refused with `COORDINATOR_UNAVAILABLE`.

## 7. Requests from the Runtime

### 7.1 Approval Request

The approval request body holds `approval_id`, `unit_id`, `core_digest`, `action_summary`, and
`idempotency_key`. The `core_digest` value is the binding digest in this form:
`sha-256:` followed by 43 unpadded base64url characters of the same 32 bytes.

### 7.2 Grant Request

The grant request body holds `grant_request_id`, `unit_id`, `scope_summary`,
`requested_ttl_seconds`, and `idempotency_key`. The lifetime MUST be from 60 to 86400 seconds.
A lower or higher value is refused with `INPUT_AMBIGUOUS`.

### 7.3 Idempotency

Each request carries an idempotency key. A repeated request with the same key and the same body
has no new effect. A repeated key with a different body is a conflict.

## 8. Projections

A projection batch holds `schema_version: 1` and one to twenty events. Each event holds
`event_id`, `unit_id`, `event_type`, `summary`, and `recorded_at`. It may hold `action_id`,
`reconciliation_state`, and `content_digest`.

The `metadata` member, when present, is a flat object. Each value MUST be a string, a number, a
boolean, or `null`. A nested object or array is refused with `INPUT_AMBIGUOUS`.

A projection MUST NOT carry a prompt, a response, a credential, or a secret. It carries summaries
and digests only.

## 9. Failure Rules

| Condition | Runtime behavior |
| --- | --- |
| Network error or timeout | Pause the affected work. Retry with backoff. |
| `retryable: true` | Pause. Retry after the stated wait, or after the default backoff. |
| `COORDINATOR_REFUSED` | Stop the affected work. Keep the local state. Report the refusal in evidence. |
| `COORDINATOR_AUTH_REJECTED` | Stop sending. Report a credential problem. |
| Unknown answer | Pause. Never cancel. |

The coordinator is optional. A runtime that loses the coordinator MUST keep its own state
consistent and MUST keep its local authority rule in force.

## 10. Conformance

| Case | Tests |
| --- | --- |
| OAGS-TC-030 | Signed request verification: the body, the path, the window, the tag, the method, and the key. |
| OAGS-TC-031 | Envelope mapping, preflight deny, retryable errors, and the projection and grant request forms. |
