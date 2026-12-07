# 01. Authority and State Machine

**Version:** 1.0.0-draft
**Status:** Normative
**Conformance cases:** OAGS-TC-001 to OAGS-TC-015 (see [Spec 05](05-substrate-interfaces-and-conformance.md))

## 1. Scope

This specification defines how a governed task moves through its life. It defines the durable
objects that hold authority, the state machines that move them, the integer budget rules, the
single-send dispatch rule, the unknown-outcome rule, and the separation between a credential
holder and a workspace.

It does not define the wire form of an approval (see [Spec 02](02-cryptographic-approval-binding.md)),
the evidence bundle (see [Spec 03](03-tamper-evident-evidence-bundle.md)), or the coordinator
protocol (see [Spec 04](04-external-coordinator-protocol.md)).

## 2. Terms

| Term | Meaning |
| --- | --- |
| Task | The durable unit of work and of accountability. |
| Run epoch | One start of a task. A task has one or more run epochs. |
| Grant | Scoped authority for a task. It names one policy version and one digest. |
| Policy | The rules that a grant and an action must satisfy. |
| Lease | The permission to run one run epoch. It has a not-after time. |
| Action | A typed effect that a task asks to perform. |
| Attempt | One try of an action. A retry is a new attempt. |
| Dispatch marker | The durable record that an attempt is about to leave the runtime. |
| Ledger | The integer budget record of one task: limits, reservations, and settled usage. |
| Broker | The host-side component that holds reusable credentials and performs typed actions. |
| Workspace | The isolated place where the agent runs. It holds no credentials. |

## 3. The Local Authority Rule

A runtime MUST make a single local check before each effect leaves the runtime. The check
MUST confirm all of these:

1. An active grant covers the action.
2. The policy version and digest match the grant.
3. The budget reservation succeeds.
4. The execution profile is compatible with the work.
5. The admission evidence is fresh for this run epoch.
6. The lease is valid for this run epoch.
7. The exact approval exists, when the binding requires one.

If any check fails, the runtime MUST NOT send the effect. An external coordinator MUST NOT
widen the result of this check.

```text
 proposed action
      |
      v
 +-----------------------------+      any check fails
 | local authority check (7)   |-------------------------> denied or paused
 +-----------------------------+
      | all pass
      v
 intent recorded (durable)
      |
      v
 dispatch marker committed (durable)   <- single send boundary
      |
      v
 effect leaves the runtime
```

## 4. Task Lifecycle

### 4.1 States

| State | Meaning |
| --- | --- |
| `created` | The task exists and is not ready. |
| `ready` | The task can start. |
| `running` | A run epoch is active. |
| `paused_approval` | The task waits for an exact approval. |
| `paused_dependency` | The task waits for a dependency or a lease condition. |
| `reconcile_needed` | An external outcome is unknown. Work is stopped. |
| `succeeded` | The task ended with success. Terminal. |
| `failed` | The task ended with failure. Terminal. |
| `cancelled` | The task ended by cancellation. Terminal. |

### 4.2 Transitions

| From | Event | To |
| --- | --- | --- |
| `created` | validated | `ready` |
| `ready` | start | `running` |
| `running` | approval required | `paused_approval` |
| `paused_approval` | approval stored | `running` |
| `running` | dependency lost | `paused_dependency` |
| `paused_dependency` | dependency restored | `running` |
| `running`, `paused_dependency` | outcome ambiguous | `reconcile_needed` |
| `reconcile_needed` | reconciled, cancellation pending | `cancelled` |
| `reconcile_needed` | reconciled, authority current | `running` |
| `reconcile_needed` | reconciled, authority not current | `paused_dependency` |
| `running` | succeeded | `succeeded` |
| `running` | failed | `failed` |
| `created`, `ready`, `paused_approval`, `paused_dependency`, `running` | cancel requested, no ambiguous action | `cancelled` |
| `running`, `paused_dependency` | cancel requested, ambiguous action open | same state |
| `reconcile_needed` | cancel requested | same state |

A runtime MUST refuse every other pair of state and event. A refused pair is `INPUT_AMBIGUOUS`.

## 5. Action Lifecycle

### 5.1 States

`proposed`, `approval_pending`, `ready`, `intent_recorded`, `dispatching`, `acknowledged`,
`reconcile_needed`, `known_no_effect`, `succeeded`, `failed`, `denied`, `cancelled`.

### 5.2 Transitions

```text
 proposed --policy_no_approval--> ready
 proposed --need_approval-------> approval_pending --approval_accepted--> ready
 ready --intent_committed-----> intent_recorded --marker_committed--> dispatching
 dispatching --acknowledged--> acknowledged --succeeded--> succeeded
                                            --failed-----> failed
 dispatching, acknowledged --outcome_unknown--> reconcile_needed
 reconcile_needed --reconciled(succeeded | failed | known_no_effect)--> that outcome
 known_no_effect --retry--> ready
 known_no_effect --retry_needs_approval--> approval_pending
```

The table has two more rules. A deny, a cancel, or a final check denial ends the attempt before
dispatch. A restore that finds an open attempt moves that attempt to `reconcile_needed`.

The state `dispatching` MUST be reachable only through `intent_recorded` and a committed dispatch
marker. A runtime MUST NOT enter `dispatching` from `ready` or `proposed`.

## 6. Grants

A grant MUST name the organization, the task, the policy identifier, the policy version, and the
policy digest. A grant MUST have a finite lifetime. The requested lifetime MUST be from 60 to
86400 seconds, inclusive. A revoked or expired grant MUST NOT cover a new effect.

A grant is versioned. A new version replaces the old one for new effects. Effects that already
passed the check keep their recorded version.

## 7. Leases and Run Epochs

A run epoch starts with a fresh admission and a lease. The lease has a not-after time. When the
lease expires or a drain is requested, the runtime MUST stop new dispatch in that epoch. A new
effect in a new epoch needs a new lease and a new admission.

## 8. Integer Budgets

Budgets are integers. A runtime MUST NOT use floating-point arithmetic for a budget value. Each
value MUST be a non-negative integer no larger than 9007199254740991.

### 8.1 Modes

| Mode | Rule |
| --- | --- |
| `hard_cap` | The provider MUST enforce the bound. If it cannot, the reservation is refused with `USAGE_BOUND_UNENFORCEABLE`. |
| `estimate` | The caller MUST opt in. Without opt-in, the reservation is refused with `BUDGET_UNAVAILABLE`. |

### 8.2 Reservation and Settlement

For each unit in a reservation:

1. The unit MUST have a limit. Otherwise the reservation is refused with `PRICE_UNKNOWN`.
2. The amount MUST NOT exceed `limit - reserved - settled`. Otherwise the reservation is refused with `BUDGET_UNAVAILABLE`.

A refused reservation MUST NOT change the ledger. A successful reservation adds the amount to
`reserved`. Settlement with a known amount moves the reserved amount to `settled`. Settlement
with an unknown amount MUST keep the reservation in place.

The invariant `reserved + settled <= limit` MUST hold for every unit after every change.

## 9. Single-Send Dispatch

Each attempt that can leave the runtime MUST follow this order:

1. Commit an intent row. The row is durable before any effect.
2. Commit a dispatch marker row. The marker follows the intent in sequence order.
3. Send the effect.

An attempt MUST have at most one intent row and at most one dispatch marker row. A second marker
for one attempt is refused. A marker without an earlier intent is refused. After a crash, a
runtime MUST NOT send again an attempt whose marker exists. It MUST reconcile that attempt first.

## 10. Unknown Means Stop

When an external outcome is unknown, the runtime MUST:

1. Move the attempt to `reconcile_needed`.
2. Stop retries, compensation, and every dependent action.
3. Resume only after an authoritative query of the target or a named reconciler settles the state.

A runtime MUST NOT report an unknown outcome as success. A runtime MUST NOT retry an unknown
outcome until it is reconciled.

## 11. Credential-Less Workspace

Reusable credentials MUST stay with the broker on the host. A workspace MUST NOT receive
credential material. The workspace requests a typed action through the broker. The broker checks
the action against the local authority rule before it performs the effect.

A workspace specification MUST NOT contain a member whose name holds a credential, a secret, a
token, a password, or an API key. A runtime MUST refuse such a specification with
`INPUT_AMBIGUOUS`.

## 12. Stable Reason Codes

Reason codes are fixed text values. A runtime MUST return them unchanged. This table lists the
codes that this specification uses.

| Code | Used when |
| --- | --- |
| `INPUT_AMBIGUOUS` | An input has more than one reading, or breaks its exact form. |
| `UNKNOWN_SECURITY_FIELD` | A security record has a member that the schema does not list. |
| `BUDGET_UNAVAILABLE` | The amount is above the available budget, or an estimate is not opted in. |
| `PRICE_UNKNOWN` | A reserved unit has no limit. |
| `USAGE_BOUND_UNENFORCEABLE` | A hard cap cannot be enforced by the provider. |
| `GRANT_MISSING`, `GRANT_EXPIRED`, `GRANT_REVOKED` | A grant does not cover the effect. |
| `POLICY_CHANGED` | The policy version or digest differs from the grant. |
| `PROFILE_INCOMPATIBLE` | The execution profile does not fit the work. |
| `PROFILE_EVIDENCE_STALE` | Admission evidence is older than its freshness rule. |
| `EXECUTION_LEASE_EXPIRED` | The lease for the run epoch has ended. |
| `OUTCOME_UNKNOWN` | An external outcome is not known. |
| `RECONCILIATION_REQUIRED` | Work waits for reconciliation. |

## 13. Conformance

The cases OAGS-TC-001 to OAGS-TC-015 test the rules in this specification. Case OAGS-TC-006
tests the task schema. Case OAGS-TC-014 tests admission freshness. Case OAGS-TC-015 tests the
credential-less workspace rule.
