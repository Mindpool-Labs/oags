#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates conformance/vectors/oags-v1-vectors.json.

Run from any directory:

    python3 conformance/tools/generate_vectors.py

The output is deterministic. It uses fixed test keys and no clock. The golden approval bindings
come from conformance/vectors/golden/ and the signed bundle comes from conformance/vectors/bundles/.
A unit test checks that the committed vector file equals this output.

The test keys below are public test values. They protect nothing and must never be used outside
the conformance suite.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from conformance import oags_conformance as oc  # noqa: E402

OUT = ROOT / "conformance" / "vectors" / "oags-v1-vectors.json"
GOLDEN = ROOT / "conformance" / "vectors" / "golden" / "approval-binding-v1.json"

ORIGIN = "https://approvals.example"
RP_ID = "approvals.example"
BUNDLE_TRUST_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
BUNDLE_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
OTHER_SEED = bytes([0x42]) * 32
ASSERTION_SEED = bytes([0x11]) * 32
COORDINATOR_SEED = bytes([0x22]) * 32
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_SCALAR = int.from_bytes(hashlib.sha256(b"oags-test-es256-key").digest(), "big") % P256_ORDER

vectors: List[Dict[str, Any]] = []


def add(tc: Any, kind: str, expect: str, name: str, reason: Optional[str] = None, **fields: Any) -> None:
    identifier = f"OAGS-V-{len(vectors) + 1:03d}"
    row: Dict[str, Any] = {
        "id": identifier,
        "name": name,
        "tc": [tc] if isinstance(tc, str) else list(tc),
        "kind": kind,
        "expect": expect,
    }
    if reason is not None:
        row["expect_reason"] = reason
    if "def_name" in fields:
        fields["def"] = fields.pop("def_name")
    row.update(fields)
    vectors.append(row)


def es256_public_point() -> bytes:
    point = oc._p256_mul(P256_SCALAR, oc._P256_G)
    assert point is not None
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def der_integer(value: int) -> bytes:
    body = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + bytes([len(body)]) + body


def es256_sign(message: bytes) -> bytes:
    digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
    k = int.from_bytes(hashlib.sha256(b"oags-test-k" + message).digest(), "big") % P256_ORDER
    point = oc._p256_mul(k, oc._P256_G)
    assert point is not None
    r = point[0] % P256_ORDER
    s = pow(k, -1, P256_ORDER) * (digest + r * P256_SCALAR) % P256_ORDER
    body = der_integer(r) + der_integer(s)
    return b"\x30" + bytes([len(body)]) + body


def assertion(
    algorithm: str,
    statement: Dict[str, Any],
    origin: str = ORIGIN,
    challenge: Optional[str] = None,
    rp_id: str = RP_ID,
    flags: int = 0x05,
    counter: int = 5,
    cross_origin: Any = False,
    tamper_signature: bool = False,
) -> Dict[str, Any]:
    expected_challenge = oc.statement_challenge(statement)
    client_text = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": challenge or expected_challenge,
            "origin": origin,
            "crossOrigin": cross_origin,
        },
        separators=(",", ":"),
    )
    authenticator = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + counter.to_bytes(4, "big")
    signed = authenticator + hashlib.sha256(client_text.encode("utf-8")).digest()
    if algorithm == "ed25519":
        public = oc.ed25519_public_key(ASSERTION_SEED)
        signature = oc.ed25519_sign(ASSERTION_SEED, signed)
    else:
        public = es256_public_point()
        signature = es256_sign(signed)
    if tamper_signature:
        signature = signature[:-1] + bytes([signature[-1] ^ 0x01])
    return {
        "algorithm": algorithm,
        "public_key_hex": public.hex(),
        "expectation": {"rp_id": RP_ID, "origin": ORIGIN, "challenge": expected_challenge},
        "client_data_json": client_text,
        "authenticator_data_hex": authenticator.hex(),
        "signature_hex": signature.hex(),
        "prior_sign_count": 4,
        "expect_counter": counter,
    }


def coordinator_parts(body: bytes, path: str = "/v1/coordination/approval-requests", method: str = "POST") -> Dict[str, Any]:
    return {
        "method": method,
        "authority": "Coordinator.Example",
        "path": path,
        "query": None,
        "body_hex": body.hex(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the OAGS v1 golden vectors.")
    parser.add_argument("--output", type=Path, default=OUT, help="write the vector file to this path")
    args = parser.parse_args(argv)
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"]
    by_name = {case["name"]: case for case in golden}
    required = copy.deepcopy(by_name["required"]["value"])
    required_digest = by_name["required"]["digest"]
    not_required = copy.deepcopy(by_name["not_required"]["value"])
    not_required_digest = by_name["not_required"]["digest"]

    # TC-001: canonical key order and TC-002: canonical forms.
    add("OAGS-TC-001", "jcs", "pass", "keys sort by UTF-16 code units, not by code point",
        input={"דּ": 1, "\U00010000": 2}, canonical='{"\U00010000":2,"דּ":1}')
    add("OAGS-TC-001", "jcs", "pass", "keys sort as text, not as numbers",
        input={"b": 1, "10": 2, "2": 3, "a": 4}, canonical='{"10":2,"2":3,"a":4,"b":1}')
    add("OAGS-TC-002", "jcs", "pass", "strings escape only the required characters",
        input={"s": 'a"b\\c\n\u0001/é'}, canonical='{"s":"a\\"b\\\\c\\n\\u0001/é"}')
    add("OAGS-TC-002", "jcs", "pass", "numbers use the ECMAScript form",
        input={"a": 1.5, "b": 1e21, "c": 0.000001, "d": 1e-7},
        canonical='{"a":1.5,"b":1e+21,"c":0.000001,"d":1e-7}')
    add("OAGS-TC-002", "jcs", "pass", "integer at the exact binary64 bound is accepted",
        input={"n": 9007199254740991}, canonical='{"n":9007199254740991}')

    # TC-003: exact integer bound.
    add("OAGS-TC-003", "jcs", "fail", "integer above the exact binary64 bound is refused",
        reason="INPUT_AMBIGUOUS", input={"n": 9007199254740992})

    # TC-004: strict reading.
    add("OAGS-TC-004", "strict_json", "fail", "duplicate member is refused",
        reason="INPUT_AMBIGUOUS", text='{"a":1,"a":2}')
    add("OAGS-TC-004", "strict_json", "fail", "non-JSON constant is refused",
        reason="INPUT_AMBIGUOUS", text='{"a":NaN}')
    add("OAGS-TC-004", "strict_json", "pass", "canonical bytes are accepted",
        text='{"a":1,"b":[true,null]}')

    # TC-005: unknown members in a security record.
    extra = copy.deepcopy(required)
    extra["approver_note"] = "not part of the binding"
    add("OAGS-TC-005", "schema", "fail", "unknown member in an approval binding is refused",
        reason="UNKNOWN_SECURITY_FIELD", schema="approval-binding", instance=extra)

    # TC-006: task lifecycle accepts listed transitions; task schema.
    add("OAGS-TC-006", "task_sequence", "pass", "listed transitions reach success",
        start="created",
        events=[{"type": "validated"}, {"type": "start"}, {"type": "approval_required"},
                {"type": "approval_stored"}, {"type": "succeeded"}],
        final="succeeded")
    add("OAGS-TC-006", "task_sequence", "pass", "a dependency pause resumes and then fails",
        start="running",
        events=[{"type": "dependency_lost"}, {"type": "dependency_restored"}, {"type": "failed"}],
        final="failed")
    task_sample = {
        "schema_version": "1",
        "task_id": "task_22222222222222222222222222222222",
        "org_id": "org_11111111111111111111111111111111",
        "state": "running",
        "run_epoch": 3,
        "grant": {"grant_id": "grant_66666666666666666666666666666666", "version": 4,
                  "digest": "sha-256:" + "3" * 64, "expires_at": "2026-09-16T13:00:00.000+00:00"},
        "budget": {"mode": "hard_cap", "limits": {"operations": 100}, "reserved": {"operations": 10},
                   "settled": {"operations": 0}},
        "attempts": [{"attempt_id": "att_77777777777777777777777777777777",
                      "action_id": "act_44444444444444444444444444444444",
                      "state": "dispatching", "dispatch_marker_seq": 12}],
    }
    add("OAGS-TC-006", "schema", "pass", "task authority snapshot matches its schema",
        schema="task-authority", instance=task_sample)

    # TC-007: unlisted transitions and unknown states.
    add("OAGS-TC-007", "task_sequence", "fail", "success from a ready task is refused",
        reason="INPUT_AMBIGUOUS", start="ready", events=[{"type": "succeeded"}], final="succeeded")
    add("OAGS-TC-007", "task_sequence", "fail", "a cancelled task cannot restart",
        reason="INPUT_AMBIGUOUS", start="running",
        events=[{"type": "cancel_requested", "has_ambiguous_action": False}, {"type": "start"}],
        final="running")
    bad_state = copy.deepcopy(task_sample)
    bad_state["state"] = "paused"
    add("OAGS-TC-007", "schema", "fail", "unknown task state is refused",
        reason="INPUT_AMBIGUOUS", schema="task-authority", instance=bad_state)

    # TC-008: unknown outcome stops work.
    add("OAGS-TC-008", "task_sequence", "pass", "an unknown outcome pauses and resumes after reconciliation",
        start="running",
        events=[{"type": "outcome_ambiguous"},
                {"type": "reconciled", "cancellation_pending": False, "authority_current": True},
                {"type": "succeeded"}],
        final="succeeded")
    add("OAGS-TC-008", "task_sequence", "pass", "reconciliation with a pending cancel ends the task as cancelled",
        start="running",
        events=[{"type": "outcome_ambiguous"},
                {"type": "reconciled", "cancellation_pending": True, "authority_current": False}],
        final="cancelled")
    add("OAGS-TC-008", "task_sequence", "fail", "an unknown outcome cannot be reported as success",
        reason="INPUT_AMBIGUOUS", start="running",
        events=[{"type": "outcome_ambiguous"}, {"type": "succeeded"}], final="succeeded")
    add("OAGS-TC-008", "action_sequence", "pass", "an unknown dispatch is settled by reconciliation",
        start="dispatching",
        events=[{"type": "outcome_unknown"}, {"type": "reconciled", "outcome": "succeeded"}],
        final="succeeded")
    add("OAGS-TC-008", "action_sequence", "fail", "an unknown dispatch cannot be retried before reconciliation",
        reason="INPUT_AMBIGUOUS", start="dispatching",
        events=[{"type": "outcome_unknown"}, {"type": "retry"}], final="ready")

    # TC-009: action lifecycle reaches dispatch only through the intent and the marker.
    add("OAGS-TC-009", "action_sequence", "pass", "dispatch follows intent, marker, and acknowledgement",
        start="proposed",
        events=[{"type": "policy_no_approval"}, {"type": "intent_committed"}, {"type": "marker_committed"},
                {"type": "acknowledged"}, {"type": "succeeded"}],
        final="succeeded")
    add("OAGS-TC-009", "action_sequence", "fail", "a ready action cannot be marked as dispatching",
        reason="INPUT_AMBIGUOUS", start="ready", events=[{"type": "marker_committed"}], final="dispatching")
    add("OAGS-TC-009", "action_sequence", "fail", "a proposed action cannot skip the intent",
        reason="INPUT_AMBIGUOUS", start="proposed", events=[{"type": "marker_committed"}], final="dispatching")

    # TC-010: single send.
    intent_marker = [{"row": "intent", "attempt_id": "att_A", "seq": 5},
                     {"row": "marker", "attempt_id": "att_A", "seq": 6}]
    add("OAGS-TC-010", "dispatch_markers", "pass", "one intent and one marker for one attempt",
        rows=intent_marker)
    add("OAGS-TC-010", "dispatch_markers", "fail", "a second dispatch marker for one attempt is refused",
        reason="INPUT_AMBIGUOUS", rows=intent_marker + [{"row": "marker", "attempt_id": "att_A", "seq": 7}])
    add("OAGS-TC-010", "dispatch_markers", "fail", "a marker without an earlier intent is refused",
        reason="INPUT_AMBIGUOUS", rows=[{"row": "marker", "attempt_id": "att_B", "seq": 3}])

    # TC-011 to TC-013: integer budgets.
    add("OAGS-TC-011", "budget_reserve", "pass", "a hard cap reservation within the available amount",
        ledger={"limits": {"operations": 100}, "reserved": {}, "settled": {}},
        request={"mode": "hard_cap", "values": {"operations": 40}, "enforceable_bound": True, "estimate_opted_in": False},
        expect_reserved={"operations": 40})
    add("OAGS-TC-011", "budget_reserve", "pass", "an opted-in estimate reservation",
        ledger={"limits": {"operations": 100}, "reserved": {"operations": 40}, "settled": {"operations": 10}},
        request={"mode": "estimate", "values": {"operations": 20}, "enforceable_bound": False, "estimate_opted_in": True},
        expect_reserved={"operations": 60})
    add("OAGS-TC-012", "budget_reserve", "fail", "a reservation above the available amount is refused",
        reason="BUDGET_UNAVAILABLE",
        ledger={"limits": {"operations": 100}, "reserved": {"operations": 70}, "settled": {}},
        request={"mode": "hard_cap", "values": {"operations": 40}, "enforceable_bound": True, "estimate_opted_in": False})
    add("OAGS-TC-012", "budget_reserve", "fail", "a unit without a limit is refused",
        reason="PRICE_UNKNOWN",
        ledger={"limits": {"operations": 100}, "reserved": {}, "settled": {}},
        request={"mode": "hard_cap", "values": {"tokens": 1}, "enforceable_bound": True, "estimate_opted_in": False})
    add("OAGS-TC-013", "budget_reserve", "fail", "a hard cap the provider cannot enforce is refused",
        reason="USAGE_BOUND_UNENFORCEABLE",
        ledger={"limits": {"operations": 100}, "reserved": {}, "settled": {}},
        request={"mode": "hard_cap", "values": {"operations": 1}, "enforceable_bound": False, "estimate_opted_in": False})
    add("OAGS-TC-013", "budget_reserve", "fail", "an estimate that is not opted in is refused",
        reason="BUDGET_UNAVAILABLE",
        ledger={"limits": {"operations": 100}, "reserved": {}, "settled": {}},
        request={"mode": "estimate", "values": {"operations": 1}, "enforceable_bound": False, "estimate_opted_in": False})

    # TC-014: substrate admission freshness.
    observation = {
        "evidence_type": "runtime-identity",
        "source": "verifier-1",
        "subject": "host:example-1",
        "observed_at": "2026-09-16T12:00:00.000+00:00",
        "valid_from": "2026-09-16T11:55:00.000+00:00",
        "valid_until": "2026-09-16T12:10:00.000+00:00",
        "value": None,
        "digest": None,
        "verifier_result": "pass",
        "evidence_ref": "evidence:runtime-1",
        "assurance_origin": "verified_measurement",
    }
    requirement = {"evidence_type": "runtime-identity", "max_age_seconds": 300,
                   "allowed_origins": ["verified_measurement"]}
    evidence = {"observations": [observation]}
    add("OAGS-TC-014", "admission", "pass", "a fresh passing observation admits the instance",
        evidence=evidence, requirements=[requirement], at="2026-09-16T12:02:00.000+00:00")
    add("OAGS-TC-014", "admission", "fail", "a stale observation is refused",
        reason="PROFILE_EVIDENCE_STALE", evidence=evidence, requirements=[requirement],
        at="2026-09-16T12:09:00.000+00:00")
    add("OAGS-TC-014", "admission", "fail", "a missing requirement is refused",
        reason="PROFILE_INCOMPATIBLE", evidence=evidence,
        requirements=[{"evidence_type": "host-attestation", "max_age_seconds": 300,
                       "allowed_origins": ["verified_measurement"]}],
        at="2026-09-16T12:02:00.000+00:00")
    add("OAGS-TC-014", "admission", "fail", "an origin the requirement does not allow is refused",
        reason="PROFILE_INCOMPATIBLE", evidence=evidence,
        requirements=[{"evidence_type": "runtime-identity", "max_age_seconds": 300,
                       "allowed_origins": ["trusted_operator_report"]}],
        at="2026-09-16T12:02:00.000+00:00")
    admission_sample = {
        "schema_version": "1",
        "admission_id": "adm_55555555555555555555555555555555",
        "org_id": "org_11111111111111111111111111111111",
        "task_id": "task_22222222222222222222222222222222",
        "run_epoch": 3,
        "execution_profile_ref": {"id": "prof_33333333333333333333333333333333", "version": "2.4.1",
                                  "digest": "sha-256:" + "1" * 64},
        "execution_profile_acceptance_ref": "acc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@7#" + "a" * 64,
        "task_requirements_digest": "sha-256:" + "2" * 64,
        "host_subject": "host:example-1",
        "workspace_subject": "workspace:example-1",
        "boot_generation": 1,
        "configuration_generation": 1,
        "lifecycle_generation": 1,
        "lifecycle_status_ref": "lifecycle:status-1",
        "trusted_time_ref": "time:source-1",
        "runtime_identity": {"id": "runtime-x", "version": "1.0.0", "digest": "sha-256:" + "4" * 64},
        "model_identity": None,
        "adapter_identities": [{"id": "adapter-merge", "version": "1.3.0", "digest": "sha-256:" + "6" * 64}],
        "observations": [observation],
        "admitted_at": "2026-09-16T12:00:00.000+00:00",
        "valid_until": "2026-09-16T12:10:00.000+00:00",
        "admission_result": "admitted",
        "reason_code": "ADMITTED",
    }
    add("OAGS-TC-014", "schema", "pass", "admission evidence matches its schema",
        schema="substrate-admission", instance=admission_sample)
    maybe = copy.deepcopy(admission_sample)
    maybe["admission_result"] = "maybe"
    add("OAGS-TC-014", "schema", "fail", "an admission result outside the enumeration is refused",
        reason="INPUT_AMBIGUOUS", schema="substrate-admission", instance=maybe)

    # TC-015: broker separation.
    add("OAGS-TC-015", "workspace_spec", "pass", "a workspace spec names a broker route and no credential",
        spec={"workspace_id": "ws_1", "image": "sandbox-image-1", "broker_route": "broker://push_branch",
              "allowed_paths": ["/work"]})
    add("OAGS-TC-015", "workspace_spec", "fail", "a workspace spec that carries an API key is refused",
        reason="INPUT_AMBIGUOUS",
        spec={"workspace_id": "ws_1", "env": {"API_KEY": "not-a-real-value"}})
    add("OAGS-TC-015", "workspace_spec", "fail", "a workspace spec that carries a token is refused",
        reason="INPUT_AMBIGUOUS", spec={"workspace_id": "ws_1", "access_token_ref": "vault:item-1"})

    # TC-016: golden approval bindings.
    for name, case in by_name.items():
        add("OAGS-TC-016", "approval_binding", "pass", f"golden binding digest: {name}",
            binding=case["value"], binding_digest=case["digest"])

    # TC-017: a changed field changes the digest.
    changed_target = copy.deepcopy(required)
    changed_target["action"]["normalized_target"] = "repository/example/change/99"
    add("OAGS-TC-017", "approval_binding", "fail", "a changed target does not match the approved digest",
        reason="APPROVAL_DIGEST_MISMATCH", binding=changed_target, binding_digest=required_digest)
    changed_budget = copy.deepcopy(required)
    changed_budget["budget"]["values"][0]["amount"] = 101
    add("OAGS-TC-017", "approval_binding", "fail", "a changed budget does not match the approved digest",
        reason="APPROVAL_DIGEST_MISMATCH", binding=changed_budget, binding_digest=required_digest)

    # TC-018: a policy rule must name the bound policy.
    other_policy = copy.deepcopy(not_required)
    other_policy["approval"]["policy_rule_ref"] = "pol_88888888888888888888888888888888@8#trusted-merge"
    add("OAGS-TC-018", "approval_binding", "fail", "a rule of another policy is refused",
        reason="INPUT_AMBIGUOUS", binding=other_policy, binding_digest=not_required_digest)
    empty_rule = copy.deepcopy(not_required)
    empty_rule["approval"]["policy_rule_ref"] = "pol_77777777777777777777777777777777@8#"
    add("OAGS-TC-018", "approval_binding", "fail", "a rule with no name is refused",
        reason="INPUT_AMBIGUOUS", binding=empty_rule, binding_digest=not_required_digest)

    # TC-019 and TC-020: approval use.
    add("OAGS-TC-019", "approval_use", "pass", "an approval inside its window and with the bound digest",
        binding=required, use={"now": "2026-09-16T12:30:00.000+00:00", "presented_digest": required_digest,
                               "consumed_nonces": []})
    add("OAGS-TC-019", "approval_use", "fail", "an approval at its expiry is refused",
        reason="APPROVAL_EXPIRED", binding=required,
        use={"now": "2026-09-16T13:00:00.000+00:00", "presented_digest": required_digest, "consumed_nonces": []})
    add("OAGS-TC-019", "approval_use", "fail", "an approval presented with another digest is refused",
        reason="APPROVAL_DIGEST_MISMATCH", binding=required,
        use={"now": "2026-09-16T12:30:00.000+00:00", "presented_digest": "sha-256:" + "0" * 64,
             "consumed_nonces": []})
    add("OAGS-TC-020", "approval_use", "fail", "a nonce that was already used is refused",
        reason="APPROVAL_CONSUMED", binding=required,
        use={"now": "2026-09-16T12:30:00.000+00:00", "presented_digest": required_digest,
             "consumed_nonces": ["nonce|approval:7"]})

    # TC-021: display-safe text.
    add("OAGS-TC-021", "display", "pass", "control and format characters are escaped in the shown text",
        value="merge\n‮good/main\u0007", expect_display="merge\\u000a\\u202egood/main\\u0007")

    # TC-022 to TC-025: WebAuthn assertions and credential acceptance.
    statement = {"statement_kind": "ApprovalStatementV1", "tenant_id": "org-1", "unit_id": "unit-1",
                 "approval_id": "apr_88888888888888888888888888888888", "decision": "approve",
                 "expected_core_digest": required_digest}
    add("OAGS-TC-022", "webauthn", "pass", "a user-verified Ed25519 assertion is accepted, and its counter returned",
        **assertion("ed25519", statement))
    add("OAGS-TC-022", "webauthn", "pass", "a user-verified ES256 assertion is accepted, and its counter returned",
        **assertion("es256", statement))
    add("OAGS-TC-023", "webauthn", "fail", "an assertion for another origin is refused",
        reason="STATEMENT_INVALID", **assertion("ed25519", statement, origin="https://evil.example.invalid"))
    add("OAGS-TC-023", "webauthn", "fail", "an assertion for another challenge is refused",
        reason="STATEMENT_INVALID", **assertion("ed25519", statement, challenge="AAAA"))
    add("OAGS-TC-023", "webauthn", "fail", "a cross-origin assertion is refused",
        reason="STATEMENT_INVALID", **assertion("es256", statement, cross_origin=True))
    add("OAGS-TC-023", "webauthn", "fail", "an assertion for another relying party is refused",
        reason="STATEMENT_INVALID", **assertion("ed25519", statement, rp_id="other.example.invalid"))
    add("OAGS-TC-023", "webauthn", "fail", "an assertion with a bad signature is refused",
        reason="STATEMENT_INVALID", **assertion("ed25519", statement, tamper_signature=True))
    add("OAGS-TC-024", "webauthn", "fail", "a sign counter that does not rise is refused",
        reason="STATEMENT_INVALID", **assertion("ed25519", statement, counter=4))
    add("OAGS-TC-024", "webauthn", "fail", "an assertion without user verification is refused",
        reason="STATEMENT_INVALID", **assertion("ed25519", statement, flags=0x01))
    add("OAGS-TC-024", "webauthn", "fail", "an assertion without user presence is refused",
        reason="STATEMENT_INVALID", **assertion("es256", statement, flags=0x04))
    add("OAGS-TC-025", "self_acceptance", "pass", "a different subject accepts the credential",
        person_subject="person:alice", accepted_by_subject="person:approver")
    add("OAGS-TC-025", "self_acceptance", "fail", "a person cannot accept their own credential",
        reason="CREDENTIAL_UNACCEPTED", person_subject="person:alice", accepted_by_subject="person:alice")

    # TC-026 to TC-029: evidence bundles.
    base = "bundles/signed-dispatch"
    good_axes = {"schema": "valid", "chain": "valid", "signature": "valid", "key_trust": "valid"}
    add("OAGS-TC-026", "evidence_bundle", "pass", "a signed bundle verifies offline with every axis valid",
        base=base, tamper=[], trust={"audit-key-1": BUNDLE_TRUST_HEX}, expect_exit_status=0, expect_axes=good_axes)
    add("OAGS-TC-027", "evidence_bundle", "fail", "a changed record byte is refused",
        base=base,
        tamper=[{"op": "replace", "path": "records/actions/000001.json",
                 "find": '"adapter_version":"', "replace": '"adapter_version":"x'}],
        trust={"audit-key-1": BUNDLE_TRUST_HEX}, expect_exit_status=2, expect_axes={"schema": "invalid"})
    add("OAGS-TC-027", "evidence_bundle", "fail", "a redacted approval nonce replaced with clear text is refused",
        base=base,
        tamper=[{"op": "replace_all", "path": "records/approvals/000001.json",
                 "find": '"nonce":"redacted:', "replace": '"nonce":"clear:'}],
        trust={"audit-key-1": BUNDLE_TRUST_HEX}, expect_exit_status=2, expect_axes={"schema": "invalid"})
    add("OAGS-TC-028", "evidence_bundle", "fail", "a record change with a recomputed manifest fails the chain and the signature",
        base=base,
        tamper=[{"op": "replace", "path": "records/actions/000001.json",
                 "find": '"adapter_version":"', "replace": '"adapter_version":"x'}, {"op": "reseal"}],
        trust={"audit-key-1": BUNDLE_TRUST_HEX}, expect_exit_status=2,
        expect_axes={"chain": "invalid", "signature": "invalid"})
    add("OAGS-TC-029", "evidence_bundle", "fail", "a removed chain row is refused",
        base=base, tamper=[{"op": "remove_row", "index": 10}],
        trust={"audit-key-1": BUNDLE_TRUST_HEX}, expect_exit_status=2, expect_axes={"chain": "invalid"})
    add("OAGS-TC-029", "evidence_bundle", "fail", "a signature whose key is not trusted is unknown, not valid",
        base=base, tamper=[], trust={}, expect_exit_status=3,
        expect_axes={"key_trust": "unknown", "signature": "unknown"})
    add("OAGS-TC-029", "evidence_bundle", "fail", "a signature from a different key is invalid",
        base=base, tamper=[],
        trust={"audit-key-1": oc.ed25519_public_key(OTHER_SEED).hex()}, expect_exit_status=2,
        expect_axes={"signature": "invalid"})

    # TC-030: RFC 9421 coordinator requests.
    body = b'{"approval_id":"apr_1","unit_id":"unit-1","core_digest":"sha-256:x"}'
    parts = coordinator_parts(body)
    fields = oc.rfc9421_sign(COORDINATOR_SEED, parts, "kid-1", 1700000000, 1700000060, "abcdefghijklmnop")
    coordinator_public = oc.ed25519_public_key(COORDINATOR_SEED).hex()
    add("OAGS-TC-030", "rfc9421", "pass", "a signed coordinator request verifies inside its window",
        public_key_hex=coordinator_public, parts=parts, fields=fields, now=1700000030, expect_keyid="kid-1")
    add("OAGS-TC-030", "rfc9421", "fail", "a changed body is refused",
        reason="COORDINATOR_AUTH_REJECTED", public_key_hex=coordinator_public,
        parts=coordinator_parts(b'{"approval_id":"apr_2"}'), fields=fields, now=1700000030, expect_keyid="kid-1")
    add("OAGS-TC-030", "rfc9421", "fail", "a changed path is refused",
        reason="COORDINATOR_AUTH_REJECTED", public_key_hex=coordinator_public,
        parts=coordinator_parts(body, path="/v1/coordination/grant-requests"), fields=fields, now=1700000030,
        expect_keyid="kid-1")
    add("OAGS-TC-030", "rfc9421", "fail", "a request outside its window is refused",
        reason="COORDINATOR_AUTH_REJECTED", public_key_hex=coordinator_public, parts=parts, fields=fields,
        now=1700000060, expect_keyid="kid-1")
    retagged = dict(fields, signature_input=fields["signature_input"].replace("task-runtime-coordinator-v1", "other-tag"))
    add("OAGS-TC-030", "rfc9421", "fail", "a foreign tag is refused",
        reason="COORDINATOR_AUTH_REJECTED", public_key_hex=coordinator_public, parts=parts, fields=retagged,
        now=1700000030, expect_keyid="kid-1")
    longer = oc.rfc9421_sign(COORDINATOR_SEED, parts, "kid-1", 1700000000, 1700000060, "abcdefghijklmnop")
    longer["signature_input"] = longer["signature_input"].replace("expires=1700000060", "expires=1700000061")
    add("OAGS-TC-030", "rfc9421", "fail", "a window longer than 60 seconds is refused",
        reason="COORDINATOR_AUTH_REJECTED", public_key_hex=coordinator_public, parts=parts, fields=longer,
        now=1700000030, expect_keyid="kid-1")
    add("OAGS-TC-030", "rfc9421", "fail", "a request signed by another key is refused",
        reason="COORDINATOR_AUTH_REJECTED", public_key_hex=oc.ed25519_public_key(OTHER_SEED).hex(),
        parts=parts, fields=fields, now=1700000030, expect_keyid="kid-1")
    add("OAGS-TC-030", "rfc9421", "fail", "a lowercase method is refused, not rewritten",
        reason="INPUT_AMBIGUOUS", public_key_hex=coordinator_public,
        parts=coordinator_parts(body, method="post"), fields=fields, now=1700000030, expect_keyid="kid-1")

    # TC-031: coordinator envelopes, preflight decisions, and protocol forms.
    allow = {"decision": "allow", "retryable": False, "reason_code": "AUTHORITY_CURRENT", "valid_until": 1700000600}
    add("OAGS-TC-031", "coordinator_envelope", "pass", "an allow decision in a success envelope is accepted",
        status=200, body={"ok": True, "data": allow, "meta": {}}, authority_check=True)
    add("OAGS-TC-031", "coordinator_envelope", "fail", "a deny decision stops the work it guards",
        reason="COORDINATOR_DENIED", status=200,
        body={"ok": True, "data": dict(allow, decision="deny", reason_code="GRANT_REVOKED"), "meta": {}},
        authority_check=True)
    add("OAGS-TC-031", "coordinator_envelope", "fail", "an explicit refusal is reported as a refusal",
        reason="COORDINATOR_REFUSED", status=400,
        body={"ok": False, "error": {"code": "TENANT_CLOSED", "retryable": False}, "meta": {}})
    add("OAGS-TC-031", "coordinator_envelope", "fail", "a retryable error pauses and never cancels",
        reason="COORDINATOR_UNAVAILABLE", status=503,
        body={"ok": False, "error": {"code": "RATE_LIMITED", "retryable": True, "retry_after_seconds": 5}, "meta": {}})
    add("OAGS-TC-031", "coordinator_envelope", "fail", "an unknown error code pauses and never cancels",
        reason="COORDINATOR_UNAVAILABLE", status=400,
        body={"ok": False, "error": {"code": "SOMETHING_NEW", "retryable": False}, "meta": {}})
    add("OAGS-TC-031", "coordinator_envelope", "fail", "a rejected signature is an authentication failure",
        reason="COORDINATOR_AUTH_REJECTED", status=401,
        body={"ok": False, "error": {"code": "SIGNATURE_INVALID", "retryable": False}, "meta": {}})
    add("OAGS-TC-031", "coordinator_envelope", "fail", "a success envelope without data is unavailable",
        reason="COORDINATOR_UNAVAILABLE", status=200, body={"ok": True, "meta": {}})
    envelope_ok = {"ok": True, "data": allow, "meta": {}}
    add("OAGS-TC-031", "schema", "pass", "a success envelope matches the coordinator protocol schema",
        schema="coordinator-protocol", instance=envelope_ok)
    projection_ok = {"schema_version": 1, "events": [{
        "event_id": "evt_1", "unit_id": "unit-1", "event_type": "task.started", "summary": "started",
        "recorded_at": 1700000000, "metadata": {"count": 2, "label": "x", "flag": True, "none": None}}]}
    add("OAGS-TC-031", "schema", "pass", "a projection batch with scalar metadata matches its definition",
        schema="coordinator-protocol", def_name="projectionBatch", instance=projection_ok)
    nested = copy.deepcopy(projection_ok)
    nested["events"][0]["metadata"] = {"nested": {"x": 1}}
    add("OAGS-TC-031", "schema", "fail", "nested projection metadata is refused",
        reason="INPUT_AMBIGUOUS", schema="coordinator-protocol", def_name="projectionBatch", instance=nested)
    add("OAGS-TC-031", "schema", "fail", "a grant request below the minimum lifetime is refused",
        reason="INPUT_AMBIGUOUS", schema="coordinator-protocol", def_name="grantRequest",
        instance={"grant_request_id": "gr_1", "unit_id": "unit-1", "scope_summary": "read only",
                  "requested_ttl_seconds": 30, "idempotency_key": "idem-1"})

    document = {
        "format": "oags-vectors-v1",
        "oags_version": "1.0.0-draft",
        "generator": "conformance/tools/generate_vectors.py",
        "vectors": vectors,
    }
    args.output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(vectors)} vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
