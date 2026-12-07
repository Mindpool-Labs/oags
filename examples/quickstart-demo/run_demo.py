#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""OAGS quickstart: one governed approval, one evidence bundle, and one conformance report.

The demo runs offline. It uses the Python 3 standard library only, opens no socket, and writes
no file. It shows four things:

  1. An approval binding has a digest, and the approver signs a statement that names that digest.
  2. The approval is checked at its use: the digest, the window, and the nonce.
  3. A signed evidence bundle verifies with no service and no network.
  4. The conformance suite reports every OAGS v1 test case as passing.

Run it from any directory:

    python3 examples/quickstart-demo/run_demo.py

Exit status: 0 when every check passes, 1 when a check fails.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Callable, List, Tuple

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from conformance import oags_conformance as oc  # noqa: E402

GOLDEN = REPO / "conformance" / "vectors" / "golden" / "approval-binding-v1.json"
BUNDLE = REPO / "conformance" / "vectors" / "bundles" / "signed-dispatch"
TRUST = REPO / "conformance" / "vectors" / "bundles" / "trust-keys.toml"
ORIGIN = "https://approvals.example"
RP_ID = "approvals.example"
DEMO_CREDENTIAL_SEED = bytes([0x33]) * 32  # a public demonstration key, not a secret

Result = Tuple[str, bool, str]


def approver_assertion(statement: dict) -> dict:
    """Plays the approver's authenticator: signs the WebAuthn get ceremony for the statement."""
    challenge = oc.statement_challenge(statement)
    client = json.dumps(
        {"type": "webauthn.get", "challenge": challenge, "origin": ORIGIN, "crossOrigin": False},
        separators=(",", ":"),
    ).encode("utf-8")
    authenticator = hashlib.sha256(RP_ID.encode("utf-8")).digest() + bytes([0x05]) + (5).to_bytes(4, "big")
    signature = oc.ed25519_sign(DEMO_CREDENTIAL_SEED, authenticator + hashlib.sha256(client).digest())
    return {
        "client": client,
        "authenticator": authenticator,
        "signature": signature,
        "public_key": oc.ed25519_public_key(DEMO_CREDENTIAL_SEED),
        "challenge": challenge,
    }


def check_binding_and_approval() -> List[Result]:
    case = json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"][0]
    binding = case["value"]
    digest = oc.check_binding(binding, case["digest"])
    results: List[Result] = [("binding digest matches the golden value", True, digest)]

    statement = {
        "statement_kind": "ApprovalStatementV1",
        "tenant_id": "org-1",
        "unit_id": "unit-1",
        "approval_id": binding["approval"]["id"],
        "decision": "approve",
        "expected_core_digest": digest,
    }
    assertion = approver_assertion(statement)
    try:
        counter = oc.webauthn_verify(
            "ed25519",
            assertion["public_key"],
            {"rp_id": RP_ID, "origin": ORIGIN, "challenge": assertion["challenge"]},
            assertion["client"],
            assertion["authenticator"],
            assertion["signature"],
            4,
        )
        results.append(("approver assertion verifies offline", True, f"sign counter {counter}"))
    except oc.ConformanceError as error:
        results.append(("approver assertion verifies offline", False, error.reason))

    use_inside = {"now": "2026-09-16T12:30:00.000+00:00", "presented_digest": digest, "consumed_nonces": []}
    try:
        oc.check_approval_use(binding, digest, use_inside)
        results.append(("approval accepted inside its window", True, "nonce unused"))
    except oc.ConformanceError as error:
        results.append(("approval accepted inside its window", False, error.reason))

    use_expired = dict(use_inside, now="2026-09-16T13:00:00.000+00:00")
    try:
        oc.check_approval_use(binding, digest, use_expired)
        results.append(("approval refused at its expiry", False, "accepted late"))
    except oc.ConformanceError as error:
        results.append(("approval refused at its expiry", error.reason == "APPROVAL_EXPIRED", error.reason))
    return results


def check_bundle() -> List[Result]:
    trust = oc.load_trust(TRUST)
    outcome = oc.verify_bundle(BUNDLE, trust)
    axes = ", ".join(f"{name}={row['result']}" for name, row in outcome["axes"].items() if row["result"] != "unknown")
    passed = outcome["exit_status"] == 0
    return [("evidence bundle verifies offline", passed, f"exit {outcome['exit_status']}: {axes}")]


def check_conformance() -> List[Result]:
    report = oc.verify_offline()
    summary = report["summary"]
    detail = f"{summary['cases_passed']}/{summary['cases_total']} cases, {summary['vectors_passed']}/{summary['vectors_total']} vectors"
    return [("conformance suite reports every case", bool(summary["conformant"]), detail)]


def main() -> int:
    steps: List[Callable[[], List[Result]]] = [check_binding_and_approval, check_bundle, check_conformance]
    print("OAGS v1 quickstart (offline, no network, no files written)")
    failures = 0
    for step in steps:
        for label, passed, detail in step():
            failures += 0 if passed else 1
            print(f"  {'PASS' if passed else 'FAIL'}  {label}: {detail}")
    if failures:
        print(f"{failures} check(s) failed")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
