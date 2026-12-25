# SPDX-License-Identifier: Apache-2.0
"""Counterparty signing and governance event conformance."""

from __future__ import annotations

import hmac
import tomllib
import unittest
from pathlib import Path

from conformance import oags_conformance as oc

try:
    from jsonschema import Draft202012Validator
except ImportError:
    Draft202012Validator = None  # CI also runs each case with the independent validator.

HERE = Path(__file__).resolve().parent
DISCLOSURE = "counterparty-disclosure"
REPORT = "counterparty-proof-report"
EVENT = "ocsf-v1.3-governance-event"
DOMAIN = "oags.counterparty-disclosure.v1"
METHOD = "mcp.files.read"
UNSAFE_TEXT = ("https://host.example/path", "user@example.test", "host.example.com")
SOURCE = dict(oags_bundle_id=None, source_manifest_digest=None, policy_digest=None, chain_seq=None)
BUNDLE_ID = "bnd_" + "a" * 32
MANIFEST_DIGEST = "sha-256:" + "b" * 64
LOCAL = {
    "oags_bundle_id": BUNDLE_ID,
    "source_manifest_digest": MANIFEST_DIGEST,
    "policy_digest": None,
    "chain_seq": None,
    "evidence_source": "local_verified_bundle",
    "verification_status": "cryptographically_verified",
}
PROJECTED = {**SOURCE, "evidence_source": "saas_projected_audit", "verification_status": "projected_unverified"}


class CounterpartyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vector = oc.parse_strict((HERE / "counterparty-signing-vector.json").read_bytes())
        cls.schemas = {}
        cls.validators = {}
        for name in (DISCLOSURE, REPORT, EVENT):
            schema = oc.parse_strict((oc.SCHEMA_DIR / f"{name}.schema.json").read_bytes())
            oc._check_keywords(schema)
            cls.schemas[name] = schema
            if Draft202012Validator:
                Draft202012Validator.check_schema(schema)
                cls.validators[name] = Draft202012Validator(schema)

    def check(self, name, value, valid=True):
        with self.subTest(schema=name, value=value):
            schema = self.schemas[name]
            errors = oc.validate(value, schema, schema)
            self.assertEqual(not errors, valid, errors)
            if self.validators:
                self.assertEqual(self.validators[name].is_valid(value), valid)

    def test_signing_vector(self) -> None:
        v = self.vector
        unsigned = v["unsigned"]
        # Fixed inputs only for this public test vector.
        reference = hmac.digest(bytes(range(32, 64)), b"approver_1", "sha256").hex()
        self.assertEqual(unsigned["outcomes"][0]["approver_refs"], ["sha-256:" + reference])
        self.assertEqual(oc.jcs(unsigned).hex(), v["unsigned_jcs_hex"])
        data = oc.jcs(dict(unsigned, domain=DOMAIN))
        self.assertEqual(data.hex(), v["digest_input_hex"])
        digest = oc.sha256_digest(data)
        self.assertEqual(digest, v["disclosure_digest"])
        message = (DOMAIN + "\n" + digest).encode()
        self.assertEqual(message, v["message"].encode())
        seed = bytes.fromhex(v["seed_hex"])
        public = bytes.fromhex(v["ed25519_pub_hex"])
        signature = bytes.fromhex(v["signature"]["ed25519_hex"])
        changed = oc.domain_digest(dict(unsigned, org_id="org_" + "2" * 32), DOMAIN)
        self.assertFalse(oc.ed25519_verify(public, (DOMAIN + "\n" + changed).encode(), signature))
        self.assertEqual(oc.ed25519_public_key(seed), public)
        self.assertEqual(oc.ed25519_sign(seed, message), signature)
        self.assertTrue(oc.ed25519_verify(public, message, signature))
        self.assertFalse(oc.ed25519_verify(public, message + b"\n", signature))

    def test_disclosure(self) -> None:
        v = self.vector
        payload = dict(v["unsigned"], disclosure_digest=v["disclosure_digest"])
        # The fixed signing vector predates the closed set of budget keys.
        self.check(DISCLOSURE, dict(payload, signature=v["signature"]), False)
        payload["grant_lineage"] = [
            dict(grant, budget_limits={"operations": grant["budget_limits"]["calls"]})
            for grant in payload["grant_lineage"]
        ]
        self.check(DISCLOSURE, payload, False)
        signed = dict(payload, signature=v["signature"])
        self.check(DISCLOSURE, signed)
        self.check(DISCLOSURE, dict(signed, source_chain_head=None))
        for key in signed:
            self.check(DISCLOSURE, {k: v for k, v in signed.items() if k != key}, False)
        for change in ({"org_id": "org_1"}, {"disclosure_id": signed["task_id"]}, {"profile": "other"},
                       {"task_id": signed["org_id"]}, {"exported_at": "2026-01-01T00:00:00Z"},
                       {"source_chain_head": dict(signed["source_chain_head"], seq=0)},
                       {"source_manifest_digest": "0" * 64}, {"grant_lineage": []}):
            self.check(DISCLOSURE, dict(signed, **change), False)
        root, child = signed["grant_lineage"]
        for text in UNSAFE_TEXT:
            self.check(DISCLOSURE, dict(signed, software_version=text), False)
            grant = dict(child, budget_limits={text: 1})
            self.check(DISCLOSURE, dict(signed, grant_lineage=[root, grant]), False)
        self.assertEqual(child["parent_grant_id"], root["grant_id"])
        for change in ({"depth": 9}, {"budget_limits": {"operations": -1}}, {"actions": ["mcp..x"]},
                       {"org_unit_id": "ou_1"}, {"parent_grant_id": "bad"}, {"policy_digest": "bad"}):
            self.check(DISCLOSURE, dict(signed, grant_lineage=[root, dict(child, **change)]), False)
        for signature in (None, {}, dict(v["signature"], ed25519_hex="00")):
            self.check(DISCLOSURE, dict(payload, signature=signature), False)
        self.check(DISCLOSURE, dict(signed, domain=DOMAIN), False)
        outcome = signed["outcomes"][0]
        for method in ("merge", METHOD, "mcp." + "a" * 32 + ".x_1-"):
            self.check(DISCLOSURE, dict(signed, outcomes=[dict(outcome, method=method)]))
        for method in ("merge\n", "mcp..x", "mcp.A.b", "mcp.x.y.z", "mcp.x." + "a" * 33):
            self.check(DISCLOSURE, dict(signed, outcomes=[dict(outcome, method=method)]), False)
        for status in ("succeeded", "failed", "denied", "reconcile_needed", "cancelled"):
            self.check(DISCLOSURE, dict(signed, outcomes=[dict(outcome, runtime_outcome=status, org_policy=None)]))
        for change in ({"policy_revision": 0}, {"org_budget_ceiling": -1}, {"satisfied_threshold_ids": ["tr_1"]},
                       {"bundle_sha256": "bad"}, {"org_unit_id": None}):
            policy = dict(outcome["org_policy"], **change)
            self.check(DISCLOSURE, dict(signed, outcomes=[dict(outcome, org_policy=policy)]), False)
        for change in ({"runtime_outcome": "other"}, {"approver_count": -1}, {"receipt_digest": "bad"},
                       {"grant_method": METHOD}, {"threshold": 1}, {"args_sha256": "x"}, {"details": {}}, {"approver_refs": ["raw"]},
                       {"policy_check_stage": "other"}, {"approver_refs": outcome["approver_refs"] * 2}):
            self.check(DISCLOSURE, dict(signed, outcomes=[dict(outcome, **change)]), False)

    def test_trust_example(self) -> None:
        spec = (HERE.parent / "spec/07-counterparty-proof-bundle-and-ocsf-mapping.md").read_text()
        example = spec.split("```toml")[1].split("```")[0]
        self.assertEqual(tomllib.loads(example)["trusted_signers"], [{
            "purpose": "counterparty_disclosure", "org_id": self.vector["unsigned"]["org_id"],
            "key_id": self.vector["signature"]["key_id"], "ed25519_pub_hex": self.vector["ed25519_pub_hex"],
        }])

    def test_report(self) -> None:
        v = self.vector
        source = v["unsigned"]
        outcome = source["outcomes"][0]
        row = {k: outcome[k] for k in ("action_id", "grant_id", "method", "runtime_outcome",
                                      "approver_count", "policy_check_stage")}
        row.update(attenuation_status="disclosed_fields_consistent", org_policy_revision=None, org_budget_ceiling=None)
        report = {k: source[k] for k in ("schema_version", "profile", "org_id", "source_manifest_digest", "source_chain_head")}
        report.update(verdict="signer_attested", signer_key_id=v["signature"]["key_id"],
                      signer_key_fingerprint=oc.sha256_digest(bytes.fromhex(v["ed25519_pub_hex"])),
                      completeness="unknown", revocation_freshness="unknown_offline",
                      threshold_attestation="signer_attested", expected_head_matched=None, outcomes=[row], diagnostics=[])
        self.check(REPORT, report)
        self.check(REPORT, dict(report, expected_head_matched=False), False)
        self.check(REPORT, dict(report, verdict="invalid", outcomes=[], expected_head_matched=False,
                                diagnostics=["expected_head_mismatch"]))
        self.check(REPORT, dict(report, profile="other"), False)
        for text in UNSAFE_TEXT:
            self.check(REPORT, dict(report, diagnostics=[text]), False)
        for key in report:
            self.check(REPORT, {k: v for k, v in report.items() if k != key}, False)
        for verdict in ("invalid", "untrusted_key", "unsupported_version", "fault"):
            self.check(REPORT, dict(report, verdict=verdict, outcomes=[]))
        unavailable = dict(org_id=None, signer_key_id=None, signer_key_fingerprint=None,
                           source_manifest_digest=None, source_chain_head=None)
        self.check(REPORT, dict(report, verdict="fault", outcomes=[], **unavailable))
        self.check(REPORT, dict(report, verdict="untrusted_key", outcomes=[], signer_key_fingerprint=None))
        for field in ("org_id", "signer_key_id", "signer_key_fingerprint", "source_manifest_digest"):
            self.check(REPORT, dict(report, **{field: None}), False)
        unknown = dict(row, attenuation_status="unverified", policy_check_stage="intent_recorded")
        partial = dict(report, verdict="attenuation_unverified")
        self.check(REPORT, dict(partial, outcomes=[row, unknown]))
        self.check(REPORT, dict(partial, outcomes=[unknown], signer_key_fingerprint=None), False)
        self.check(REPORT, dict(partial, outcomes=[unknown], expected_head_matched=False), False)
        self.check(REPORT, dict(partial, outcomes=[unknown], expected_head_matched=True))
        self.check(REPORT, partial, False)
        direct = dict(row, attenuation_status="not_applicable", org_policy_revision=1, org_budget_ceiling=0)
        self.check(REPORT, dict(report, expected_head_matched=True, outcomes=[direct]))
        for change in ({"verdict": "unknown"}, {"result": "invalid"}, {"outcomes": [unknown]}, {"outcomes": []},
                       {"expected_head_matched": 1}, {"diagnostics": [1]}, {"signer_key_fingerprint": "bad"},
                       {"completeness": "valid"}, {"revocation_freshness": "current"},
                       {"threshold_attestation": "verified"}, {"outcomes": [dict(row, extra=True)]}):
            self.check(REPORT, dict(report, **change), False)

    def test_governance_events(self) -> None:
        metadata = {"version": "1.3.0", "product": {"name": "Task Runtime", "vendor_name": "OAGS"}}
        base = dict(metadata=metadata, time=1700000000000, severity_id=1, unmapped=LOCAL)
        user = {"uid": "subject_1"}
        actor = {"user": user}
        for activity in (1, 2):
            access = dict(base, class_uid=3005, category_uid=3, activity_id=activity,
                          type_uid=300500 + activity, actor=actor, user=user, privileges=[METHOD])
            self.check(EVENT, access, False)
            access["status_id"] = 1
            self.check(EVENT, access)
            self.check(EVENT, dict(access, unmapped=PROJECTED), False)
            self.check(EVENT, dict(access, status_id=2), False)
            self.check(EVENT, dict(access, privileges=[METHOD, METHOD]), False)
            for uid in ("local:operator-1", "uid:1001", "sha-256:" + "a" * 64, "usr_A.1", "x" * 128,
                        "a@example.test", "two words", "x\n", "x" * 129):
                valid = uid not in ("a@example.test", "two words", "x\n", "x" * 129)
                self.check(EVENT, dict(access, user={"uid": uid}), valid)
                self.check(EVENT, dict(access, actor={"user": {"uid": uid}}), valid)
            self.check(EVENT, dict(access, type_uid=300503 - activity), False)
        finding = dict(base, class_uid=2004, category_uid=2, activity_id=1, type_uid=200401,
                       severity_id=4, finding_info={"uid": "event_1", "title": "Policy violation", "types": ["policy_freeze"]})
        self.check(EVENT, finding)
        self.check(EVENT, dict(finding, severity_id=5))
        self.check(EVENT, dict(finding, severity_id=1), False)
        info = finding["finding_info"]
        self.check(EVENT, dict(finding, finding_info={k: v for k, v in info.items() if k != "types"}), False)
        for types in ([], [1], [""], ["Policy"], *([text] for text in UNSAFE_TEXT)):
            self.check(EVENT, dict(finding, finding_info=dict(info, types=types)), False)
        api = dict(base, class_uid=6003, category_uid=6, activity_id=99, type_uid=600399,
                   actor=actor, api={"operation": METHOD}, src_endpoint={"uid": "source_1"}, status_id=1)
        for status in (1, 2, 99):
            self.check(EVENT, dict(api, status_id=status, unmapped=PROJECTED))
        self.check(EVENT, api)
        digest = self.vector["unsigned"]["source_manifest_digest"]
        provenance = dict(LOCAL, oags_bundle_id=BUNDLE_ID, source_manifest_digest=digest,
                          policy_digest=digest, chain_seq=1)
        self.check(EVENT, dict(api, unmapped=provenance))
        for field in provenance:
            self.check(EVENT, dict(api, unmapped={k: v for k, v in provenance.items() if k != field}), False)
        for change in ({"chain_seq": 0}, {"policy_digest": "bad"}, {"source_manifest_digest": "bad"},
                       {"oags_bundle_id": 1}, {"oags_bundle_id": "bundle_1"}, {"oags_bundle_id": ""},
                       {"oags_bundle_id": "password=hunter2"}, {"oags_bundle_id": "-----BEGIN PRIVATE KEY-----"},
                       {"oags_bundle_id": None}, {"source_manifest_digest": None}):
            self.check(EVENT, dict(api, unmapped=dict(provenance, **change)), False)
        self.check(EVENT, dict(api, api={"operation": "grant_request"}, status_id=99, unmapped=PROJECTED))
        for text in UNSAFE_TEXT:
            self.check(EVENT, dict(api, unmapped=dict(LOCAL, oags_bundle_id=text)), False)
            self.check(EVENT, dict(api, actor={"user": {"uid": text}}), False)
            self.check(EVENT, dict(access, user={"uid": text}), False)
            self.check(EVENT, dict(api, api={"operation": METHOD, "service": {"name": text}}), False)
        self.check(EVENT, dict(api, api={"operation": METHOD, "service": {"name": "files"}}))
        self.check(EVENT, dict(api, api={"operation": METHOD, "service": {}}), False)
        self.check(EVENT, dict(api, severity_id=4), False)
        for field in ("actor", "api", "src_endpoint", "status_id"):
            self.check(EVENT, {k: v for k, v in api.items() if k != field}, False)
        for change in ({"class_uid": "X"}, {"class_uid": 99001, "type_uid": 9900199},
                       {"status_id": 0}, {"finding_info": finding["finding_info"]},
                       {"metadata": dict(metadata, version="1.4.0")}, {"unmapped": dict(LOCAL, extra=True)},
                       {"unmapped": dict(PROJECTED, verification_status=LOCAL["verification_status"])}):
            self.check(EVENT, dict(api, **change), False)
