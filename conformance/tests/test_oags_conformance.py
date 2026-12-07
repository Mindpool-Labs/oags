# SPDX-License-Identifier: Apache-2.0
"""Tests for the OAGS v1 conformance runner, its schemas, and its golden vectors."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from conformance import oags_conformance as oc  # noqa: E402

VECTORS = ROOT / "conformance" / "vectors" / "oags-v1-vectors.json"
BUNDLE = ROOT / "conformance" / "vectors" / "bundles" / "signed-dispatch"
GOLDEN = ROOT / "conformance" / "vectors" / "golden" / "approval-binding-v1.json"
GENERATOR = ROOT / "conformance" / "tools" / "generate_vectors.py"
BUNDLE_TRUST = {"audit-key-1": bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")}


class CanonicalJsonTests(unittest.TestCase):
    def test_keys_sort_by_utf16_code_units(self) -> None:
        self.assertEqual(oc.jcs({"דּ": 1, "\U00010000": 2}), '{"\U00010000":2,"דּ":1}'.encode("utf-8"))

    def test_es6_number_forms(self) -> None:
        cases = {1.5: "1.5", 1e21: "1e+21", 1e-7: "1e-7", 0.000001: "0.000001", 100.0: "100", 0.1: "0.1"}
        for value, text in cases.items():
            self.assertEqual(oc._es6_number(value), text)

    def test_exact_integer_bound(self) -> None:
        self.assertEqual(oc.jcs(oc.MAX_INTEGER), str(oc.MAX_INTEGER).encode())
        with self.assertRaises(oc.ConformanceError) as raised:
            oc.jcs(oc.MAX_INTEGER + 1)
        self.assertEqual(raised.exception.reason, "INPUT_AMBIGUOUS")

    def test_lone_surrogate_is_refused(self) -> None:
        with self.assertRaises(oc.ConformanceError):
            oc.jcs("\ud800")

    def test_strict_reader_refuses_duplicates_and_constants(self) -> None:
        for text in ('{"a":1,"a":2}', '{"a":Infinity}', '{"a":NaN}'):
            with self.assertRaises(oc.ConformanceError, msg=text):
                oc.parse_strict(text)

    def test_strict_reader_refuses_exponent_overflow(self) -> None:
        for text in ('{"a":1e400}', "[-1e999]", "1E309"):
            with self.assertRaises(oc.ConformanceError, msg=text) as raised:
                oc.parse_strict(text)
            self.assertEqual(raised.exception.reason, "INPUT_AMBIGUOUS")
        self.assertEqual(oc.parse_strict("[1.5e3]"), [1500.0])

    def test_lone_surrogate_object_key_is_a_clean_refusal(self) -> None:
        for value in ({"\ud800": 1}, {"a": {"\udfff": True}}, {"\ud800": 1, "b": 2}):
            with self.assertRaises(oc.ConformanceError, msg=repr(value)) as raised:
                oc.jcs(value)
            self.assertEqual(raised.exception.reason, "INPUT_AMBIGUOUS")
        with self.assertRaises(oc.ConformanceError):
            oc.parse_canonical(b'{"\\ud800":1}')

    def test_parse_canonical_requires_canonical_bytes(self) -> None:
        self.assertEqual(oc.parse_canonical(b'{"a":1}'), {"a": 1})
        with self.assertRaises(oc.ConformanceError):
            oc.parse_canonical(b'{ "a": 1 }')


class Ed25519Tests(unittest.TestCase):
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")

    def test_rfc8032_test_vector_one(self) -> None:
        public = oc.ed25519_public_key(self.seed)
        self.assertEqual(public.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        signature = oc.ed25519_sign(self.seed, b"")
        self.assertEqual(
            signature.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        self.assertTrue(oc.ed25519_verify(public, b"", signature))

    def test_signature_over_other_message_fails(self) -> None:
        public = oc.ed25519_public_key(self.seed)
        signature = oc.ed25519_sign(self.seed, b"message")
        self.assertTrue(oc.ed25519_verify(public, b"message", signature))
        self.assertFalse(oc.ed25519_verify(public, b"Message", signature))

    def test_non_canonical_scalar_is_refused(self) -> None:
        public = oc.ed25519_public_key(self.seed)
        signature = oc.ed25519_sign(self.seed, b"")
        s_value = int.from_bytes(signature[32:], "little") + oc._L
        forged = signature[:32] + s_value.to_bytes(32, "little")
        self.assertFalse(oc.ed25519_verify(public, b"", forged))

    def test_small_order_key_is_refused(self) -> None:
        identity = (1).to_bytes(32, "little")
        self.assertFalse(oc.ed25519_strict_key(identity))
        self.assertFalse(oc.ed25519_verify(identity, b"", bytes(64)))

    def test_wrong_lengths_are_refused(self) -> None:
        public = oc.ed25519_public_key(self.seed)
        self.assertFalse(oc.ed25519_verify(public, b"", b"short"))
        self.assertFalse(oc.ed25519_verify(b"short", b"", bytes(64)))


class Es256Tests(unittest.TestCase):
    def test_vector_signature_verifies_and_tamper_fails(self) -> None:
        document = json.loads(VECTORS.read_text(encoding="utf-8"))
        vector = next(v for v in document["vectors"] if v["name"].startswith("a user-verified ES256"))
        point = bytes.fromhex(vector["public_key_hex"])
        signed = bytes.fromhex(vector["authenticator_data_hex"]) + oc.hashlib.sha256(
            vector["client_data_json"].encode("utf-8")
        ).digest()
        signature = bytes.fromhex(vector["signature_hex"])
        self.assertTrue(oc.es256_verify(point, signed, signature))
        self.assertFalse(oc.es256_verify(point, signed + b"x", signature))
        self.assertFalse(oc.es256_verify(point[:-1], signed, signature))
        self.assertFalse(oc.es256_verify(point, signed, b"\x30\x00"))


class SchemaTests(unittest.TestCase):
    def test_every_schema_is_well_formed_and_uses_known_keywords(self) -> None:
        for name in oc.SCHEMA_NAMES:
            schema = oc.load_schema(name)
            self.assertEqual(schema["$id"], oc.SCHEMA_BASE + name + ".schema.json")

    def test_unknown_keyword_is_refused_not_ignored(self) -> None:
        with self.assertRaises(oc.SchemaError):
            oc._check_keywords({"type": "object", "patternProperties": {}})

    def test_unknown_schema_name_is_refused(self) -> None:
        with self.assertRaises(oc.SchemaError):
            oc.load_schema("no-such-schema")

    def test_validator_reports_unknown_members_as_security_errors(self) -> None:
        errors = oc.schema_errors("approval-binding", {"domain": "x", "extra": 1})
        self.assertEqual(oc.reason_for_schema_errors(errors), "UNKNOWN_SECURITY_FIELD")

    def test_validator_enforces_one_of(self) -> None:
        document = json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"][0]["value"]
        self.assertEqual(oc.schema_errors("approval-binding", document), [])
        document["approval"] = {"required": True}
        self.assertTrue(oc.schema_errors("approval-binding", document))


class StateMachineTests(unittest.TestCase):
    def test_task_completes_only_through_running(self) -> None:
        self.assertEqual(oc.task_transition("running", {"type": "succeeded"}), "succeeded")
        with self.assertRaises(oc.ConformanceError):
            oc.task_transition("ready", {"type": "succeeded"})

    def test_unknown_task_event_is_refused(self) -> None:
        with self.assertRaises(oc.ConformanceError):
            oc.task_transition("running", {"type": "teleport"})

    def test_action_dispatch_needs_marker(self) -> None:
        self.assertEqual(oc.action_transition("intent_recorded", {"type": "marker_committed"}), "dispatching")
        with self.assertRaises(oc.ConformanceError):
            oc.action_transition("ready", {"type": "marker_committed"})

    def test_single_send_rejects_second_marker(self) -> None:
        rows = [
            {"row": "intent", "attempt_id": "a", "seq": 1},
            {"row": "marker", "attempt_id": "a", "seq": 2},
            {"row": "marker", "attempt_id": "a", "seq": 3},
        ]
        with self.assertRaises(oc.ConformanceError):
            oc.check_dispatch_markers(rows)

    def test_unknown_row_kind_is_refused(self) -> None:
        with self.assertRaises(oc.ConformanceError):
            oc.check_dispatch_markers([{"row": "send", "attempt_id": "a", "seq": 1}])


class BudgetTests(unittest.TestCase):
    def test_reservation_does_not_change_the_input_ledger(self) -> None:
        ledger = {"limits": {"operations": 10}, "reserved": {}, "settled": {}}
        after = oc.budget_reserve(
            ledger,
            {"mode": "hard_cap", "values": {"operations": 4}, "enforceable_bound": True, "estimate_opted_in": False},
        )
        self.assertEqual(ledger["reserved"], {})
        self.assertEqual(after["reserved"], {"operations": 4})
        self.assertTrue(oc.budget_invariant(after))

    def test_negative_and_float_amounts_are_refused(self) -> None:
        ledger = {"limits": {"operations": 10}, "reserved": {}, "settled": {}}
        for amount in (-1, 1.5, True):
            with self.assertRaises(oc.ConformanceError, msg=repr(amount)):
                oc.budget_reserve(
                    ledger,
                    {"mode": "hard_cap", "values": {"operations": amount}, "enforceable_bound": True,
                     "estimate_opted_in": False},
                )


class ApprovalTests(unittest.TestCase):
    def test_golden_digests_reproduce(self) -> None:
        cases = json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"]
        self.assertEqual(len(cases), 5)
        for case in cases:
            with self.subTest(case=case["name"]):
                self.assertEqual(oc.jcs(case["value"]).decode("utf-8"), case["canonical"])
                self.assertEqual(oc.approval_binding_digest(case["value"]), case["digest"])

    def test_display_text_escapes_format_characters(self) -> None:
        self.assertEqual(oc.display_text("a‮b"), "a\\u202eb")
        self.assertEqual(oc.display_text("café"), "café")

    def test_workspace_spec_refuses_credential_names_in_any_depth(self) -> None:
        with self.assertRaises(oc.ConformanceError):
            oc.check_workspace_spec({"a": [{"b": {"Secret_Value": 1}}]})

    def use_case(self) -> tuple:
        binding = json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"][0]["value"]
        digest = oc.approval_binding_digest(binding)
        use = {"now": "2026-09-16T12:30:00.000+00:00", "presented_digest": digest, "consumed_nonces": []}
        return binding, digest, use

    def test_use_record_inside_its_window_is_accepted(self) -> None:
        binding, digest, use = self.use_case()
        oc.check_approval_use(binding, digest, use)

    def test_use_record_needs_explicit_consumed_nonces(self) -> None:
        binding, digest, use = self.use_case()
        del use["consumed_nonces"]
        with self.assertRaises(oc.ConformanceError) as raised:
            oc.check_approval_use(binding, digest, use)
        self.assertEqual(raised.exception.reason, "INPUT_AMBIGUOUS")
        for bad in (None, "nonce|approval:7", [1], {}):
            with self.subTest(consumed_nonces=bad):
                with self.assertRaises(oc.ConformanceError) as raised:
                    oc.check_approval_use(binding, digest, dict(use, consumed_nonces=bad))
                self.assertEqual(raised.exception.reason, "INPUT_AMBIGUOUS")

    def test_use_record_needs_a_time_with_an_explicit_offset(self) -> None:
        binding, digest, use = self.use_case()
        for now in ("2026-09-16T12:30:00.000", "2026-09-16T12:30:00", "2026-09-16", "2026-09-16T12:30:00.000Z",
                    "2026-13-16T12:30:00.000+00:00", 1789561800, None):
            with self.subTest(now=now):
                with self.assertRaises(oc.ConformanceError) as raised:
                    oc.check_approval_use(binding, digest, dict(use, now=now))
                self.assertEqual(raised.exception.reason, "INPUT_AMBIGUOUS")

    def test_use_record_must_be_an_object_with_every_member(self) -> None:
        binding, digest, use = self.use_case()
        for name in ("now", "presented_digest"):
            partial = dict(use)
            del partial[name]
            with self.assertRaises(oc.ConformanceError, msg=name):
                oc.check_approval_use(binding, digest, partial)
        with self.assertRaises(oc.ConformanceError):
            oc.check_use_record([use])

    def test_policy_rule_check_needs_the_bound_policy_prefix(self) -> None:
        document = json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"][1]["value"]
        oc.check_binding_rules(document)
        document["approval"]["policy_rule_ref"] = "other"
        with self.assertRaises(oc.ConformanceError):
            oc.check_binding_rules(document)


class BundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp(prefix="oags-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.scratch, ignore_errors=True)

    def copy_bundle(self) -> Path:
        target = self.scratch / "bundle"
        shutil.copytree(BUNDLE, target)
        return target

    def test_fixture_bundle_verifies_on_every_axis(self) -> None:
        result = oc.verify_bundle(BUNDLE, BUNDLE_TRUST)
        self.assertEqual(result["exit_status"], 0)
        for axis in ("schema", "chain", "signature", "key_trust"):
            self.assertEqual(result["axes"][axis]["result"], "valid", axis)
        self.assertEqual(result["axes"]["completeness"]["result"], "unknown")

    def test_changed_record_byte_gives_status_two(self) -> None:
        target = self.copy_bundle()
        path = target / "records" / "actions" / "000001.json"
        path.write_bytes(path.read_bytes().replace(b'"adapter_version":"', b'"adapter_version":"z', 1))
        self.assertEqual(oc.verify_bundle(target, BUNDLE_TRUST)["exit_status"], 2)

    def test_symlink_is_refused_as_a_fault(self) -> None:
        target = self.copy_bundle()
        link = self.scratch / "link"
        os.symlink(target, link)
        with self.assertRaises(oc.BundleFault):
            oc.verify_bundle(link, BUNDLE_TRUST)

    def test_extra_file_is_a_schema_failure(self) -> None:
        target = self.copy_bundle()
        (target / "records" / "tasks" / "extra.json").write_bytes(b"{}")
        self.assertEqual(oc.verify_bundle(target, BUNDLE_TRUST)["axes"]["schema"]["result"], "invalid")

    def test_unsupported_major_version_is_status_four(self) -> None:
        target = self.copy_bundle()
        manifest = json.loads((target / "manifest.json").read_bytes())
        manifest["schema_version"] = "2.0"
        (target / "manifest.json").write_bytes(oc.jcs(manifest))
        with self.assertRaises(oc.UnsupportedBundle):
            oc.verify_bundle(target, BUNDLE_TRUST)

    def rewrite_manifest(self, target: Path, change, keep_signature: bool = True) -> None:
        manifest = json.loads((target / "manifest.json").read_bytes())
        change(manifest)
        core = {k: v for k, v in manifest.items() if k not in ("manifest_digest", "signature")}
        manifest["manifest_digest"] = oc.domain_digest(core, oc.MANIFEST_DOMAIN)
        if not keep_signature:
            manifest["signature"] = None
        (target / "manifest.json").write_bytes(oc.jcs(manifest))

    def unsigned_bundle(self) -> Path:
        target = self.copy_bundle()
        self.rewrite_manifest(target, lambda manifest: None, keep_signature=False)
        return target

    def test_symlink_inside_a_bundle_is_refused(self) -> None:
        target = self.copy_bundle()
        record = target / "records" / "tasks" / "000001.json"
        outside = self.scratch / "outside.json"
        outside.write_bytes(record.read_bytes())
        record.unlink()
        os.symlink(outside, record)
        with self.assertRaises(oc.BundleFault):
            oc.verify_bundle(target, BUNDLE_TRUST)

    def test_symlinked_record_directory_is_refused(self) -> None:
        target = self.copy_bundle()
        directory = target / "records" / "tasks"
        outside = self.scratch / "tasks-outside"
        shutil.move(str(directory), str(outside))
        os.symlink(outside, directory)
        with self.assertRaises(oc.BundleFault):
            oc.verify_bundle(target, BUNDLE_TRUST)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_named_pipe_in_place_of_a_record_is_refused_without_blocking(self) -> None:
        target = self.copy_bundle()
        record = target / "records" / "tasks" / "000001.json"
        record.unlink()
        os.mkfifo(record)
        with self.assertRaises(oc.BundleFault):
            oc.verify_bundle(target, BUNDLE_TRUST)

    @unittest.skipUnless(oc._DIR_FD_READS, "needs descriptor-relative opens")
    def test_reads_stay_below_the_open_bundle_descriptor(self) -> None:
        target = self.copy_bundle()
        original = (target / "manifest.json").read_bytes()
        with oc._BundleRoot(target) as root:
            moved = self.scratch / "moved"
            target.rename(moved)
            decoy = self.scratch / "bundle"
            decoy.mkdir()
            (decoy / "manifest.json").write_bytes(b"{}")
            self.assertEqual(root.read("manifest.json", oc.MAX_MANIFEST_BYTES), original)
            record = moved / "records" / "tasks" / "000001.json"
            record.unlink()
            os.symlink(decoy / "manifest.json", record)
            with self.assertRaises(oc.BundleFault):
                root.read("records/tasks/000001.json", oc.MAX_RECORD_BYTES)

    def test_bundle_paths_must_be_plain_relative_paths(self) -> None:
        with oc._BundleRoot(BUNDLE) as root:
            for path in ("../signed-dispatch/manifest.json", "/etc/hosts", "records/./tasks/000001.json",
                         "records//tasks/000001.json", "records\\tasks\\000001.json", ""):
                with self.subTest(path=path):
                    with self.assertRaises(oc.BundleFault):
                        root.read(path, oc.MAX_RECORD_BYTES)

    def test_record_count_bound_applies_before_any_record_is_read(self) -> None:
        reads = []
        original = oc._BundleRoot.read

        def counting(root, relative, limit, budget=None):
            reads.append(relative)
            return original(root, relative, limit, budget)

        with mock.patch.object(oc, "MAX_RECORD_FILES", 3), mock.patch.object(oc._BundleRoot, "read", counting):
            with self.assertRaises(oc.BundleFault) as raised:
                oc.verify_bundle(BUNDLE, BUNDLE_TRUST)
        self.assertIn("too many record files", str(raised.exception))
        self.assertEqual(reads, ["manifest.json"])

    def test_total_record_bytes_are_bounded(self) -> None:
        with mock.patch.object(oc, "MAX_TOTAL_RECORD_BYTES", 2000):
            with self.assertRaises(oc.BundleFault) as raised:
                oc.verify_bundle(BUNDLE, BUNDLE_TRUST)
        self.assertIn("total bound", str(raised.exception))

    def test_chain_row_longer_than_its_bound_is_refused(self) -> None:
        with mock.patch.object(oc, "MAX_CHAIN_ROW_BYTES", 256):
            result = oc.verify_bundle(BUNDLE, BUNDLE_TRUST)
        self.assertEqual(result["exit_status"], 2)
        self.assertEqual(result["axes"]["chain"]["detail"], "a chain row is longer than its bound")

    def test_chain_row_count_is_bounded_while_streaming(self) -> None:
        with mock.patch.object(oc, "MAX_CHAIN_ROWS", 5):
            result = oc.verify_bundle(BUNDLE, BUNDLE_TRUST)
        self.assertEqual(result["exit_status"], 2)
        self.assertEqual(result["axes"]["chain"]["detail"], "row count differs from the manifest")

    def test_record_bound_to_an_earlier_row_of_its_object_is_refused(self) -> None:
        target = self.copy_bundle()

        def point_at_earlier_row(manifest: dict) -> None:
            for record in manifest["records"]:
                if record["path"] == "records/tasks/000001.json":
                    record["entry_seq"] = 18
                    record["object_version"] = 5

        self.rewrite_manifest(target, point_at_earlier_row)
        result = oc.verify_bundle(target, BUNDLE_TRUST)
        self.assertEqual(result["axes"]["chain"]["result"], "invalid")
        self.assertEqual(result["axes"]["chain"]["detail"], "records/tasks/000001.json has a later row")

    def test_unsigned_bundle_passes_only_without_the_trusted_signature_policy(self) -> None:
        target = self.unsigned_bundle()
        inspected = oc.verify_bundle(target, BUNDLE_TRUST)
        self.assertEqual(inspected["exit_status"], 0)
        self.assertEqual(inspected["axes"]["signature"]["result"], "not_applicable")
        required = oc.verify_bundle(target, BUNDLE_TRUST, require_trusted_signature=True)
        self.assertEqual(required["exit_status"], 2)
        self.assertEqual(required["axes"]["signature"]["result"], "invalid")
        self.assertEqual(required["axes"]["signature"]["reason"], "SIGNATURE_INVALID")

    def test_trusted_signature_policy_keeps_untrusted_at_three_and_accepts_trusted(self) -> None:
        self.assertEqual(oc.verify_bundle(BUNDLE, BUNDLE_TRUST, require_trusted_signature=True)["exit_status"], 0)
        self.assertEqual(oc.verify_bundle(BUNDLE, {}, require_trusted_signature=True)["exit_status"], 3)

    def test_malformed_signature_member_is_invalid_not_a_crash(self) -> None:
        target = self.copy_bundle()
        self.rewrite_manifest(target, lambda manifest: manifest["signature"].update(ed25519_hex="zz"))
        result = oc.verify_bundle(target, BUNDLE_TRUST)
        self.assertEqual(result["exit_status"], 2)
        self.assertEqual(result["axes"]["signature"]["result"], "invalid")

    def test_trust_file_must_hold_public_keys(self) -> None:
        path = self.scratch / "keys.toml"
        path.write_text('audit-key-1 = "not-a-key"\n', encoding="utf-8")
        with self.assertRaises(oc.BundleFault):
            oc.load_trust(path)
        path.write_text('audit-key-1 = "' + "ab" * 32 + '"\n', encoding="utf-8")
        self.assertEqual(len(oc.load_trust(path)["audit-key-1"]), 32)


class BundleVectorConfinementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp(prefix="oags-vector-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.scratch, ignore_errors=True)

    def vector(self, **changes) -> dict:
        document = json.loads(VECTORS.read_text(encoding="utf-8"))
        base = next(v for v in document["vectors"] if v["kind"] == "evidence_bundle" and v["expect"] == "pass")
        return {**base, **changes}

    def test_fixture_base_must_be_strictly_inside_the_fixture_root(self) -> None:
        self.assertEqual(oc._fixture_bundle("bundles/signed-dispatch"), BUNDLE.resolve())
        for base in ("bundles", "bundles/", "bundles/../golden", "../vectors/bundles/signed-dispatch",
                     "/etc", "golden", "bundles/trust-keys.toml", "bundles/absent", 7):
            with self.subTest(base=base):
                with self.assertRaises(oc.ConformanceError):
                    oc._fixture_bundle(base)

    def test_fixture_base_through_a_link_is_refused(self) -> None:
        fixtures = self.scratch / "bundles"
        fixtures.mkdir()
        os.symlink(BUNDLE, fixtures / "linked")
        with mock.patch.object(oc, "BUNDLE_FIXTURE_ROOT", fixtures):
            with self.assertRaises(oc.ConformanceError):
                oc._fixture_bundle("bundles/linked")

    def test_fixture_copy_refuses_a_link(self) -> None:
        source = self.scratch / "source"
        shutil.copytree(BUNDLE, source)
        secret = self.scratch / "secret.txt"
        secret.write_text("outside", encoding="utf-8")
        os.symlink(secret, source / "records" / "extra.json")
        with self.assertRaises(oc.ConformanceError):
            oc._copy_fixture(source, self.scratch / "copy")

    def test_tamper_paths_stay_inside_the_scratch_bundle(self) -> None:
        bundle = self.scratch / "bundle"
        shutil.copytree(BUNDLE, bundle)
        outside = self.scratch / "outside.txt"
        outside.write_text("keep", encoding="utf-8")
        os.symlink(outside, bundle / "link.txt")
        self.assertEqual(oc._scratch_file(bundle, "manifest.json"), bundle / "manifest.json")
        for path in ("../outside.txt", "/etc/hosts", "link.txt", "records", "records/../manifest.json"):
            with self.subTest(path=path):
                with self.assertRaises(oc.ConformanceError):
                    oc._scratch_file(bundle, path)

    def test_vector_that_escapes_scratch_fails_and_writes_nothing_outside(self) -> None:
        outside = self.scratch / "outside.txt"
        outside.write_text("adapter_version", encoding="utf-8")
        step = {"op": "replace", "path": "../../outside.txt", "find": "adapter_version", "replace": "x"}
        ok, _ = oc.run_one(self.vector(tamper=[step]), self.scratch)
        self.assertFalse(ok)
        self.assertEqual(outside.read_text(encoding="utf-8"), "adapter_version")

    def test_row_index_outside_the_chain_is_a_clean_failure(self) -> None:
        for index in (10_000, -1, "3"):
            with self.subTest(index=index):
                ok, detail = oc.run_one(self.vector(tamper=[{"op": "remove_row", "index": index}]), self.scratch)
                self.assertFalse(ok)
                self.assertIn("row index", detail)


class CoordinatorTests(unittest.TestCase):
    seed = bytes([0x22]) * 32
    parts = {"method": "POST", "authority": "Coordinator.Example", "path": "/v1/coordination/items",
             "query": "after=4", "body_hex": b"{}".hex()}

    def test_rfc9421_round_trip(self) -> None:
        fields = oc.rfc9421_sign(self.seed, self.parts, "kid-7", 100, 160, "abcdefghijklmnop")
        key_id = oc.rfc9421_verify(oc.ed25519_public_key(self.seed), self.parts, fields, 120, expected_key_id="kid-7")
        self.assertEqual(key_id, "kid-7")

    def test_rfc9421_keyid_must_name_the_expected_key(self) -> None:
        fields = oc.rfc9421_sign(self.seed, self.parts, "kid-other", 100, 160, "abcdefghijklmnop")
        public = oc.ed25519_public_key(self.seed)
        for expected in ("kid-7", ""):
            with self.subTest(expected=expected):
                with self.assertRaises(oc.ConformanceError) as raised:
                    oc.rfc9421_verify(public, self.parts, fields, 120, expected_key_id=expected)
                self.assertEqual(raised.exception.reason, "COORDINATOR_AUTH_REJECTED")

    def test_rfc9421_verify_requires_an_expected_key_id(self) -> None:
        fields = oc.rfc9421_sign(self.seed, self.parts, "kid-7", 100, 160, "abcdefghijklmnop")
        with self.assertRaises(TypeError):
            oc.rfc9421_verify(oc.ed25519_public_key(self.seed), self.parts, fields, 120)  # type: ignore[call-arg]

    def test_content_digest_form(self) -> None:
        digest = oc.content_digest(b"")
        self.assertEqual(digest, "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")

    def test_envelope_success_and_mapping(self) -> None:
        self.assertEqual(oc.coordinator_envelope(200, {"ok": True, "data": {"x": 1}}), {"x": 1})
        for body, reason in (
            ({"ok": False, "error": {"code": "COORDINATOR_REFUSED", "retryable": False}}, "COORDINATOR_REFUSED"),
            ({"ok": False, "error": {"code": "NEW", "retryable": True}}, "COORDINATOR_UNAVAILABLE"),
            ("not an object", "COORDINATOR_UNAVAILABLE"),
        ):
            with self.subTest(body=body):
                status = 400 if isinstance(body, dict) else 200
                with self.assertRaises(oc.ConformanceError) as raised:
                    oc.coordinator_envelope(status, body)
                self.assertEqual(raised.exception.reason, reason)


class VectorFileTests(unittest.TestCase):
    def test_every_case_has_at_least_one_vector(self) -> None:
        document = json.loads(VECTORS.read_text(encoding="utf-8"))
        covered = {case for vector in document["vectors"] for case in vector["tc"]}
        self.assertEqual(covered, set(oc.CASE_IDS))

    def test_vector_identifiers_are_unique_and_known_kinds(self) -> None:
        document = json.loads(VECTORS.read_text(encoding="utf-8"))
        identifiers = [vector["id"] for vector in document["vectors"]]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        kinds = {vector["kind"] for vector in document["vectors"]}
        self.assertTrue(kinds <= {
            "jcs", "strict_json", "schema", "task_sequence", "action_sequence", "budget_reserve",
            "dispatch_markers", "approval_binding", "approval_use", "display", "workspace_spec", "webauthn",
            "self_acceptance", "evidence_bundle", "rfc9421", "coordinator_envelope", "admission",
        })

    def test_negative_vectors_name_a_reason_or_status(self) -> None:
        document = json.loads(VECTORS.read_text(encoding="utf-8"))
        for vector in document["vectors"]:
            if vector["expect"] == "fail" and vector["kind"] != "evidence_bundle":
                self.assertIn(vector["expect_reason"], oc.REASON_CODES, vector["id"])

    def test_committed_vectors_equal_generator_output(self) -> None:
        output = Path(tempfile.mkdtemp(prefix="oags-gen-")) / "vectors.json"
        try:
            subprocess.run([sys.executable, str(GENERATOR), "--output", str(output)], check=True,
                           capture_output=True)
            self.assertEqual(output.read_bytes(), VECTORS.read_bytes())
        finally:
            shutil.rmtree(output.parent, ignore_errors=True)


class OfflineRunTests(unittest.TestCase):
    def test_offline_run_is_conformant_and_report_validates(self) -> None:
        report = oc.verify_offline()
        self.assertTrue(report["summary"]["conformant"])
        self.assertEqual(report["summary"]["cases_total"], 31)
        self.assertEqual(report["summary"]["cases_passed"], 31)
        self.assertEqual(report["summary"]["vectors_passed"], report["summary"]["vectors_total"])
        self.assertEqual(oc.schema_errors("conformance-report", report), [])

    def test_cli_verify_offline_writes_deterministic_report(self) -> None:
        scratch = Path(tempfile.mkdtemp(prefix="oags-cli-"))
        try:
            first = scratch / "a.json"
            second = scratch / "b.json"
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                self.assertEqual(oc.main(["verify-offline", "--report", str(first)]), 0)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(oc.main(["verify-offline", "--report", str(second)]), 0)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(buffer.getvalue().encode("utf-8"), first.read_bytes())
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def test_cli_verify_bundle_exit_status(self) -> None:
        trust = ROOT / "conformance" / "vectors" / "bundles" / "trust-keys.toml"
        with redirect_stdout(io.StringIO()):
            self.assertEqual(oc.main(["verify-bundle", str(BUNDLE), "--trust", str(trust)]), 0)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(oc.main(["verify-bundle", str(BUNDLE), "--trust", str(trust.with_name("missing.toml"))]), 5)

    def test_cli_verify_bundle_require_trusted_signature(self) -> None:
        trust = ROOT / "conformance" / "vectors" / "bundles" / "trust-keys.toml"
        scratch = Path(tempfile.mkdtemp(prefix="oags-cli-"))
        try:
            target = scratch / "bundle"
            shutil.copytree(BUNDLE, target)
            manifest = json.loads((target / "manifest.json").read_bytes())
            manifest["signature"] = None
            (target / "manifest.json").write_bytes(oc.jcs(manifest))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(oc.main(["verify-bundle", str(target), "--trust", str(trust)]), 0)
                self.assertEqual(
                    oc.main(["verify-bundle", str(target), "--trust", str(trust), "--require-trusted-signature"]), 2
                )
                self.assertEqual(
                    oc.main(["verify-bundle", str(BUNDLE), "--trust", str(trust), "--require-trusted-signature"]), 0
                )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
