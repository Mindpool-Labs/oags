# SPDX-License-Identifier: Apache-2.0
"""Tests for the reference offline verifier command."""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

import oags_verify  # noqa: E402

BUNDLE = REPO / "conformance" / "vectors" / "bundles" / "signed-dispatch"
TRUST = REPO / "conformance" / "vectors" / "bundles" / "trust-keys.toml"
GOLDEN = REPO / "conformance" / "vectors" / "golden" / "approval-binding-v1.json"
REQUIRED_DIGEST = "sha-256:2812d78f8c8032c8b623107a4e1ac6bc45f4e52f0b8f3755bb4ebbf5c0683493"


def run(argv: list) -> tuple:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = oags_verify.main(argv)
    return code, out.getvalue(), err.getvalue()


class ReferenceVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp(prefix="oags-verify-"))
        self.binding = self.scratch / "binding.json"
        self.binding.write_text(
            json.dumps(json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"][0]["value"]), encoding="utf-8"
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.scratch, ignore_errors=True)

    def test_fixture_bundle_is_verified_with_exit_zero(self) -> None:
        code, out, _ = run(["verify-bundle", str(BUNDLE), "--trust", str(TRUST)])
        self.assertEqual(code, 0)
        self.assertIn("signature    valid", out)
        self.assertIn("exit_status  0", out)

    def test_json_output_is_one_canonical_object(self) -> None:
        code, out, _ = run(["verify-bundle", str(BUNDLE), "--trust", str(TRUST), "--json"])
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(document["exit_status"], 0)
        self.assertTrue(out.endswith("\n") and out.count("\n") == 1)

    def test_tampered_bundle_is_invalid_with_exit_two(self) -> None:
        target = self.scratch / "bundle"
        shutil.copytree(BUNDLE, target)
        path = target / "records" / "actions" / "000001.json"
        path.write_bytes(path.read_bytes().replace(b'"adapter_version":"', b'"adapter_version":"q', 1))
        code, out, _ = run(["verify-bundle", str(target), "--trust", str(TRUST)])
        self.assertEqual(code, 2)
        self.assertIn("schema       invalid", out)

    def test_bundle_with_no_trusted_key_is_unknown_with_exit_three(self) -> None:
        empty_trust = self.scratch / "empty.toml"
        empty_trust.write_text("# no keys\n", encoding="utf-8")
        code, out, _ = run(["verify-bundle", str(BUNDLE), "--trust", str(empty_trust)])
        self.assertEqual(code, 3)
        self.assertIn("KEY_TRUST_MISSING", out)

    def test_missing_bundle_file_is_a_fault_with_exit_five(self) -> None:
        code, _, err = run(["verify-bundle", str(self.scratch / "absent"), "--trust", str(TRUST)])
        self.assertEqual(code, 5)
        self.assertIn("error:", err)

    def unsigned_bundle(self) -> Path:
        target = self.scratch / "unsigned"
        shutil.copytree(BUNDLE, target)
        manifest = json.loads((target / "manifest.json").read_bytes())
        manifest["signature"] = None
        (target / "manifest.json").write_bytes(oags_verify.oc.jcs(manifest))
        return target

    def test_unsigned_bundle_is_zero_only_without_the_policy_flag(self) -> None:
        target = self.unsigned_bundle()
        code, out, _ = run(["verify-bundle", str(target), "--trust", str(TRUST)])
        self.assertEqual(code, 0)
        self.assertIn("signature    not_applicable", out)
        code, out, _ = run(["verify-bundle", str(target), "--trust", str(TRUST), "--require-trusted-signature"])
        self.assertEqual(code, 2)
        self.assertIn("signature    invalid (SIGNATURE_INVALID)", out)

    def test_policy_flag_accepts_a_trusted_signature_and_keeps_untrusted_at_three(self) -> None:
        code, _, _ = run(["verify-bundle", str(BUNDLE), "--trust", str(TRUST), "--require-trusted-signature"])
        self.assertEqual(code, 0)
        empty_trust = self.scratch / "empty.toml"
        empty_trust.write_text("# no keys\n", encoding="utf-8")
        code, _, _ = run(["verify-bundle", str(BUNDLE), "--trust", str(empty_trust), "--require-trusted-signature"])
        self.assertEqual(code, 3)

    def test_symlink_inside_the_bundle_is_a_fault(self) -> None:
        target = self.scratch / "bundle"
        shutil.copytree(BUNDLE, target)
        record = target / "records" / "tasks" / "000001.json"
        outside = self.scratch / "outside.json"
        outside.write_bytes(record.read_bytes())
        record.unlink()
        os.symlink(outside, record)
        code, _, err = run(["verify-bundle", str(target), "--trust", str(TRUST)])
        self.assertEqual(code, 5)
        self.assertIn("error:", err)

    def write_use(self, record: dict) -> Path:
        use = self.scratch / "use.json"
        use.write_text(json.dumps(record), encoding="utf-8")
        return use

    def test_use_without_consumed_nonces_is_malformed(self) -> None:
        use = self.write_use({"now": "2026-09-16T12:30:00.000+00:00", "presented_digest": REQUIRED_DIGEST})
        code, out, err = run(["verify-binding", str(self.binding), "--digest", REQUIRED_DIGEST, "--use", str(use)])
        self.assertEqual(code, 5)
        self.assertEqual(out, "")
        self.assertIn("consumed_nonces", err)

    def test_use_with_a_time_without_an_offset_is_malformed(self) -> None:
        for now in ("2026-09-16T12:30:00.000", "2026-09-16T12:30:00+00:00", "yesterday"):
            with self.subTest(now=now):
                use = self.write_use({"now": now, "presented_digest": REQUIRED_DIGEST, "consumed_nonces": []})
                code, out, err = run(
                    ["verify-binding", str(self.binding), "--digest", REQUIRED_DIGEST, "--use", str(use)]
                )
                self.assertEqual(code, 5)
                self.assertEqual(out, "")
                self.assertIn("offset", err)

    def test_use_inside_its_window_is_accepted(self) -> None:
        use = self.write_use({"now": "2026-09-16T12:30:00.000+00:00", "presented_digest": REQUIRED_DIGEST,
                              "consumed_nonces": []})
        code, out, _ = run(["verify-binding", str(self.binding), "--digest", REQUIRED_DIGEST, "--use", str(use)])
        self.assertEqual(code, 0)
        self.assertIn("accepted", out)

    def test_binding_with_the_bound_digest_is_accepted(self) -> None:
        code, out, _ = run(["verify-binding", str(self.binding), "--digest", REQUIRED_DIGEST])
        self.assertEqual(code, 0)
        self.assertIn("accepted", out)

    def test_binding_with_another_digest_is_refused(self) -> None:
        other = "sha-256:" + "0" * 64
        code, out, _ = run(["verify-binding", str(self.binding), "--digest", other, "--json"])
        self.assertEqual(code, 2)
        document = json.loads(out)
        self.assertEqual(document["reason"], "APPROVAL_DIGEST_MISMATCH")

    def test_expired_use_is_refused(self) -> None:
        use = self.scratch / "use.json"
        use.write_text(
            json.dumps({"now": "2026-09-16T13:00:00.000+00:00", "presented_digest": REQUIRED_DIGEST,
                        "consumed_nonces": []}),
            encoding="utf-8",
        )
        code, out, _ = run(["verify-binding", str(self.binding), "--digest", REQUIRED_DIGEST, "--use", str(use)])
        self.assertEqual(code, 2)
        self.assertIn("APPROVAL_EXPIRED", out)

    def test_consumed_nonce_is_refused(self) -> None:
        use = self.scratch / "use.json"
        use.write_text(
            json.dumps({"now": "2026-09-16T12:30:00.000+00:00", "presented_digest": REQUIRED_DIGEST,
                        "consumed_nonces": ["nonce|approval:7"]}),
            encoding="utf-8",
        )
        code, out, _ = run(["verify-binding", str(self.binding), "--digest", REQUIRED_DIGEST, "--use", str(use)])
        self.assertEqual(code, 2)
        self.assertIn("APPROVAL_CONSUMED", out)

    def test_unreadable_binding_is_a_fault(self) -> None:
        broken = self.scratch / "broken.json"
        broken.write_text('{"a":1,"a":2}', encoding="utf-8")
        code, _, err = run(["verify-binding", str(broken), "--digest", REQUIRED_DIGEST])
        self.assertEqual(code, 5)
        self.assertIn("error:", err)


def load_tests(loader, tests, pattern):  # noqa: ANN001 - unittest protocol
    return loader.loadTestsFromTestCase(ReferenceVerifierTests)


if __name__ == "__main__":
    unittest.main()
