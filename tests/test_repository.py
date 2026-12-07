# SPDX-License-Identifier: Apache-2.0
"""Repository-level checks: required files, the public boundary, and the quickstart demo."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import public_boundary_check  # noqa: E402

REQUIRED_FILES = [
    "LICENSE", "SPEC-LICENSE.md", "DCO", "CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "SECURITY.md",
    "MAINTAINERS.md", "CHARTER.md", "GOVERNANCE.md", "README.md", ".gitignore",
    "docs/LF-PROPOSAL.md", "docs/USE-CASES.md",
    "spec/01-authority-and-state-machine.md", "spec/02-cryptographic-approval-binding.md",
    "spec/03-tamper-evident-evidence-bundle.md", "spec/04-external-coordinator-protocol.md",
    "spec/05-substrate-interfaces-and-conformance.md",
    "schemas/v1/task-authority.schema.json", "schemas/v1/approval-binding.schema.json",
    "schemas/v1/evidence-bundle-manifest.schema.json", "schemas/v1/coordinator-protocol.schema.json",
    "schemas/v1/substrate-admission.schema.json", "schemas/v1/conformance-report.schema.json",
    "conformance/oags_conformance.py", "conformance/vectors/oags-v1-vectors.json",
    "conformance/tests/test_oags_conformance.py", "examples/quickstart-demo/README.md",
    "examples/quickstart-demo/run_demo.py", "implementations/README.md",
    "implementations/reference-verifier/oags_verify.py", ".github/workflows/conformance.yml",
]


class RepositoryTests(unittest.TestCase):
    def test_required_files_exist(self) -> None:
        missing = [name for name in REQUIRED_FILES if not (REPO / name).is_file()]
        self.assertEqual(missing, [])

    def test_public_boundary_is_clean(self) -> None:
        self.assertEqual(public_boundary_check.scan(REPO), [])

    def test_boundary_checker_flags_a_private_path(self) -> None:
        leak = "see " + "/" + "Users/" + "someone/notes.md"
        with tempfile.TemporaryDirectory() as scratch:
            (Path(scratch) / "doc.md").write_text(leak + "\n", encoding="utf-8")
            problems = public_boundary_check.scan(Path(scratch))
        self.assertEqual(len(problems), 1)
        self.assertIn("local file path", problems[0])

    def test_quickstart_demo_passes(self) -> None:
        result = subprocess.run(
            [sys.executable, str(REPO / "examples" / "quickstart-demo" / "run_demo.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ALL CHECKS PASSED", result.stdout)


if __name__ == "__main__":
    unittest.main()
