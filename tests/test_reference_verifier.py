# SPDX-License-Identifier: Apache-2.0
"""Runs the reference verifier tests as part of the repository suite."""

from __future__ import annotations

from pathlib import Path

VERIFIER = Path(__file__).resolve().parents[1] / "implementations" / "reference-verifier"


def load_tests(loader, tests, pattern):  # noqa: ANN001 - unittest protocol
    tests.addTests(loader.discover(str(VERIFIER), pattern="test_*.py", top_level_dir=str(VERIFIER)))
    return tests
