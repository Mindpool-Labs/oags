#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks that the OAGS repository carries only public, vendor-neutral text.

The check reads every text file in the repository, except the .git directory and this script.
It prints one line for each match and exits with status 1 when any rule matches.

Run it from any directory:

    python3 scripts/public_boundary_check.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import List, Tuple

REPO = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "__pycache__"}
SKIP_FILES = {"public_boundary_check.py"}
SKIP_SUFFIXES = {".pyc", ".png", ".jpg", ".gif", ".ico", ".zip", ".gz"}

RULES: List[Tuple[str, str]] = [
    (r"Neuron\s?Edge", "a commercial product name"),
    (r"Mindpool(?!-Labs/)", "an organization name outside a public repository path"),
    (r"Infra\s?stacks", "a private employer name"),
    (r"\b(?:LP-[1-4]|P-0[1-9]|S[1-5]|B[1-6])\b", "an internal milestone identifier"),
    (r"\bpricing\b|\$\s?[0-9]", "pricing text"),
    (r"/Users/|/home/[a-z]|[A-Za-z]:\\\\Users", "a local file path"),
    (r"superpowers|REPOSITORY-MAP|mindpool\.io|Commercial/|Opensource/", "a private repository path"),
    (r"[Ii]nternal[- ]voice|Voice: inside|review round|[Ss]everity rating", "internal review vocabulary"),
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:com|io|org|net|dev)\b", "an email address"),
]
COMPILED = [(re.compile(pattern), label) for pattern, label in RULES]


def text_files(root: Path) -> List[Path]:
    found: List[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.name in SKIP_FILES or path.suffix in SKIP_SUFFIXES:
            continue
        found.append(path)
    return found


def scan(root: Path = REPO) -> List[str]:
    problems: List[str] = []
    for path in text_files(root):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            problems.append(f"{path.relative_to(root)}: not UTF-8 text")
            continue
        for number, line in enumerate(lines, start=1):
            for regex, label in COMPILED:
                if regex.search(line):
                    problems.append(f"{path.relative_to(root)}:{number}: {label}")
    return problems


def main() -> int:
    problems = scan(REPO)
    for problem in problems:
        print(problem)
    if problems:
        print(f"public boundary check failed: {len(problems)} match(es)")
        return 1
    print("public boundary check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
