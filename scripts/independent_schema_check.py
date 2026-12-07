#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks the OAGS schemas with an independent JSON Schema validator.

The reference runner uses only the standard library. This script uses the third-party
`jsonschema` package, which CI installs. It checks three things:

  1. Every schema is valid Draft 2020-12.
  2. Every positive schema vector validates, and every negative one fails.
  3. A conformance report from the reference runner validates against its schema.

Run it from any directory, after installing `jsonschema`:

    python3 scripts/independent_schema_check.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

try:
    import jsonschema
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover - exercised only without the optional package
    print("the jsonschema package is required: python3 -m pip install jsonschema")
    sys.exit(2)

from conformance import oags_conformance as oc  # noqa: E402


def validator_for(name: str, definition: str | None) -> Draft202012Validator:
    schema = json.loads((REPO / "schemas" / "v1" / f"{name}.schema.json").read_text(encoding="utf-8"))
    if definition is None:
        return Draft202012Validator(schema)
    return Draft202012Validator({"$ref": "#/$defs/" + definition, "$defs": schema["$defs"]})


def main() -> int:
    failures = []
    for name in oc.SCHEMA_NAMES:
        schema = json.loads((REPO / "schemas" / "v1" / f"{name}.schema.json").read_text(encoding="utf-8"))
        try:
            Draft202012Validator.check_schema(schema)
        except jsonschema.exceptions.SchemaError as error:
            failures.append(f"schema {name} is not valid Draft 2020-12: {error.message}")

    document = json.loads((REPO / "conformance" / "vectors" / "oags-v1-vectors.json").read_text(encoding="utf-8"))
    checked = 0
    for vector in document["vectors"]:
        if vector["kind"] != "schema":
            continue
        checked += 1
        validator = validator_for(vector["schema"], vector.get("def"))
        valid = validator.is_valid(vector["instance"])
        if valid != (vector["expect"] == "pass"):
            failures.append(f"{vector['id']} ({vector['name']}): independent result is {valid}")

    report = oc.verify_offline()
    report_validator = validator_for("conformance-report", None)
    for error in report_validator.iter_errors(report):
        failures.append(f"conformance report: {error.message}")

    for failure in failures:
        print(failure)
    if failures:
        print(f"independent schema check failed: {len(failures)} problem(s)")
        return 1
    print(f"independent schema check passed: {checked} schema vectors, 6 schemas, 1 report")
    return 0


if __name__ == "__main__":
    sys.exit(main())
