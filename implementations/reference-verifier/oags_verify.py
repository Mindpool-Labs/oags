#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference offline verifier for OAGS v1 evidence bundles and approval bindings.

A third party can use this command to check an exported evidence bundle or an approval binding.
It opens no socket, reads no clock, and needs no network. The caller passes every time value
and every trusted key. The command is a thin layer over the primitives in
conformance/oags_conformance.py, so both tools agree by construction.

Commands:

  verify-bundle   <bundle-dir> --trust <keys.toml> [--require-trusted-signature] [--json]
  verify-binding  <binding.json> --digest <sha-256:hex> [--use <use.json>] [--json]

Exit status for verify-bundle follows the evidence bundle document: 0 verified, 2 invalid,
3 signed by an untrusted key, 4 unsupported schema major version, 5 unreadable or unsafe input.
An unsigned bundle has status 0 unless --require-trusted-signature is given. With that flag,
status 0 needs a valid signature from a trusted key, and an unsigned bundle has status 2.

Exit status for verify-binding: 0 accepted, 2 refused, 5 unreadable or malformed input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

HERE = Path(__file__).resolve()
REPO = HERE.parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from conformance import oags_conformance as oc  # noqa: E402


def _read_json(path: Path) -> Any:
    try:
        return oc.parse_strict(oc._read_regular(path, oc.MAX_INPUT_BYTES))
    except (OSError, oc.ConformanceError, oc.BundleFault) as error:
        raise oc.BundleFault(f"cannot read {path.name}: {error}") from error


def _print_bundle(result: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        sys.stdout.write(oc.jcs(result).decode("utf-8") + "\n")
        return
    for axis, row in result["axes"].items():
        reason = f" ({row['reason']})" if row["reason"] else ""
        sys.stdout.write(f"{axis:<13}{row['result']}{reason}: {row['detail']}\n")
    sys.stdout.write(f"exit_status  {result['exit_status']}\n")


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    trust = oc.load_trust(args.trust)
    result = oc.verify_bundle(args.bundle, trust, require_trusted_signature=args.require_trusted_signature)
    _print_bundle(result, args.json)
    return int(result["exit_status"])


def _read_use(path: Path) -> Dict[str, Any]:
    """Reads a use record. Each member is required, and the time must carry an explicit offset."""
    use = _read_json(path)
    try:
        oc.check_use_record(use)
    except oc.ConformanceError as error:
        raise oc.BundleFault(f"malformed use record {path.name}: {error.detail}") from error
    return use


def cmd_verify_binding(args: argparse.Namespace) -> int:
    binding = _read_json(args.binding)
    if not isinstance(binding, dict):
        raise oc.BundleFault("the binding file does not hold an object")
    use = _read_use(args.use) if args.use is not None else None
    try:
        digest = oc.check_binding(binding, args.digest)
        if use is not None:
            oc.check_approval_use(binding, digest, use)
    except oc.ConformanceError as error:
        report = {"accepted": False, "reason": error.reason, "detail": error.detail}
        _print_result(report, args.json)
        return 2
    report = {"accepted": True, "binding_digest": digest, "reason": None, "detail": "binding verified"}
    _print_result(report, args.json)
    return 0


def _print_result(report: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        sys.stdout.write(oc.jcs(report).decode("utf-8") + "\n")
        return
    status = "accepted" if report["accepted"] else "refused"
    reason = f" ({report['reason']})" if report["reason"] else ""
    sys.stdout.write(f"{status}{reason}: {report['detail']}\n")
    if report.get("binding_digest"):
        sys.stdout.write(f"binding_digest {report['binding_digest']}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Offline verifier for OAGS v1 evidence and approvals")
    sub = parser.add_subparsers(dest="command", required=True)

    bundle = sub.add_parser("verify-bundle", help="verify an evidence bundle directory")
    bundle.add_argument("bundle", type=Path, help="the bundle directory")
    bundle.add_argument("--trust", type=Path, required=True, help="flat TOML trust table of public keys")
    bundle.add_argument(
        "--require-trusted-signature",
        action="store_true",
        help="refuse an unsigned bundle: status 0 needs a valid signature from a trusted key",
    )
    bundle.add_argument("--json", action="store_true", help="write the result as RFC 8785 JSON")
    bundle.set_defaults(handler=cmd_verify_bundle)

    binding = sub.add_parser("verify-binding", help="verify an approval binding against its digest")
    binding.add_argument("binding", type=Path, help="the ApprovalBindingV1 JSON file")
    binding.add_argument("--digest", required=True, help="the binding digest that the approval names")
    binding.add_argument("--use", type=Path, help="use record with the required members now, presented_digest, consumed_nonces")
    binding.add_argument("--json", action="store_true", help="write the result as RFC 8785 JSON")
    binding.set_defaults(handler=cmd_verify_binding)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except oc.UnsupportedBundle as error:
        sys.stderr.write(f"error: {error}\n")
        return 4
    except (oc.BundleFault, oc.ConformanceError, OSError) as error:
        sys.stderr.write(f"error: {error}\n")
        return 5


if __name__ == "__main__":
    sys.exit(main())
