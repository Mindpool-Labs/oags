#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""OAGS v1 offline conformance runner.

The runner uses the Python 3 standard library only. It works offline and opens no socket.

It implements the primitives that the five OAGS specifications name:

  * RFC 8785 canonical JSON (JCS) and a strict JSON reader,
  * a JSON Schema subset validator that refuses every keyword it does not implement,
  * Ed25519 (RFC 8032, strict verification) and ES256 (P-256, DER form),
  * the task and action state machines, the integer budget ledger, and the dispatch marker rule,
  * approval binding digests, approval use checks, and display-safe text,
  * WebAuthn assertion checks, self-acceptance refusal,
  * the evidence bundle verifier (manifest, record files, chain file, signature),
  * RFC 9421 coordinator request signing and verification, and envelope mapping,
  * substrate admission freshness and the broker separation rule.

Subcommands:
  verify-offline   Check the six v1 schemas, run every OAGS-V vector, and report per test case.
  verify-bundle    Verify one evidence bundle directory against a trust file. With
                   --require-trusted-signature, an unsigned bundle is refused with status 2.

Every verify-offline run writes a deterministic oags-conformance-report-v1 JSON report.
Exit status: 0 conformant, 1 not conformant, 2 usage or configuration error.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import shutil
import re
import stat
import sys
import tomllib
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

OAGS_VERSION = "1.0.0-draft"
REPORT_FORMAT = "oags-conformance-report-v1"
RUNNER_NAME = "oags_conformance.py"

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "schemas" / "v1"
VECTORS_PATH = ROOT / "conformance" / "vectors" / "oags-v1-vectors.json"
BUNDLE_FIXTURE_ROOT = ROOT / "conformance" / "vectors" / "bundles"
SCHEMA_BASE = "https://oags.dev/schemas/v1/"
SCHEMA_NAMES = (
    "task-authority",
    "approval-binding",
    "evidence-bundle-manifest",
    "coordinator-protocol",
    "substrate-admission",
    "conformance-report",
)

MAX_INTEGER = 9_007_199_254_740_991
MAX_RECORD_BYTES = 1 << 20
MAX_MANIFEST_BYTES = 64 << 20
MAX_CHAIN_BYTES = 1 << 30
MAX_INPUT_BYTES = 16 << 20
MAX_RECORD_FILES = 100_000
MAX_TOTAL_RECORD_BYTES = 1 << 30
MAX_CHAIN_ROWS = 250_000
MAX_CHAIN_ROW_BYTES = 1 << 20

# Domain labels. The values are frozen. They match the Task Runtime v0.2.1 wire form, so the
# golden values in this suite verify against that implementation without change.
BINDING_DOMAIN = "task-runtime.approval-binding"
ENTRY_DOMAIN = "task-runtime.evidence-entry"
MANIFEST_DOMAIN = "task-runtime.evidence-bundle-manifest"
BUNDLE_SIGNING_TAG = "task-runtime/evidence-bundle/v1"
COORDINATOR_TAG = "task-runtime-coordinator-v1"
RFC9421_COVERED = '("@method" "@authority" "@path" "@query" "content-digest")'
RFC9421_MAX_WINDOW = 60

REASON_CODES = frozenset(
    {
        "INPUT_AMBIGUOUS",
        "UNKNOWN_SECURITY_FIELD",
        "BUDGET_UNAVAILABLE",
        "PRICE_UNKNOWN",
        "USAGE_BOUND_UNENFORCEABLE",
        "APPROVAL_DIGEST_MISMATCH",
        "APPROVAL_EXPIRED",
        "APPROVAL_CONSUMED",
        "STATEMENT_INVALID",
        "CREDENTIAL_UNACCEPTED",
        "CREDENTIAL_UNTRUSTED",
        "PROFILE_EVIDENCE_STALE",
        "PROFILE_INCOMPATIBLE",
        "COORDINATOR_UNAVAILABLE",
        "COORDINATOR_AUTH_REJECTED",
        "COORDINATOR_REFUSED",
        "COORDINATOR_DENIED",
        "AUTH_ROLE_DENIED",
        "CONTENT_EXPOSED",
        "KEY_TRUST_MISSING",
        "SIGNATURE_INVALID",
        "GAPS_NOT_MARKED",
    }
)

TASK_STATES = (
    "created",
    "ready",
    "running",
    "paused_approval",
    "paused_dependency",
    "reconcile_needed",
    "succeeded",
    "failed",
    "cancelled",
)
ACTION_STATES = (
    "proposed",
    "approval_pending",
    "ready",
    "intent_recorded",
    "dispatching",
    "acknowledged",
    "reconcile_needed",
    "known_no_effect",
    "succeeded",
    "failed",
    "denied",
    "cancelled",
)
EVIDENCE_KINDS = (
    "tasks",
    "actions",
    "receipts",
    "approvals",
    "grants",
    "context_refs",
    "placements",
    "admission_evidence",
    "leases",
    "profiles",
    "acceptances",
    "policies",
)
SHARED_KINDS = frozenset({"profiles", "acceptances", "policies"})
ROW_DOMAIN_KINDS = frozenset(
    {
        "tasks",
        "actions",
        "receipts",
        "approvals",
        "grants",
        "context_refs",
        "placements",
        "profiles",
        "policies",
    }
)
RECORD_DOMAINS = {
    "acceptances": "task-runtime.record.execution-profile-acceptance",
    "admission_evidence": "task-runtime.record.execution-admission-evidence",
    "leases": "task-runtime.record.execution-lease",
}


class ConformanceError(Exception):
    """A check failed. The reason is a stable OAGS reason code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


class BundleFault(Exception):
    """Exit status 5: an unreadable, oversized, malformed, or unsafe input."""


class UnsupportedBundle(Exception):
    """Exit status 4: a schema major version or a digest form that this reader does not know."""


# ---------------------------------------------------------------------------
# RFC 8785 canonical JSON and strict JSON reading
# ---------------------------------------------------------------------------

_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _quote(text: str) -> str:
    out = ['"']
    for char in text:
        if char in _ESCAPES:
            out.append(_ESCAPES[char])
        elif ord(char) < 0x20:
            out.append("\\u%04x" % ord(char))
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _es6_number(value: float) -> str:
    """Formats a finite double as ECMAScript Number.prototype.toString does (RFC 8785 section 3.2.2.3)."""
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    text = repr(abs(value))
    if "e" in text:
        mantissa, exponent_text = text.split("e")
        exponent = int(exponent_text)
    else:
        mantissa, exponent = text, 0
    if "." in mantissa:
        whole, fraction = mantissa.split(".")
    else:
        whole, fraction = mantissa, ""
    digits = (whole + fraction).lstrip("0")
    point = len(whole) + exponent
    leading = len(whole + fraction) - len((whole + fraction).lstrip("0"))
    point -= leading
    digits = digits.rstrip("0") or "0"
    k = len(digits)
    n = point
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        exp = n - 1
        exp_sign = "+" if exp >= 0 else "-"
        if k == 1:
            body = digits + "e" + exp_sign + str(abs(exp))
        else:
            body = digits[0] + "." + digits[1:] + "e" + exp_sign + str(abs(exp))
    return sign + body


def _encode(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_INTEGER:
            raise ConformanceError("INPUT_AMBIGUOUS", "integer outside the exact range")
        return str(value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ConformanceError("INPUT_AMBIGUOUS", "non-finite number")
        return _es6_number(value)
    if isinstance(value, str):
        return _quote(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise ConformanceError("INPUT_AMBIGUOUS", "object key is not text")
        try:
            keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        except UnicodeEncodeError as error:
            raise ConformanceError("INPUT_AMBIGUOUS", "lone surrogate in an object key") from error
        return "{" + ",".join(_quote(key) + ":" + _encode(value[key]) for key in keys) + "}"
    raise ConformanceError("INPUT_AMBIGUOUS", "value has no JSON form")


def jcs(value: Any) -> bytes:
    """Returns the RFC 8785 bytes of a JSON value. Integers must be exact in binary64."""
    text = _encode(value)
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ConformanceError("INPUT_AMBIGUOUS", "lone surrogate in text") from error


def _no_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConformanceError("INPUT_AMBIGUOUS", "duplicate object member")
        result[key] = value
    return result


def _refuse_constant(name: str) -> Any:
    raise ConformanceError("INPUT_AMBIGUOUS", "non-JSON constant " + name)


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ConformanceError("INPUT_AMBIGUOUS", "number is outside the binary64 range")
    return value


def parse_strict(data: bytes | str) -> Any:
    """Reads JSON text and refuses duplicate members, non-JSON constants, and non-finite numbers."""
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_refuse_constant,
            parse_float=_finite_float,
        )
    except ConformanceError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ConformanceError("INPUT_AMBIGUOUS", "text is not strict JSON") from error


def parse_canonical(data: bytes) -> Any:
    """Reads JSON and requires the bytes to be the RFC 8785 form of the value."""
    value = parse_strict(data)
    if jcs(value) != data:
        raise ConformanceError("INPUT_AMBIGUOUS", "bytes are not canonical")
    return value


def sha256_digest(data: bytes) -> str:
    return "sha-256:" + hashlib.sha256(data).hexdigest()


def domain_digest(value: Dict[str, Any], domain: str) -> str:
    """Returns the digest of an object with the domain member added (the record and manifest form)."""
    return sha256_digest(jcs({**value, "domain": domain}))


def base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_decode(text: str) -> bytes:
    if "=" in text or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ConformanceError("INPUT_AMBIGUOUS", "not unpadded base64url")
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded)


# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032). Strict verification: canonical encodings, S below L, no small-order keys.
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1, 1, 0)


def _ed_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e, f, g, h = (b - a), (d - c), (d + c), (b + a)
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _ed_mul(scalar: int, point: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        scalar >>= 1
    return result


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _ed_encode(point: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _P - 2, _P)
    x_affine = x * z_inv % _P
    y_affine = y * z_inv % _P
    return (y_affine | ((x_affine & 1) << 255)).to_bytes(32, "little")


def _ed_decode(data: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    point = (x, y, 1, x * y % _P)
    if _ed_encode(point) != data:
        return None
    return point


_BASE_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE_X = _recover_x(_BASE_Y, 0)
_BASE = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % _P)


def _small_order(point: Tuple[int, int, int, int]) -> bool:
    x, y, z, _ = _ed_mul(8, point)
    return x % _P == 0 and (y - z) % _P == 0


def ed25519_strict_key(public_key: bytes) -> bool:
    """Returns true when the key is a canonical, non-small-order Ed25519 point."""
    point = _ed_decode(public_key)
    return point is not None and not _small_order(point)


def _expand_seed(seed: bytes) -> Tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("an Ed25519 seed is 32 bytes")
    scalar, _ = _expand_seed(seed)
    return _ed_encode(_ed_mul(scalar, _BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    scalar, prefix = _expand_seed(seed)
    public = _ed_encode(_ed_mul(scalar, _BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_point = _ed_encode(_ed_mul(r, _BASE))
    k = int.from_bytes(hashlib.sha512(r_point + public + message).digest(), "little") % _L
    s = (r + k * scalar) % _L
    return r_point + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strict Ed25519 verification. Every malformed input returns False."""
    if len(signature) != 64:
        return False
    a_point = _ed_decode(public_key)
    r_point = _ed_decode(signature[:32])
    if a_point is None or r_point is None or _small_order(a_point) or _small_order(r_point):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    left = _ed_encode(_ed_mul(s, _BASE))
    right = _ed_encode(_ed_add(r_point, _ed_mul(k, a_point)))
    return left == right


# ---------------------------------------------------------------------------
# ES256 (ECDSA P-256 with SHA-256). Only the ASN.1 DER signature form and the uncompressed point.
# ---------------------------------------------------------------------------

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _p256_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P256_P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) % _P256_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P256_P) % _P256_P
    x3 = (slope * slope - x1 - x2) % _P256_P
    y3 = (slope * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _p256_mul(scalar: int, point: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    result: Optional[Tuple[int, int]] = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _p256_add(result, addend)
        addend = _p256_add(addend, addend)
        scalar >>= 1
    return result


def _p256_point_ok(point: Tuple[int, int]) -> bool:
    x, y = point
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _der_integer(data: bytes, offset: int) -> Tuple[int, int]:
    if offset + 2 > len(data) or data[offset] != 0x02:
        raise ValueError("not an INTEGER")
    length = data[offset + 1]
    start = offset + 2
    body = data[start : start + length]
    if length == 0 or len(body) != length or length > 33:
        raise ValueError("bad INTEGER length")
    if body[0] & 0x80:
        raise ValueError("negative INTEGER")
    if length > 1 and body[0] == 0 and not (body[1] & 0x80):
        raise ValueError("non-minimal INTEGER")
    return int.from_bytes(body, "big"), start + length


def es256_verify(public_point: bytes, message: bytes, der_signature: bytes) -> bool:
    """Verifies an ES256 signature in DER form against an uncompressed P-256 point."""
    if len(public_point) != 65 or public_point[0] != 0x04:
        return False
    point = (int.from_bytes(public_point[1:33], "big"), int.from_bytes(public_point[33:], "big"))
    if not _p256_point_ok(point):
        return False
    try:
        if len(der_signature) < 8 or der_signature[0] != 0x30 or der_signature[1] != len(der_signature) - 2:
            return False
        r, offset = _der_integer(der_signature, 2)
        s, offset = _der_integer(der_signature, offset)
        if offset != len(der_signature):
            return False
    except (ValueError, IndexError):
        return False
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _P256_N)
    u1 = e * w % _P256_N
    u2 = r * w % _P256_N
    result = _p256_add(_p256_mul(u1, _P256_G), _p256_mul(u2, point))
    return result is not None and result[0] % _P256_N == r


# ---------------------------------------------------------------------------
# JSON Schema subset (draft 2020-12). Unknown keywords are refused, never ignored.
# ---------------------------------------------------------------------------

_ANNOTATIONS = frozenset({"$schema", "$id", "$defs", "title", "description", "$comment", "examples", "default"})
_VALIDATION = frozenset(
    {
        "$ref",
        "type",
        "enum",
        "const",
        "pattern",
        "required",
        "properties",
        "additionalProperties",
        "items",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "oneOf",
        "anyOf",
        "allOf",
        "not",
    }
)


class SchemaError(Exception):
    """A schema uses a keyword or form that this validator does not implement."""


def _check_keywords(schema: Any) -> None:
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        raise SchemaError("a schema must be an object or a boolean")
    for key in schema:
        if key not in _ANNOTATIONS and key not in _VALIDATION:
            raise SchemaError("unsupported keyword " + key)
    for key in ("properties", "$defs"):
        for sub in schema.get(key, {}).values():
            _check_keywords(sub)
    if "additionalProperties" in schema and isinstance(schema["additionalProperties"], dict):
        _check_keywords(schema["additionalProperties"])
    for key in ("items", "not"):
        if key in schema:
            _check_keywords(schema[key])
    for key in ("oneOf", "anyOf", "allOf"):
        for sub in schema.get(key, []):
            _check_keywords(sub)


_SCHEMA_CACHE: Dict[str, Any] = {}


def load_schema(name: str) -> Dict[str, Any]:
    if name not in SCHEMA_NAMES:
        raise SchemaError("unknown schema " + name)
    if name not in _SCHEMA_CACHE:
        path = SCHEMA_DIR / (name + ".schema.json")
        schema = parse_strict(path.read_bytes())
        _check_keywords(schema)
        _SCHEMA_CACHE[name] = schema
    return _SCHEMA_CACHE[name]


def _resolve(root: Any, ref: str) -> Any:
    if not ref.startswith("#/"):
        raise SchemaError("only local references are supported")
    node = root
    for part in ref[2:].split("/"):
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node


def _type_ok(instance: Any, name: str) -> bool:
    if name == "object":
        return isinstance(instance, dict)
    if name == "array":
        return isinstance(instance, list)
    if name == "string":
        return isinstance(instance, str)
    if name == "boolean":
        return isinstance(instance, bool)
    if name == "null":
        return instance is None
    if name == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if name == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    raise SchemaError("unknown type " + name)


def validate(instance: Any, schema: Any, root: Any, path: str = "") -> List[Tuple[str, str]]:
    """Returns the list of (kind, message) errors. Kind is additionalProperties or validation."""
    errors: List[Tuple[str, str]] = []
    if schema is True or schema == {}:
        return errors
    if schema is False:
        return [("validation", path + ": no value is allowed")]
    if "$ref" in schema:
        errors += validate(instance, _resolve(root, schema["$ref"]), root, path)
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(instance, name) for name in names):
            errors.append(("validation", path + ": wrong type"))
            return errors
    if "const" in schema and jcs(instance) != jcs(schema["const"]):
        errors.append(("validation", path + ": not the constant"))
    if "enum" in schema and not any(jcs(instance) == jcs(option) for option in schema["enum"]):
        errors.append(("validation", path + ": not in the enum"))
    if isinstance(instance, str):
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(("validation", path + ": pattern does not match"))
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(("validation", path + ": too short"))
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(("validation", path + ": too long"))
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(("validation", path + ": below the minimum"))
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(("validation", path + ": above the maximum"))
    if isinstance(instance, dict):
        for name in schema.get("required", []):
            if name not in instance:
                errors.append(("validation", path + "/" + name + ": required member is missing"))
        props = schema.get("properties", {})
        for name, value in instance.items():
            if name in props:
                errors += validate(value, props[name], root, path + "/" + name)
            elif "additionalProperties" in schema:
                extra = schema["additionalProperties"]
                if extra is False:
                    errors.append(("additionalProperties", path + "/" + name + ": unknown member"))
                elif isinstance(extra, dict):
                    errors += validate(value, extra, root, path + "/" + name)
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(("validation", path + ": too few items"))
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(("validation", path + ": too many items"))
        if schema.get("uniqueItems") and len({jcs(item) for item in instance}) != len(instance):
            errors.append(("validation", path + ": items are not unique"))
        if "items" in schema:
            for index, item in enumerate(instance):
                errors += validate(item, schema["items"], root, f"{path}/{index}")
    if "allOf" in schema:
        for sub in schema["allOf"]:
            errors += validate(instance, sub, root, path)
    if "anyOf" in schema:
        if not any(not validate(instance, sub, root, path) for sub in schema["anyOf"]):
            errors.append(("validation", path + ": no alternative matches"))
    if "oneOf" in schema:
        matches = sum(1 for sub in schema["oneOf"] if not validate(instance, sub, root, path))
        if matches != 1:
            errors.append(("validation", path + ": exactly one alternative must match"))
    if "not" in schema and not validate(instance, schema["not"], root, path):
        errors.append(("validation", path + ": the negated schema matches"))
    return errors


def schema_errors(name: str, instance: Any) -> List[Tuple[str, str]]:
    schema = load_schema(name)
    return validate(instance, schema, schema)


def reason_for_schema_errors(errors: Sequence[Tuple[str, str]]) -> str:
    if any(kind == "additionalProperties" for kind, _ in errors):
        return "UNKNOWN_SECURITY_FIELD"
    return "INPUT_AMBIGUOUS"


# ---------------------------------------------------------------------------
# Task and action state machines (OAGS v1 transition tables)
# ---------------------------------------------------------------------------

TASK_EVENTS = (
    "validated",
    "start",
    "approval_required",
    "approval_stored",
    "dependency_lost",
    "dependency_restored",
    "outcome_ambiguous",
    "reconciled",
    "succeeded",
    "failed",
    "cancel_requested",
)


def task_transition(state: str, event: Dict[str, Any]) -> str:
    """Applies one task event. An event that the table does not list is refused."""
    kind = event.get("type")
    if state not in TASK_STATES or kind not in TASK_EVENTS:
        raise ConformanceError("INPUT_AMBIGUOUS", "unknown task state or event")
    simple = {
        ("created", "validated"): "ready",
        ("ready", "start"): "running",
        ("running", "approval_required"): "paused_approval",
        ("paused_approval", "approval_stored"): "running",
        ("running", "dependency_lost"): "paused_dependency",
        ("paused_dependency", "dependency_restored"): "running",
        ("running", "succeeded"): "succeeded",
        ("running", "failed"): "failed",
    }
    if (state, kind) in simple:
        return simple[(state, kind)]
    if kind == "outcome_ambiguous" and state in ("running", "paused_dependency"):
        return "reconcile_needed"
    if kind == "reconciled" and state == "reconcile_needed":
        if event.get("cancellation_pending") is True:
            return "cancelled"
        if event.get("authority_current") is True:
            return "running"
        if event.get("authority_current") is False:
            return "paused_dependency"
    if kind == "cancel_requested":
        ambiguous = event.get("has_ambiguous_action")
        if ambiguous is False and state in ("created", "ready", "paused_approval", "paused_dependency", "running"):
            return "cancelled"
        if ambiguous is True and state in ("running", "paused_dependency"):
            return state
        if state == "reconcile_needed":
            return state
    raise ConformanceError("INPUT_AMBIGUOUS", f"no task transition from {state} on {kind}")


ACTION_EVENTS = (
    "deny",
    "cancel",
    "need_approval",
    "approval_accepted",
    "policy_no_approval",
    "intent_committed",
    "denied_before_intent",
    "marker_committed",
    "final_check_denied",
    "acknowledged",
    "outcome_unknown",
    "succeeded",
    "failed",
    "reconciled",
    "restored_unverified",
    "retry",
    "retry_needs_approval",
)


def action_transition(state: str, event: Dict[str, Any]) -> str:
    """Applies one action event. The dispatch marker is the only way into the dispatching state."""
    kind = event.get("type")
    if state not in ACTION_STATES or kind not in ACTION_EVENTS:
        raise ConformanceError("INPUT_AMBIGUOUS", "unknown action state or event")
    table = {
        ("proposed", "deny"): "denied",
        ("approval_pending", "deny"): "denied",
        ("proposed", "cancel"): "cancelled",
        ("approval_pending", "cancel"): "cancelled",
        ("proposed", "need_approval"): "approval_pending",
        ("proposed", "policy_no_approval"): "ready",
        ("approval_pending", "approval_accepted"): "ready",
        ("ready", "intent_committed"): "intent_recorded",
        ("ready", "denied_before_intent"): "known_no_effect",
        ("intent_recorded", "marker_committed"): "dispatching",
        ("intent_recorded", "final_check_denied"): "known_no_effect",
        ("dispatching", "acknowledged"): "acknowledged",
        ("dispatching", "outcome_unknown"): "reconcile_needed",
        ("acknowledged", "outcome_unknown"): "reconcile_needed",
        ("acknowledged", "succeeded"): "succeeded",
        ("acknowledged", "failed"): "failed",
        ("known_no_effect", "retry"): "ready",
        ("known_no_effect", "retry_needs_approval"): "approval_pending",
    }
    if (state, kind) in table:
        return table[(state, kind)]
    if kind == "reconciled":
        outcome = event.get("outcome")
        if state == "dispatching" and outcome == "known_no_effect":
            return "known_no_effect"
        if state == "reconcile_needed" and outcome in ("succeeded", "failed", "known_no_effect"):
            return outcome
    if kind == "restored_unverified" and state in ("proposed", "approval_pending", "ready", "intent_recorded"):
        return "reconcile_needed"
    raise ConformanceError("INPUT_AMBIGUOUS", f"no action transition from {state} on {kind}")


def check_dispatch_markers(attempts: Sequence[Dict[str, Any]]) -> None:
    """Enforces single send: one marker per attempt, and the marker follows the durable intent."""
    seen: Dict[str, int] = {}
    intents: Dict[str, int] = {}
    for row in attempts:
        attempt = row["attempt_id"]
        if row["row"] == "intent":
            if attempt in intents:
                raise ConformanceError("INPUT_AMBIGUOUS", "second intent for one attempt")
            intents[attempt] = row["seq"]
        elif row["row"] == "marker":
            if attempt not in intents or intents[attempt] >= row["seq"]:
                raise ConformanceError("INPUT_AMBIGUOUS", "marker without an earlier intent")
            if attempt in seen:
                raise ConformanceError("INPUT_AMBIGUOUS", "second dispatch marker for one attempt")
            seen[attempt] = row["seq"]
        else:
            raise ConformanceError("INPUT_AMBIGUOUS", "unknown dispatch row")


# ---------------------------------------------------------------------------
# Integer budget ledger
# ---------------------------------------------------------------------------


def _units(values: Dict[str, int]) -> Dict[str, int]:
    for unit, amount in values.items():
        if not isinstance(amount, int) or isinstance(amount, bool) or amount < 0 or amount > MAX_INTEGER:
            raise ConformanceError("INPUT_AMBIGUOUS", "budget values are non-negative integers")
    return dict(values)


def budget_available(ledger: Dict[str, Dict[str, int]], unit: str) -> int:
    limit = ledger["limits"].get(unit, 0)
    return max(0, limit - ledger["reserved"].get(unit, 0) - ledger["settled"].get(unit, 0))


def budget_reserve(ledger: Dict[str, Dict[str, Dict[str, int]]], request: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    """Reserves an integer amount. The ledger is not changed when the reservation fails."""
    for name in ("limits", "reserved", "settled"):
        _units(ledger[name])
    mode = request["mode"]
    if mode == "hard_cap" and not request["enforceable_bound"]:
        raise ConformanceError("USAGE_BOUND_UNENFORCEABLE", "the provider cannot enforce the bound")
    if mode == "estimate" and not request["estimate_opted_in"]:
        raise ConformanceError("BUDGET_UNAVAILABLE", "estimate mode is not opted in")
    values = _units(request["values"])
    for unit in values:
        if unit not in ledger["limits"]:
            raise ConformanceError("PRICE_UNKNOWN", "no limit names the unit")
    for unit, amount in values.items():
        if amount > budget_available(ledger, unit):
            raise ConformanceError("BUDGET_UNAVAILABLE", "the amount exceeds the available budget")
    reserved = dict(ledger["reserved"])
    for unit, amount in values.items():
        reserved[unit] = reserved.get(unit, 0) + amount
    return {"limits": dict(ledger["limits"]), "reserved": reserved, "settled": dict(ledger["settled"])}


def budget_invariant(ledger: Dict[str, Dict[str, int]]) -> bool:
    """Returns true when reserved plus settled never exceeds the limit for any unit."""
    for unit, limit in ledger["limits"].items():
        used = ledger["reserved"].get(unit, 0) + ledger["settled"].get(unit, 0)
        if used > limit:
            return False
    return True


# ---------------------------------------------------------------------------
# Approval binding, approval use, display text, and broker separation
# ---------------------------------------------------------------------------


_SHA_TEXT = re.compile(r"^sha-256:[0-9a-f]{64}$")


def approval_binding_digest(binding: Dict[str, Any]) -> str:
    return sha256_digest(jcs(binding))


def check_binding_rules(binding: Dict[str, Any]) -> None:
    """Checks the rules that the schema cannot state: the domain and the policy rule prefix."""
    if binding.get("domain") != BINDING_DOMAIN or binding.get("version") != 1:
        raise ConformanceError("INPUT_AMBIGUOUS", "wrong binding domain or version")
    approval = binding.get("approval", {})
    if approval.get("required") is False:
        policy = binding["policy"]
        prefix = f"{policy['id']}@{policy['version']}#"
        rule = approval.get("policy_rule_ref", "")
        if not rule.startswith(prefix) or len(rule) == len(prefix):
            raise ConformanceError("INPUT_AMBIGUOUS", "the policy rule names another policy")


def check_binding(binding: Dict[str, Any], claimed_digest: str) -> str:
    """Validates a binding and returns its digest. Raises when the form or the digest is wrong."""
    errors = schema_errors("approval-binding", binding)
    if errors:
        raise ConformanceError(reason_for_schema_errors(errors), errors[0][1])
    check_binding_rules(binding)
    digest = approval_binding_digest(binding)
    if digest != claimed_digest:
        raise ConformanceError("APPROVAL_DIGEST_MISMATCH", "the claimed digest differs")
    return digest


def display_text(value: str) -> str:
    """Escapes control and format characters so that a shown value cannot hide or forge text."""
    out = []
    for char in value:
        if unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp"):
            out.append("\\u%04x" % ord(char))
        else:
            out.append(char)
    return "".join(out)


_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}[+-][0-9]{2}:[0-9]{2}$")


def parse_timestamp(value: Any, name: str) -> datetime:
    """Reads a timestamp in the schema form. The offset is explicit, so the time is never local."""
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ConformanceError("INPUT_AMBIGUOUS", name + " is not a timestamp with an explicit offset")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise ConformanceError("INPUT_AMBIGUOUS", name + " is not a valid time") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ConformanceError("INPUT_AMBIGUOUS", name + " has no time zone offset")
    return parsed


def check_use_record(use: Any) -> datetime:
    """Checks the form of a use record and returns its time. Every member is required."""
    if not isinstance(use, dict):
        raise ConformanceError("INPUT_AMBIGUOUS", "the use record is not an object")
    for name in ("now", "presented_digest", "consumed_nonces"):
        if name not in use:
            raise ConformanceError("INPUT_AMBIGUOUS", "the use record has no " + name)
    if not isinstance(use["presented_digest"], str) or not _SHA_TEXT.fullmatch(use["presented_digest"]):
        raise ConformanceError("INPUT_AMBIGUOUS", "presented_digest is not a sha-256 digest")
    nonces = use["consumed_nonces"]
    if not isinstance(nonces, list) or not all(isinstance(nonce, str) for nonce in nonces):
        raise ConformanceError("INPUT_AMBIGUOUS", "consumed_nonces is not a list of text values")
    return parse_timestamp(use["now"], "now")


def check_approval_use(binding: Dict[str, Any], binding_digest: str, use: Dict[str, Any]) -> None:
    """Checks one approval at the moment it is used: digest, expiry, and single use of the nonce."""
    now = check_use_record(use)
    if use["presented_digest"] != binding_digest:
        raise ConformanceError("APPROVAL_DIGEST_MISMATCH", "the presented digest differs")
    expires = parse_timestamp(binding["approval"]["expires_at"], "expires_at")
    if now >= expires:
        raise ConformanceError("APPROVAL_EXPIRED", "the approval window has closed")
    if binding["approval"]["nonce"] in use["consumed_nonces"]:
        raise ConformanceError("APPROVAL_CONSUMED", "the nonce was already used")


FORBIDDEN_MEMBER_PARTS = ("credential", "secret", "token", "password", "api_key", "apikey")


def check_workspace_spec(spec: Dict[str, Any]) -> None:
    """A workspace receives no credential material. Any member that names one is refused."""

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for name, value in node.items():
                lowered = name.lower()
                if any(part in lowered for part in FORBIDDEN_MEMBER_PARTS):
                    raise ConformanceError("INPUT_AMBIGUOUS", "workspace spec carries credential material")
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(spec)


# ---------------------------------------------------------------------------
# WebAuthn assertion over a canonical statement (offline)
# ---------------------------------------------------------------------------

_FLAG_USER_PRESENT = 0x01
_FLAG_USER_VERIFIED = 0x04


def statement_challenge(statement: Any) -> str:
    """The WebAuthn challenge: unpadded base64url of the SHA-256 digest of the statement bytes."""
    return base64url(hashlib.sha256(jcs(statement)).digest())


def webauthn_verify(
    algorithm: str,
    public_key: bytes,
    expectation: Dict[str, str],
    client_data_json: bytes,
    authenticator_data: bytes,
    signature: bytes,
    prior_sign_count: int,
) -> int:
    """Checks type, challenge, origin, cross-origin flag, RP hash, flags, counter, and signature."""
    invalid = "STATEMENT_INVALID"
    try:
        client = parse_strict(client_data_json)
    except ConformanceError as error:
        raise ConformanceError(invalid, "client data is not JSON") from error
    cross = client.get("crossOrigin", False)
    if (
        client.get("type") != "webauthn.get"
        or client.get("challenge") != expectation["challenge"]
        or client.get("origin") != expectation["origin"]
        or cross is not False
    ):
        raise ConformanceError(invalid, "client data does not match the ceremony")
    if len(authenticator_data) < 37:
        raise ConformanceError(invalid, "authenticator data is too short")
    if authenticator_data[:32] != hashlib.sha256(expectation["rp_id"].encode("utf-8")).digest():
        raise ConformanceError(invalid, "relying party hash differs")
    flags = authenticator_data[32]
    if not (flags & _FLAG_USER_PRESENT) or not (flags & _FLAG_USER_VERIFIED):
        raise ConformanceError(invalid, "user presence or verification flag is missing")
    counter = int.from_bytes(authenticator_data[33:37], "big")
    if (prior_sign_count > 0 or counter > 0) and counter <= prior_sign_count:
        raise ConformanceError(invalid, "sign counter did not rise")
    signed = authenticator_data + hashlib.sha256(client_data_json).digest()
    if algorithm == "ed25519":
        if len(public_key) != 32:
            raise ConformanceError("CREDENTIAL_UNTRUSTED", "an Ed25519 key is 32 bytes")
        ok = ed25519_verify(public_key, signed, signature)
    elif algorithm == "es256":
        if len(public_key) != 65 or public_key[0] != 0x04:
            raise ConformanceError("CREDENTIAL_UNTRUSTED", "an ES256 key is an uncompressed P-256 point")
        ok = es256_verify(public_key, signed, signature)
    else:
        raise ConformanceError("CREDENTIAL_UNTRUSTED", "unsupported credential algorithm")
    if not ok:
        raise ConformanceError(invalid, "signature does not verify")
    return counter


def check_self_acceptance(person_subject: str, accepted_by: str) -> None:
    if person_subject == accepted_by:
        raise ConformanceError("CREDENTIAL_UNACCEPTED", "a person cannot accept their own credential")


# ---------------------------------------------------------------------------
# Evidence bundle verifier
# ---------------------------------------------------------------------------

_RECORD_PATH = re.compile(r"^records/([a-z_]+)/([0-9]{6})\.json$")


_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
# A FIFO put in place of a file must not block the open. The fstat check then refuses it.
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DIR_FD_READS = (
    hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "fwalk")
    and os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
)


def _check_regular(fd: int, limit: int, name: str) -> int:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise BundleFault("not a regular file: " + name)
    if info.st_size > limit:
        raise BundleFault("file is larger than its bound: " + name)
    return info.st_size


def _read_fd(fd: int, limit: int, name: str) -> bytes:
    chunks: List[bytes] = []
    remaining = limit + 1
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    if len(data) > limit:
        raise BundleFault("file grew past its bound: " + name)
    return data


def _read_regular(path: Path, limit: int) -> bytes:
    """Reads one regular file that is not a link, and no more bytes than the limit."""
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError as error:
        raise BundleFault("unreadable file or a link: " + path.name) from error
    try:
        _check_regular(fd, limit, path.name)
        return _read_fd(fd, limit, path.name)
    finally:
        os.close(fd)


def _plain_parts(relative: Any) -> List[str]:
    """Splits a bundle path into its names. An absolute path, a dot name, or a back slash is refused."""
    if not isinstance(relative, str) or not relative or "\\" in relative or "\x00" in relative:
        raise BundleFault("path is not a plain relative path")
    parts = relative.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise BundleFault("path is not a plain relative path: " + relative)
    return parts


class _BundleRoot:
    """A bundle directory held open by one descriptor.

    On POSIX each read resolves below that descriptor, one name at a time, and follows no link.
    A link swapped in after the directory walk therefore cannot redirect a read.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.fd: Optional[int] = None
        if _DIR_FD_READS:
            try:
                self.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC)
            except OSError as error:
                raise BundleFault("the bundle path must be a directory and not a link") from error
        elif path.is_symlink() or not path.is_dir():
            raise BundleFault("the bundle path must be a directory and not a link")

    def __enter__(self) -> "_BundleRoot":
        return self

    def __exit__(self, *_: Any) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def open_regular(self, relative: str, limit: int) -> Tuple[int, int]:
        """Opens one regular file below the root. Returns the descriptor and the size."""
        parts = _plain_parts(relative)
        if self.fd is None:
            fd = self._open_by_path(parts, relative)
        else:
            directory = self.fd
            opened: List[int] = []
            try:
                for part in parts[:-1]:
                    directory = os.open(
                        part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC, dir_fd=directory
                    )
                    opened.append(directory)
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=directory)
            except OSError as error:
                raise BundleFault("unreadable file or a link: " + relative) from error
            finally:
                for item in opened:
                    os.close(item)
        try:
            return fd, _check_regular(fd, limit, relative)
        except BaseException:
            os.close(fd)
            raise

    def _open_by_path(self, parts: List[str], relative: str) -> int:
        current = self.path
        for part in parts:
            current = current / part
            try:
                info = os.lstat(current)
            except OSError as error:
                raise BundleFault("unreadable file " + relative) from error
            if stat.S_ISLNK(info.st_mode):
                raise BundleFault("a link is not allowed in a bundle: " + relative)
        try:
            return os.open(current, os.O_RDONLY | _O_NOFOLLOW | getattr(os, "O_BINARY", 0))
        except OSError as error:
            raise BundleFault("unreadable file " + relative) from error

    def read(self, relative: str, limit: int, budget: Optional[int] = None) -> bytes:
        """Reads one file. The budget, when given, bounds the bytes that are still allowed in total."""
        fd, size = self.open_regular(relative, limit)
        try:
            if budget is not None:
                if size > budget:
                    raise BundleFault("record files are larger than their total bound")
                limit = min(limit, budget)
            return _read_fd(fd, limit, relative)
        finally:
            os.close(fd)

    def files(self) -> set:
        """Returns the relative path of every file. A link or a special file is a fault."""
        if self.fd is None:
            return _walk_files(self.path)

        def fail(error: OSError) -> None:
            raise BundleFault("a bundle directory is unreadable") from error

        files: set = set()
        count = 0
        for root, dirs, names, dir_fd in os.fwalk(".", dir_fd=self.fd, follow_symlinks=False, onerror=fail):
            for name in dirs + names:
                count += 1
                if count > MAX_RECORD_FILES + MAX_CHAIN_ROWS:
                    raise BundleFault("too many directory entries")
                mode = os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode
                if stat.S_ISLNK(mode):
                    raise BundleFault("a link is not allowed in a bundle")
                if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                    raise BundleFault("a special file is not allowed in a bundle")
            for name in names:
                files.add(os.path.normpath(os.path.join(root, name)))
        return files


def load_trust(path: Path) -> Dict[str, bytes]:
    """Reads a flat TOML trust table: key identifier to 64 lowercase hex characters."""
    try:
        table = tomllib.loads(_read_regular(path, MAX_INPUT_BYTES).decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise BundleFault("trust file is malformed") from error
    trust: Dict[str, bytes] = {}
    for key_id, value in table.items():
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise BundleFault("trust entry is not a public key: " + key_id)
        trust[key_id] = bytes.fromhex(value)
    return trust


def _axis(result: str, reason: Optional[str], detail: str) -> Dict[str, Any]:
    return {"result": result, "reason": reason, "detail": detail}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _record_kind(record: Dict[str, Any]) -> Any:
    item = record.get("object")
    return item.get("kind") if isinstance(item, dict) else None


def verify_bundle(bundle: Path, trust: Dict[str, bytes], require_trusted_signature: bool = False) -> Dict[str, Any]:
    """Verifies one bundle. Returns the axes and the exit status that the evidence bundle document defines.

    With require_trusted_signature, a bundle verifies only when the signature is valid and its key
    is trusted. An unsigned bundle then has status 2, and an untrusted key keeps status 3.
    """
    with _BundleRoot(bundle) as root:
        return _verify_open_bundle(root, trust, require_trusted_signature)


def _verify_open_bundle(root: _BundleRoot, trust: Dict[str, bytes], require_trusted_signature: bool) -> Dict[str, Any]:
    axes: Dict[str, Dict[str, Any]] = {}
    manifest_bytes = root.read("manifest.json", MAX_MANIFEST_BYTES)
    try:
        manifest = parse_canonical(manifest_bytes)
    except ConformanceError as error:
        raise BundleFault("manifest is not canonical JSON") from error
    if not isinstance(manifest, dict):
        raise BundleFault("manifest is not an object")
    version = manifest.get("schema_version")
    if not isinstance(version, str) or not re.fullmatch(r"1\.(0|[1-9][0-9]*)", version):
        raise UnsupportedBundle("unsupported manifest schema major version")

    schema_problems = schema_errors("evidence-bundle-manifest", manifest)
    if schema_problems:
        axes["schema"] = _axis("invalid", "INPUT_AMBIGUOUS", schema_problems[0][1])
    else:
        axes["schema"] = _axis("valid", None, "manifest matches its schema")

    manifest_core = {k: v for k, v in manifest.items() if k not in ("manifest_digest", "signature")}
    recomputed = domain_digest(manifest_core, MANIFEST_DOMAIN)
    if recomputed != manifest.get("manifest_digest"):
        axes["schema"] = _axis("invalid", "INPUT_AMBIGUOUS", "manifest digest does not recompute")

    records = manifest.get("records", [])
    if not isinstance(records, list) or not all(isinstance(r, dict) and isinstance(r.get("path"), str) for r in records):
        raise BundleFault("manifest records are not a list of objects with a path")
    if len(records) > MAX_RECORD_FILES:
        raise BundleFault("too many record files")
    listed: Dict[str, Dict[str, Any]] = {}
    for record in records:
        listed[record["path"]] = record
    if len(listed) != len(records):
        raise BundleFault("duplicate record path in manifest")
    for path in listed:
        match = _RECORD_PATH.match(path)
        if not match or match.group(1) not in EVIDENCE_KINDS:
            raise BundleFault("record path is not allowed: " + path)
    seen_files = root.files()
    expected_files = set(listed) | {"manifest.json"} | ({"chain.jsonl"} if manifest.get("chain") else set())
    if seen_files != expected_files:
        axes["schema"] = _axis("invalid", "INPUT_AMBIGUOUS", "files on disk differ from the manifest listing")

    record_bytes: Dict[str, bytes] = {}
    total = 0
    for path, record in listed.items():
        data = root.read(path, MAX_RECORD_BYTES, budget=MAX_TOTAL_RECORD_BYTES - total)
        total += len(data)
        record_bytes[path] = data
        if len(data) != record.get("bytes") or sha256_digest(data) != record.get("sha256"):
            axes["schema"] = _axis("invalid", "INPUT_AMBIGUOUS", f"digest of {path} differs from the manifest")
        if path.split("/")[1] != _record_kind(record):
            axes["schema"] = _axis("invalid", "INPUT_AMBIGUOUS", f"{path} holds another kind")
    _check_numbering(listed, axes)

    if manifest.get("chain") is not None:
        axes["chain"] = _check_chain(root, manifest["chain"], listed, record_bytes, manifest)
    else:
        bound = any(r.get("entry_seq") is not None for r in listed.values())
        axes["chain"] = _axis("invalid" if bound else "valid", None, "no chain file")

    signature = manifest.get("signature")
    if signature is None:
        if require_trusted_signature:
            axes["signature"] = _axis(
                "invalid", "SIGNATURE_INVALID", "the policy requires a trusted signature, and the manifest is unsigned"
            )
        else:
            axes["signature"] = _axis("not_applicable", None, "the manifest is unsigned")
        axes["key_trust"] = _axis("not_applicable", None, "the manifest is unsigned")
    elif (
        not isinstance(signature, dict)
        or not isinstance(signature.get("key_id"), str)
        or not isinstance(signature.get("ed25519_hex"), str)
        or not re.fullmatch(r"[0-9a-f]{128}", signature["ed25519_hex"])
        or not isinstance(manifest.get("manifest_digest"), str)
    ):
        axes["key_trust"] = _axis("unknown", "KEY_TRUST_MISSING", "the signature member is malformed")
        axes["signature"] = _axis("invalid", "SIGNATURE_INVALID", "the signature member is malformed")
    else:
        key = trust.get(signature["key_id"])
        if key is None or not ed25519_strict_key(key):
            axes["key_trust"] = _axis("unknown", "KEY_TRUST_MISSING", "no trusted key decides this signature")
            axes["signature"] = _axis("unknown", "KEY_TRUST_MISSING", "no trusted key decides this signature")
        else:
            axes["key_trust"] = _axis("valid", None, "the key is trusted")
            signing_input = (BUNDLE_SIGNING_TAG + "\n" + manifest["manifest_digest"]).encode("utf-8")
            signature_bytes = bytes.fromhex(signature["ed25519_hex"])
            if ed25519_verify(key, signing_input, signature_bytes):
                axes["signature"] = _axis("valid", None, "the signature verifies")
            else:
                axes["signature"] = _axis("invalid", "SIGNATURE_INVALID", "the signature does not verify")
    redaction_problem = _check_redaction(manifest, record_bytes)
    if redaction_problem:
        axes["schema"] = _axis("invalid", "INPUT_AMBIGUOUS", redaction_problem)
    axes["completeness"] = _axis("unknown", "GAPS_NOT_MARKED", "the chain file does not mark gaps between rows")

    status = _exit_status(axes, manifest, require_trusted_signature)
    return {"exit_status": status, "axes": axes}


def _pointer_get(node: Any, pointer: str) -> Any:
    for part in pointer.split("/")[1:]:
        if not isinstance(node, dict) or part not in node:
            raise KeyError(pointer)
        node = node[part]
    return node


def _redaction_items(manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    redaction = manifest.get("redaction", {})
    items = redaction.get("records", []) if isinstance(redaction, dict) else []
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def _check_redaction(manifest: Dict[str, Any], record_bytes: Dict[str, bytes]) -> Optional[str]:
    """A redacted member holds the text redacted: and a digest, and no other value."""
    for item in _redaction_items(manifest):
        path = item.get("path")
        data = record_bytes.get(path) if isinstance(path, str) else None
        if data is None:
            return "redaction names a missing record"
        try:
            record = parse_strict(data)
        except ConformanceError:
            return "a redacted record is not JSON"
        members = item.get("members")
        if not isinstance(members, list):
            return "a redaction entry has no member list"
        for pointer in members:
            try:
                value = _pointer_get(record, pointer) if isinstance(pointer, str) else None
            except KeyError:
                return "a redacted member is missing"
            if not (isinstance(value, str) and re.fullmatch(r"redacted:sha-256:[0-9a-f]{64}", value)):
                return "a redacted member does not hold a redaction digest"
    return None


def _walk_files(bundle: Path) -> set:
    """The path form of the directory walk, for platforms that cannot open files below a descriptor."""
    files: set = set()
    count = 0
    for root, dirs, names in os.walk(bundle, followlinks=False):
        for name in dirs + names:
            count += 1
            if count > MAX_RECORD_FILES + MAX_CHAIN_ROWS:
                raise BundleFault("too many directory entries")
            full = Path(root) / name
            if full.is_symlink():
                raise BundleFault("a link is not allowed in a bundle")
        for name in names:
            files.add((Path(root) / name).relative_to(bundle).as_posix())
    return files


def _check_numbering(listed: Dict[str, Dict[str, Any]], axes: Dict[str, Dict[str, Any]]) -> None:
    by_kind: Dict[str, List[int]] = {}
    for path in listed:
        match = _RECORD_PATH.match(path)
        assert match is not None
        by_kind.setdefault(match.group(1), []).append(int(match.group(2)))
    for kind, numbers in by_kind.items():
        if sorted(numbers) != list(range(1, len(numbers) + 1)):
            axes["schema"] = _axis("invalid", "INPUT_AMBIGUOUS", f"records of {kind} are not numbered from 000001")
    paths = list(listed)
    if paths != sorted(paths, key=lambda p: p.encode("utf-8")):
        axes["schema"] = _axis("invalid", "INPUT_AMBIGUOUS", "records are not sorted by path")


_ENTRY_MEMBERS = frozenset({"actor", "at", "details", "kind", "object", "object_digest", "object_version", "reason"})


def _check_chain(
    root: _BundleRoot,
    chain_info: Any,
    listed: Dict[str, Dict[str, Any]],
    record_bytes: Dict[str, bytes],
    manifest: Dict[str, Any],
) -> Dict[str, Any]:
    if not isinstance(chain_info, dict):
        return _axis("invalid", "INPUT_AMBIGUOUS", "the chain description is not an object")
    fd, _ = root.open_regular("chain.jsonl", MAX_CHAIN_BYTES)
    with os.fdopen(fd, "rb") as handle:
        return _scan_chain(handle, chain_info, listed, record_bytes, manifest)


def _scan_chain(
    handle: Any,
    chain_info: Dict[str, Any],
    listed: Dict[str, Dict[str, Any]],
    record_bytes: Dict[str, bytes],
    manifest: Dict[str, Any],
) -> Dict[str, Any]:
    """Reads the chain file one row at a time. It keeps only the rows that a record names.

    Each row is bounded before it is parsed, and the row count is bounded before a row is kept.
    One pass also records the last row for each object, so the later-row check is a lookup.
    """
    expected_rows = chain_info.get("rows")
    wanted = {r.get("entry_seq") for r in listed.values() if _is_int(r.get("entry_seq"))}
    bound_rows: Dict[int, Dict[str, Any]] = {}
    latest_by_object: Dict[bytes, int] = {}
    hasher = hashlib.sha256()
    total = 0
    count = 0
    previous_seq: Optional[int] = None
    previous_hash: Any = None
    while True:
        line = handle.readline(MAX_CHAIN_ROW_BYTES + 1)
        if not line:
            break
        total += len(line)
        if total > MAX_CHAIN_BYTES:
            raise BundleFault("file grew past its bound: chain.jsonl")
        hasher.update(line)
        if len(line) > MAX_CHAIN_ROW_BYTES:
            return _axis("invalid", "INPUT_AMBIGUOUS", "a chain row is longer than its bound")
        if not line.endswith(b"\n"):
            return _axis("invalid", "INPUT_AMBIGUOUS", "chain file does not end with a line feed")
        count += 1
        if count > MAX_CHAIN_ROWS or (_is_int(expected_rows) and count > expected_rows):
            return _axis("invalid", "INPUT_AMBIGUOUS", "row count differs from the manifest")
        try:
            row = parse_canonical(line[:-1])
        except ConformanceError:
            return _axis("invalid", "INPUT_AMBIGUOUS", "a chain row is not canonical")
        if not isinstance(row, dict) or set(row) != {"seq", "prev_hash", "hash", "entry"}:
            return _axis("invalid", "INPUT_AMBIGUOUS", "a chain row has the wrong members")
        entry = row["entry"]
        if not isinstance(entry, dict) or set(entry) != _ENTRY_MEMBERS:
            return _axis("invalid", "INPUT_AMBIGUOUS", "a chain entry has the wrong members")
        seq = row["seq"]
        if not _is_int(seq):
            return _axis("invalid", "INPUT_AMBIGUOUS", "a chain row sequence is not an integer")
        hashed = {**entry, "prev_hash": row["prev_hash"], "domain": ENTRY_DOMAIN}
        if sha256_digest(jcs(hashed)) != row["hash"]:
            return _axis("invalid", "INPUT_AMBIGUOUS", f"row {seq} does not hash")
        if previous_seq is not None:
            if seq <= previous_seq:
                return _axis("invalid", "INPUT_AMBIGUOUS", "row sequence does not rise")
            if seq == previous_seq + 1 and row["prev_hash"] != previous_hash:
                return _axis("invalid", "INPUT_AMBIGUOUS", "adjacent rows are not linked")
        latest_by_object[jcs(entry["object"])] = seq
        if seq in wanted:
            bound_rows[seq] = entry
        previous_seq, previous_hash = seq, row["hash"]
    if not _is_int(expected_rows) or count != expected_rows:
        return _axis("invalid", "INPUT_AMBIGUOUS", "row count differs from the manifest")
    if "sha-256:" + hasher.hexdigest() != chain_info.get("sha256") or total != chain_info.get("bytes"):
        return _axis("invalid", "INPUT_AMBIGUOUS", "chain digest differs from the manifest")
    if count:
        head = chain_info.get("head")
        if not isinstance(head, dict) or head.get("seq") != previous_seq or head.get("hash") != previous_hash:
            return _axis("invalid", "INPUT_AMBIGUOUS", "head differs from the last row")
    redacted_paths = {item["path"] for item in _redaction_items(manifest) if isinstance(item.get("path"), str)}
    for path, record in listed.items():
        kind = path.split("/")[1]
        entry_seq = record.get("entry_seq")
        if entry_seq is None:
            if kind != "policies":
                return _axis("invalid", "INPUT_AMBIGUOUS", f"{path} has no chain row")
            continue
        entry = bound_rows.get(entry_seq) if _is_int(entry_seq) else None
        if entry is None:
            return _axis("invalid", "INPUT_AMBIGUOUS", f"{path} names a missing row")
        if entry["object"] != record.get("object"):
            return _axis("invalid", "INPUT_AMBIGUOUS", f"row {entry_seq} is about another object")
        if entry["object_version"] != record.get("object_version"):
            return _axis("invalid", "INPUT_AMBIGUOUS", f"row {entry_seq} holds another version")
        if latest_by_object.get(jcs(entry["object"])) != entry_seq:
            return _axis("invalid", "INPUT_AMBIGUOUS", f"{path} has a later row")
        if path in record_bytes and path not in redacted_paths:
            try:
                value = parse_canonical(record_bytes[path])
            except ConformanceError:
                return _axis("invalid", "INPUT_AMBIGUOUS", f"{path} is not canonical JSON")
            if not isinstance(value, dict) or domain_digest(value, _record_domain(kind)) != entry["object_digest"]:
                return _axis("invalid", "INPUT_AMBIGUOUS", f"digest of {path} differs from its row")
    return _axis("valid", None, "the chain holds, and each bound record matches its row")


def _record_domain(kind: str) -> str:
    if kind in RECORD_DOMAINS:
        return RECORD_DOMAINS[kind]
    return "task-runtime.row." + kind


def _exit_status(axes: Dict[str, Dict[str, Any]], manifest: Dict[str, Any], require_trusted_signature: bool = False) -> int:
    if axes["schema"]["result"] == "invalid" or axes["chain"]["result"] == "invalid":
        return 2
    if axes["signature"]["result"] == "invalid":
        return 2
    if manifest.get("signature") is not None and axes["key_trust"]["result"] != "valid":
        return 3
    if require_trusted_signature and (axes["signature"]["result"] != "valid" or axes["key_trust"]["result"] != "valid"):
        return 2
    return 0


# ---------------------------------------------------------------------------
# Coordinator protocol: RFC 9421 request signatures and the response envelope
# ---------------------------------------------------------------------------


def _rfc9421_params(keyid: str, created: int, expires: int, nonce: str) -> str:
    return (
        f'{RFC9421_COVERED};alg="ed25519";created={created};expires={expires};'
        f'keyid="{keyid}";nonce="{nonce}";tag="{COORDINATOR_TAG}"'
    )


def content_digest(body: bytes) -> str:
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode("ascii") + ":"


def rfc9421_base(parts: Dict[str, Any], digest: str, params_text: str) -> bytes:
    method = parts["method"]
    if not method or not all("A" <= char <= "Z" for char in method):
        raise ConformanceError("INPUT_AMBIGUOUS", "method must be uppercase ASCII letters")
    query = parts.get("query") or ""
    text = (
        f'"@method": {method}\n'
        f'"@authority": {parts["authority"].lower()}\n'
        f'"@path": {parts["path"]}\n'
        f'"@query": ?{query}\n'
        f'"content-digest": {digest}\n'
        f'"@signature-params": {params_text}'
    )
    return text.encode("utf-8")


def rfc9421_sign(seed: bytes, parts: Dict[str, Any], keyid: str, created: int, expires: int, nonce: str) -> Dict[str, str]:
    if not 1 <= expires - created <= RFC9421_MAX_WINDOW:
        raise ConformanceError("INPUT_AMBIGUOUS", "the window is outside 1 to 60 seconds")
    body = bytes.fromhex(parts["body_hex"])
    digest = content_digest(body)
    params = _rfc9421_params(keyid, created, expires, nonce)
    signature = ed25519_sign(seed, rfc9421_base(parts, digest, params))
    return {
        "content_digest": digest,
        "signature_input": "sig1=" + params,
        "signature": "sig1=:" + base64.b64encode(signature).decode("ascii") + ":",
    }


_SIG_INPUT = re.compile(
    r'^sig1=\("@method" "@authority" "@path" "@query" "content-digest"\);alg="ed25519";created=(-?[0-9]+);'
    r'expires=(-?[0-9]+);keyid="([A-Za-z0-9._-]{1,128})";nonce="([A-Za-z0-9_-]{16,128})";'
    r'tag="task-runtime-coordinator-v1"$'
)


def rfc9421_verify(
    public_key: bytes, parts: Dict[str, Any], fields: Dict[str, str], now: int, *, expected_key_id: str
) -> str:
    """Verifies one signed request. Returns the key identifier. Every failure is an auth rejection.

    The caller names the key identifier that the public key belongs to. A request whose keyid
    names another key is refused, even when the signature verifies.
    """
    rejected = "COORDINATOR_AUTH_REJECTED"
    if not isinstance(expected_key_id, str) or not expected_key_id:
        raise ConformanceError(rejected, "no expected key identifier binds the public key")
    body = bytes.fromhex(parts["body_hex"])
    if fields["content_digest"] != content_digest(body):
        raise ConformanceError(rejected, "content digest differs from the body")
    match = _SIG_INPUT.match(fields["signature_input"])
    if not match:
        raise ConformanceError(rejected, "signature parameters are not in the profile form")
    if match.group(3) != expected_key_id:
        raise ConformanceError(rejected, "the keyid names another key")
    created, expires = int(match.group(1)), int(match.group(2))
    if not 1 <= expires - created <= RFC9421_MAX_WINDOW:
        raise ConformanceError(rejected, "signature window is outside the profile")
    if not created <= now < expires:
        raise ConformanceError(rejected, "signature is outside its window")
    params_text = fields["signature_input"][len("sig1="):]
    base = rfc9421_base(parts, fields["content_digest"], params_text)
    encoded = fields["signature"]
    if not (encoded.startswith("sig1=:") and encoded.endswith(":")):
        raise ConformanceError(rejected, "signature header is malformed")
    try:
        signature = base64.b64decode(encoded[len("sig1=:") : -1], validate=True)
    except ValueError as error:
        raise ConformanceError(rejected, "signature is not base64") from error
    if not ed25519_verify(public_key, base, signature):
        raise ConformanceError(rejected, "signature does not verify")
    return match.group(3)


def check_authority_decision(data: Any) -> None:
    """A preflight deny stops the work that it guards. The runtime treats a deny as refusal."""
    if not isinstance(data, dict) or data.get("decision") not in ("allow", "deny"):
        raise ConformanceError("COORDINATOR_UNAVAILABLE", "the decision is missing")
    if data["decision"] == "deny":
        raise ConformanceError("COORDINATOR_DENIED", "the coordinator denies the current authority")


def coordinator_envelope(status: int, body: Any) -> Dict[str, Any]:
    """Reads one response envelope. Returns data on success, or raises the mapped reason."""
    if not isinstance(body, dict):
        raise ConformanceError("COORDINATOR_UNAVAILABLE", "envelope is not an object")
    if status == 200 and body.get("ok") is True and "data" in body and "error" not in body:
        return body["data"]
    error = body.get("error")
    if status != 200 and body.get("ok") is False and "data" not in body and isinstance(error, dict):
        if error.get("retryable") is True:
            raise ConformanceError("COORDINATOR_UNAVAILABLE", "the coordinator asks for a retry")
        code = error.get("code")
        if code == "SIGNATURE_INVALID":
            raise ConformanceError("COORDINATOR_AUTH_REJECTED", "the coordinator rejected the signature")
        if code in ("COORDINATOR_REFUSED", "TENANT_CLOSED", "TENANT_NOT_ACTIVE"):
            raise ConformanceError("COORDINATOR_REFUSED", "the coordinator refused")
        raise ConformanceError("COORDINATOR_UNAVAILABLE", "unknown or other error code")
    raise ConformanceError("COORDINATOR_UNAVAILABLE", "the runtime cannot tell what the coordinator decided")


# ---------------------------------------------------------------------------
# Substrate admission freshness
# ---------------------------------------------------------------------------


def check_admission(evidence: Dict[str, Any], requirements: Sequence[Dict[str, Any]], at: str) -> None:
    """Each requirement needs one passing observation that holds at the time and is fresh enough."""
    now = datetime.fromisoformat(at)
    for requirement in requirements:
        matches = [o for o in evidence["observations"] if o["evidence_type"] == requirement["evidence_type"]]
        if not matches:
            raise ConformanceError("PROFILE_INCOMPATIBLE", "no observation answers a requirement")
        fresh_ok = False
        for observation in matches:
            observed = datetime.fromisoformat(observation["observed_at"])
            age = (now - observed).total_seconds()
            window_ok = datetime.fromisoformat(observation["valid_from"]) <= now <= datetime.fromisoformat(
                observation["valid_until"]
            )
            if not window_ok:
                continue
            if age > requirement["max_age_seconds"]:
                raise ConformanceError("PROFILE_EVIDENCE_STALE", "the observation is older than its freshness")
            if observation["verifier_result"] == "pass" and observation["assurance_origin"] in requirement["allowed_origins"]:
                fresh_ok = True
        if not fresh_ok:
            raise ConformanceError("PROFILE_INCOMPATIBLE", "no passing observation holds at this time")


# ---------------------------------------------------------------------------
# Vector dispatch
# ---------------------------------------------------------------------------


def _decode_hex(text: str) -> bytes:
    try:
        return bytes.fromhex(text)
    except ValueError as error:
        raise ConformanceError("INPUT_AMBIGUOUS", "not hexadecimal") from error


def _fixture_bundle(base: Any) -> Path:
    """Resolves a vector base. It must name a directory strictly inside the bundle fixture root."""
    try:
        parts = _plain_parts(base)
    except BundleFault as error:
        raise ConformanceError("INPUT_AMBIGUOUS", "the vector base is not a plain relative path") from error
    if len(parts) < 2 or parts[0] != BUNDLE_FIXTURE_ROOT.name:
        raise ConformanceError("INPUT_AMBIGUOUS", "the vector base is outside the bundle fixtures")
    current = BUNDLE_FIXTURE_ROOT
    for part in parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ConformanceError("INPUT_AMBIGUOUS", "the vector base passes through a link")
    fixtures = BUNDLE_FIXTURE_ROOT.resolve()
    resolved = current.resolve()
    if resolved == fixtures or not resolved.is_relative_to(fixtures) or not resolved.is_dir():
        raise ConformanceError("INPUT_AMBIGUOUS", "the vector base is not a fixture directory")
    return resolved


def _copy_fixture(source: Path, target: Path) -> None:
    """Copies a fixture tree into scratch space. A link or a special file stops the copy."""
    target.mkdir()
    with os.scandir(source) as entries:
        for entry in sorted(entries, key=lambda item: item.name):
            if entry.is_symlink():
                raise ConformanceError("INPUT_AMBIGUOUS", "a fixture holds a link: " + entry.name)
            if entry.is_dir(follow_symlinks=False):
                _copy_fixture(Path(entry.path), target / entry.name)
            elif entry.is_file(follow_symlinks=False):
                shutil.copyfile(entry.path, target / entry.name, follow_symlinks=False)
            else:
                raise ConformanceError("INPUT_AMBIGUOUS", "a fixture holds a special file: " + entry.name)


def _scratch_file(bundle: Path, relative: Any) -> Path:
    """Resolves a path that a tamper step names. It must be a regular file inside the scratch bundle."""
    try:
        parts = _plain_parts(relative)
    except BundleFault as error:
        raise ConformanceError("INPUT_AMBIGUOUS", "a tamper path is not a plain relative path") from error
    current = bundle
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise ConformanceError("INPUT_AMBIGUOUS", "a tamper path passes through a link")
    if not current.resolve().is_relative_to(bundle.resolve()) or not current.is_file():
        raise ConformanceError("INPUT_AMBIGUOUS", "a tamper path is not a file in the scratch bundle")
    return current


def _run_bundle_vector(vector: Dict[str, Any], scratch: Path) -> None:
    import tempfile

    base = _fixture_bundle(vector["base"])
    target = Path(tempfile.mkdtemp(dir=scratch)) / "bundle"
    _copy_fixture(base, target)
    for step in vector.get("tamper", []):
        if step["op"] in ("replace", "replace_all"):
            path = _scratch_file(target, step["path"])
            data = path.read_bytes()
            found = data.count(step["find"].encode("utf-8"))
            if found == 0 or (step["op"] == "replace" and found != 1):
                raise ConformanceError("INPUT_AMBIGUOUS", "the tamper target is not found once")
            path.write_bytes(data.replace(step["find"].encode("utf-8"), step["replace"].encode("utf-8")))
        elif step["op"] == "reseal":
            _reseal(target)
        elif step["op"] == "remove_row":
            path = _scratch_file(target, "chain.jsonl")
            lines = path.read_bytes().split(b"\n")
            index = step.get("index")
            if not _is_int(index) or not 0 <= index < len(lines):
                raise ConformanceError("INPUT_AMBIGUOUS", "the row index is outside the chain file")
            del lines[index]
            path.write_bytes(b"\n".join(lines))
        else:
            raise ConformanceError("INPUT_AMBIGUOUS", "unknown tamper operation")
    trust = {key: _decode_hex(value) for key, value in vector["trust"].items()}
    result = verify_bundle(target, trust)
    if result["exit_status"] != vector["expect_exit_status"]:
        raise ConformanceError(
            "INPUT_AMBIGUOUS",
            f"exit status {result['exit_status']}, expected {vector['expect_exit_status']}",
        )
    for axis, expected in vector.get("expect_axes", {}).items():
        if result["axes"][axis]["result"] != expected:
            raise ConformanceError("INPUT_AMBIGUOUS", f"axis {axis} is {result['axes'][axis]['result']}")


def _reseal(bundle: Path) -> None:
    """Recomputes every digest and size that the manifest lists, and the manifest digest."""
    manifest_path = _scratch_file(bundle, "manifest.json")
    manifest = parse_strict(manifest_path.read_bytes())
    for record in manifest["records"]:
        data = _scratch_file(bundle, record["path"]).read_bytes()
        record["bytes"] = len(data)
        record["sha256"] = sha256_digest(data)
    if manifest.get("chain"):
        data = _scratch_file(bundle, "chain.jsonl").read_bytes()
        manifest["chain"]["bytes"] = len(data)
        manifest["chain"]["sha256"] = sha256_digest(data)
        manifest["chain"]["rows"] = len([line for line in data.split(b"\n") if line])
    core = {k: v for k, v in manifest.items() if k not in ("manifest_digest", "signature")}
    manifest["manifest_digest"] = domain_digest(core, MANIFEST_DOMAIN)
    manifest_path.write_bytes(jcs(manifest))


def run_vector(vector: Dict[str, Any], scratch: Path) -> None:
    """Runs one vector. Returns normally when the outcome matches; raises ConformanceError otherwise."""
    kind = vector["kind"]
    if kind == "jcs":
        data = jcs(vector["input"])
        if "canonical" in vector and data != vector["canonical"].encode("utf-8"):
            raise ConformanceError("INPUT_AMBIGUOUS", "canonical bytes differ")
        return
    if kind == "strict_json":
        parse_canonical(vector["text"].encode("utf-8"))
        return
    if kind == "schema":
        if "def" in vector:
            schema = load_schema(vector["schema"])
            errors = validate(vector["instance"], {"$ref": "#/$defs/" + vector["def"]}, schema)
        else:
            errors = schema_errors(vector["schema"], vector["instance"])
        if errors:
            raise ConformanceError(reason_for_schema_errors(errors), errors[0][1])
        return
    if kind == "task_sequence":
        state = vector["start"]
        for event in vector["events"]:
            state = task_transition(state, event)
        if state != vector["final"]:
            raise ConformanceError("INPUT_AMBIGUOUS", f"ended in {state}")
        return
    if kind == "action_sequence":
        state = vector["start"]
        for event in vector["events"]:
            state = action_transition(state, event)
        if state != vector["final"]:
            raise ConformanceError("INPUT_AMBIGUOUS", f"ended in {state}")
        return
    if kind == "budget_reserve":
        ledger = vector["ledger"]
        after = budget_reserve(ledger, vector["request"])
        if after["reserved"] != vector["expect_reserved"] or not budget_invariant(after):
            raise ConformanceError("INPUT_AMBIGUOUS", "reserved values differ")
        return
    if kind == "dispatch_markers":
        check_dispatch_markers(vector["rows"])
        return
    if kind == "approval_binding":
        check_binding(vector["binding"], vector["binding_digest"])
        return
    if kind == "approval_use":
        binding = vector["binding"]
        digest = approval_binding_digest(binding)
        check_approval_use(binding, digest, vector["use"])
        return
    if kind == "display":
        shown = display_text(vector["value"])
        if any(ord(char) < 0x20 for char in shown):
            raise ConformanceError("INPUT_AMBIGUOUS", "a control character survived")
        if shown != vector["expect_display"]:
            raise ConformanceError("INPUT_AMBIGUOUS", "display text differs")
        return
    if kind == "workspace_spec":
        check_workspace_spec(vector["spec"])
        return
    if kind == "webauthn":
        counter = webauthn_verify(
            vector["algorithm"],
            _decode_hex(vector["public_key_hex"]),
            vector["expectation"],
            vector["client_data_json"].encode("utf-8"),
            _decode_hex(vector["authenticator_data_hex"]),
            _decode_hex(vector["signature_hex"]),
            vector["prior_sign_count"],
        )
        if counter != vector["expect_counter"]:
            raise ConformanceError("INPUT_AMBIGUOUS", "counter differs")
        return
    if kind == "self_acceptance":
        check_self_acceptance(vector["person_subject"], vector["accepted_by_subject"])
        return
    if kind == "evidence_bundle":
        _run_bundle_vector(vector, scratch)
        return
    if kind == "rfc9421":
        key_id = rfc9421_verify(
            _decode_hex(vector["public_key_hex"]),
            vector["parts"],
            vector["fields"],
            vector["now"],
            expected_key_id=vector["expect_keyid"],
        )
        if key_id != vector["expect_keyid"]:
            raise ConformanceError("INPUT_AMBIGUOUS", "key identifier differs")
        return
    if kind == "coordinator_envelope":
        data = coordinator_envelope(vector["status"], vector["body"])
        if vector.get("authority_check"):
            check_authority_decision(data)
        return
    if kind == "admission":
        check_admission(vector["evidence"], vector["requirements"], vector["at"])
        return
    raise ConformanceError("INPUT_AMBIGUOUS", "unknown vector kind " + kind)


def run_one(vector: Dict[str, Any], scratch: Path) -> Tuple[bool, str]:
    expect = vector["expect"]
    if vector["kind"] == "evidence_bundle":
        try:
            run_vector(vector, scratch)
        except (ConformanceError, BundleFault, UnsupportedBundle) as error:
            return False, str(error)
        return True, f"exit status {vector['expect_exit_status']} and the listed axes"
    try:
        run_vector(vector, scratch)
    except ConformanceError as error:
        if expect == "fail" and error.reason == vector.get("expect_reason"):
            return True, "refused with " + error.reason
        return False, f"{error.reason}: {error.detail}"
    except (BundleFault, UnsupportedBundle) as error:
        return (expect == "fail" and vector.get("expect_reason") == "BUNDLE_FAULT"), str(error)
    if expect == "pass":
        return True, "accepted"
    return False, "accepted but refused by specification"


# ---------------------------------------------------------------------------
# Offline verification and the report
# ---------------------------------------------------------------------------

CASE_IDS = tuple(f"OAGS-TC-{number:03d}" for number in range(1, 32))


def _load_vectors() -> Dict[str, Any]:
    return parse_strict(VECTORS_PATH.read_bytes())


def verify_offline(vectors_path: Path = VECTORS_PATH) -> Dict[str, Any]:
    import tempfile

    schema_rows = []
    for name in SCHEMA_NAMES:
        try:
            schema = parse_strict((SCHEMA_DIR / (name + ".schema.json")).read_bytes())
            _check_keywords(schema)
            if schema.get("$id") != SCHEMA_BASE + name + ".schema.json":
                raise SchemaError("wrong $id")
            status, detail = "pass", "schema is well formed"
        except (SchemaError, ConformanceError, OSError, KeyError) as error:
            status, detail = "fail", str(error)
        schema_rows.append({"name": name, "status": status, "detail": detail})

    document = parse_strict(vectors_path.read_bytes())
    results: Dict[str, List[Dict[str, Any]]] = {case: [] for case in CASE_IDS}
    vector_rows = []
    with tempfile.TemporaryDirectory() as scratch_text:
        scratch = Path(scratch_text)
        for vector in document["vectors"]:
            ok, detail = run_one(vector, scratch)
            vector_rows.append({"id": vector["id"], "status": "pass" if ok else "fail", "detail": detail})
            for case in vector["tc"]:
                results[case].append({"id": vector["id"], "ok": ok, "detail": detail})

    cases = []
    for case in CASE_IDS:
        rows = results[case]
        passed = bool(rows) and all(row["ok"] for row in rows)
        if not rows:
            detail = "no vector covers this case"
        elif passed:
            detail = f"{len(rows)} vector{'s' if len(rows) != 1 else ''} behave{'' if len(rows) != 1 else 's'} as specified"
        else:
            failing = [row["id"] for row in rows if not row["ok"]]
            detail = "failing vectors: " + ", ".join(failing)
        cases.append({"id": case, "status": "pass" if passed else "fail", "detail": detail, "vectors": len(rows)})

    passed_cases = sum(1 for case in cases if case["status"] == "pass")
    passed_vectors = sum(1 for row in vector_rows if row["status"] == "pass")
    schemas_ok = all(row["status"] == "pass" for row in schema_rows)
    return {
        "format": REPORT_FORMAT,
        "oags_version": OAGS_VERSION,
        "runner": RUNNER_NAME,
        "schemas": schema_rows,
        "cases": cases,
        "vectors": vector_rows,
        "summary": {
            "cases_total": len(cases),
            "cases_passed": passed_cases,
            "vectors_total": len(vector_rows),
            "vectors_passed": passed_vectors,
            "schemas_total": len(schema_rows),
            "schemas_passed": sum(1 for row in schema_rows if row["status"] == "pass"),
            "conformant": schemas_ok and passed_cases == len(cases) and passed_vectors == len(vector_rows),
        },
    }


def _report_bytes(report: Dict[str, Any]) -> bytes:
    return jcs(report) + b"\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OAGS v1 offline conformance runner")
    sub = parser.add_subparsers(dest="command", required=True)
    offline = sub.add_parser("verify-offline", help="check schemas, run every vector, write a report")
    offline.add_argument("--report", type=Path, help="write the JSON report to this path")
    bundle = sub.add_parser("verify-bundle", help="verify one evidence bundle directory")
    bundle.add_argument("bundle", type=Path)
    bundle.add_argument("--trust", type=Path, required=True, help="flat TOML trust table")
    bundle.add_argument(
        "--require-trusted-signature",
        action="store_true",
        help="refuse an unsigned bundle: status 0 needs a valid signature from a trusted key",
    )
    args = parser.parse_args(argv)

    try:
        if args.command == "verify-offline":
            report = verify_offline()
            data = _report_bytes(report)
            if args.report:
                args.report.write_bytes(data)
            sys.stdout.write(data.decode("utf-8"))
            return 0 if report["summary"]["conformant"] else 1
        trust = load_trust(args.trust)
        result = verify_bundle(args.bundle, trust, require_trusted_signature=args.require_trusted_signature)
        sys.stdout.write(_report_bytes(result).decode("utf-8"))
        return result["exit_status"]
    except (BundleFault, UnsupportedBundle, ConformanceError, OSError) as error:
        sys.stderr.write(f"error: {error}\n")
        if args.command == "verify-bundle":
            return 5 if isinstance(error, BundleFault) else 4 if isinstance(error, UnsupportedBundle) else 5
        return 2


if __name__ == "__main__":
    sys.exit(main())
