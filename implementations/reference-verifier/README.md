# Reference Offline Verifier

`oags_verify.py` lets a third party check an OAGS evidence bundle and an approval binding with no
service and no network. It is a small command line. It calls the primitives in
[`conformance/oags_conformance.py`](../../conformance/oags_conformance.py), so both tools agree.

## Commands

```sh
# Verify a bundle against a trust table of public keys.
python3 oags_verify.py verify-bundle <bundle-dir> --trust <keys.toml> [--require-trusted-signature] [--json]

# Verify an approval binding against the digest that the approval names.
python3 oags_verify.py verify-binding <binding.json> --digest sha-256:<hex> [--use <use.json>] [--json]
```

A use record holds `now`, `presented_digest`, and `consumed_nonces`. Each member is required. An
empty `consumed_nonces` list must be written out; the command never assumes it. `now` uses the
schema timestamp form with an explicit offset, for example `2026-09-16T12:30:00.000+00:00`. A use
record that breaks these rules has status 5. The command checks the digest, the window, and the
nonce, in that order.

## Unsigned Bundles

Without `--require-trusted-signature`, `verify-bundle` inspects a bundle. An unsigned bundle with a
valid schema and chain has status 0. Status 0 then shows only that the files agree with the
manifest. It does not prove origin, because a party that can rewrite the bundle can rewrite every digest in it.

With `--require-trusted-signature`, status 0 needs both a valid signature and a trusted key. An
unsigned bundle has status 2, and a bundle signed by a key outside the trust table has status 3.
Use this flag whenever the result decides whether to accept the evidence.

## Exit Status

| Command | Status | Meaning |
| --- | --- | --- |
| `verify-bundle` | 0 | Verified. Without `--require-trusted-signature`, an unsigned bundle can have status 0. |
| | 2 | A schema, chain, or signature axis is invalid, or the bundle is unsigned and `--require-trusted-signature` is given. |
| | 3 | The bundle is signed by a key that the trust table does not hold. |
| | 4 | Unsupported schema major version. |
| | 5 | Unreadable, oversized, malformed, or unsafe input. |
| `verify-binding` | 0 | Accepted. |
| | 2 | Refused, with the reason code. |
| | 5 | Unreadable or malformed input, including a use record with a missing member or a time with no offset. |

## Tests

```sh
python3 -m unittest discover -s . -v
```

Run this from the repository root. The root suite includes these tests.
