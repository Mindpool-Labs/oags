# Contributing

Thank you for helping improve the Open Agent Governance Standard (OAGS).

## Developer Certificate of Origin

Every commit MUST carry a `Signed-off-by` line that certifies the
[Developer Certificate of Origin 1.1](DCO). Use `git commit -s`:

```sh
git commit -s -m "spec(02): clarify the use-time check order"
```

The sign-off name and email MUST match the commit author. A pull request with an unsigned commit
cannot merge. To sign off earlier commits on your branch:

```sh
git rebase --signoff main
```

## Licensing of Contributions

- Changes to specification prose in `spec/` are contributed under the Community Specification
  License 1.0 ([`SPEC-LICENSE.md`](SPEC-LICENSE.md)).
- Changes to schemas, vectors, the runner, the verifier, the examples, tests, and all other files
  are contributed under the Apache License 2.0 ([`LICENSE`](LICENSE)).

## What a Good Change Contains

1. One topic per pull request.
2. Normative changes come with tests. A change to a `MUST` or `SHOULD`, or to a schema, adds or
   changes an `OAGS-TC-*` case and at least one vector in `conformance/tools/generate_vectors.py`.
3. Vendor neutrality. Normative text, schemas, vectors, and governance documents name no vendor,
   product, or commercial service, and contain no local file paths or personal identifiers.
   Reference implementations go in [`implementations/README.md`](implementations/README.md).
4. Synthetic examples. Vectors and examples contain no real credentials, prompts, responses, or
   customer data.
5. Plain language. Use RFC 2119 keywords in capitals only for requirements.

## Verify Before You Open a Pull Request

Run these commands from the repository root. All of them MUST pass.

```sh
python3 -m unittest discover -s . -v
python3 conformance/tools/generate_vectors.py --output "$TMPDIR/oags-v1-vectors.json"
cmp "$TMPDIR/oags-v1-vectors.json" conformance/vectors/oags-v1-vectors.json
python3 examples/quickstart-demo/run_demo.py
python3 scripts/public_boundary_check.py
```

The runner and its tests use the Python 3 standard library only. Do not add a third-party
dependency to the runner or the verifier. The CI workflow may install an additional checker.

## Commit Messages

Use the Conventional Commits format, for example `spec(03): ...`, `schema: ...`,
`conformance: ...`, `docs: ...`.

## Review

[`GOVERNANCE.md`](GOVERNANCE.md) describes the review and approval rules, including the longer
review period for normative changes.
