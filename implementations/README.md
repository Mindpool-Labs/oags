# Known Implementations

This page lists public implementations that work with OAGS. The list is informative. It does not
endorse any implementation, and OAGS does not require any of them. An implementation claims
conformance only through a report in the `oags-conformance-report-v1` format
([Spec 05, section 5.3](../spec/05-substrate-interfaces-and-conformance.md#53-self-certification-report)).

| Implementation | Repository | Role | License |
| --- | --- | --- | --- |
| Task Runtime v0.2.1 | [Mindpool-Labs/task-runtime](https://github.com/Mindpool-Labs/task-runtime) | Customer-local governed task runtime. Its wire forms and fixtures are the source of the golden values in this suite. | Apache-2.0 |
| ne-enclave v0.2.0 | [Mindpool-Labs/ne-enclave](https://github.com/Mindpool-Labs/ne-enclave) | Isolated execution runtime. See Spec 05 for the workspace interface. | Apache-2.0 |
| Bowline | [Mindpool-Labs/bowline](https://github.com/Mindpool-Labs/bowline) | Optional placement evidence supplier. Placement is advisory and is never authority. | Apache-2.0 |
| OIPS | [Mindpool-Labs/oips](https://github.com/Mindpool-Labs/oips) | Placement standard that the placement adapter can refer to. | Apache-2.0 (code), CCL 1.0 (prose) |

## Reference Tools in This Repository

| Tool | Path | Role |
| --- | --- | --- |
| Conformance runner | [`conformance/oags_conformance.py`](../conformance/oags_conformance.py) | Checks the schemas and the golden vectors, and writes the report. |
| Reference verifier | [`reference-verifier/`](reference-verifier/) | Verifies an evidence bundle and an approval binding offline. |

## Adding an Entry

Open a pull request that adds one row. The row must name a public repository, a version, and a
license. It must not claim conformance until a report exists. Use the public-boundary check
before you open the pull request.
