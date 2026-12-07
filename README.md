# Open Agent Governance Standard (OAGS)

**Version:** 1.0.0-draft

OAGS is an open, vendor-neutral standard for governed agent work. It answers four questions
about each effect that an agent wants to make:

1. Is the agent allowed to make it, under a grant and a policy?
2. Did a named human approve this exact operation?
3. Did the runtime send it once, and stop when the outcome was unknown?
4. Can a third party check the record later, offline, without a service?

OAGS does not run agents. It does not choose models. It does not route prompts. It defines the
authority rules, the approval format, the evidence format, and the tests that prove an
implementation follows them.

## The Problem in One Picture

```text
 agent proposes an effect
          |
          v
 +----------------------------+   no    +----------------------------+
 | local runtime checks grant |-------->| denied, recorded           |
 | policy, budget, lease,     |         +----------------------------+
 | admission, approval        |
 +----------------------------+
          | yes
          v
 +----------------------------+
 | human approves the exact   |   approval covers one digest
 | operation (WebAuthn)       |
 +----------------------------+
          |
          v
 +----------------------------+   unknown outcome?   +----------------------+
 | intent, then marker,       |--------------------->| stop, reconcile      |
 | then one send              |                      | before any retry     |
 +----------------------------+                      +----------------------+
          |
          v
 +----------------------------+
 | signed evidence bundle     |----> auditor verifies offline
 +----------------------------+
```

## What OAGS Specifies

| Spec | Topic | Key rule |
| --- | --- | --- |
| [01](spec/01-authority-and-state-machine.md) | Authority and state machine | The runtime checks authority again just before the effect leaves. |
| [02](spec/02-cryptographic-approval-binding.md) | Approval binding | An approval covers one canonical digest, and the check runs again at each use. |
| [03](spec/03-tamper-evident-evidence-bundle.md) | Evidence bundle | A signed manifest lists every file. A chain file links the records. |
| [04](spec/04-external-coordinator-protocol.md) | Coordinator protocol | Requests are signed. The runtime polls outbound. A coordinator never widens local authority. |
| [05](spec/05-substrate-interfaces-and-conformance.md) | Interfaces and conformance | Three interfaces, two profiles, and 31 test cases. |

Each spec has a JSON Schema in [`schemas/v1/`](schemas/v1/), and its checks run in the
[conformance suite](conformance/).

## Where OAGS Fits

OAGS works beside the other open standards. It does not replace them.

| Standard | The question it answers | What OAGS adds |
| --- | --- | --- |
| Model Context Protocol (MCP) | How does an agent reach tools and data? | Whether a tool effect may happen, and who approved it. |
| Agent2Agent (A2A) | How do agents exchange tasks with each other? | Authority that stays with the local runtime, not the peer. |
| OpenTelemetry | What happened, as traces and metrics? | Signed, tamper-evident evidence that a verifier can check offline. |
| Open Intelligence Placement Standard (OIPS) | Where should inference run, without reading content? | The authority to act. A placement is advisory and never authority. |

## Conformance Profiles

| Profile | Must pass | Use it when |
| --- | --- | --- |
| Conformant Runtime | OAGS-TC-001 to OAGS-TC-029. Also TC-030 and TC-031 if it supports the coordinator. | You run governed effects locally. |
| Conformant Coordinator | OAGS-TC-001 to TC-004, TC-016, TC-030, TC-031. | You send requests, or relay decisions, to a runtime. |

Self-certification is a claim backed by a report in the `oags-conformance-report-v1` format.
See [Spec 05](spec/05-substrate-interfaces-and-conformance.md#53-self-certification-report).

## Quickstart

Requires Python 3.11 or later. No package installs are needed.

```sh
python3 examples/quickstart-demo/run_demo.py          # approval, bundle, and report, offline
python3 -m unittest discover -s . -v                  # the full test suite
python3 conformance/oags_conformance.py verify-offline --report report.json
python3 implementations/reference-verifier/oags_verify.py verify-bundle \
    conformance/vectors/bundles/signed-dispatch --trust conformance/vectors/bundles/trust-keys.toml
```

The bundle in the last command comes from a public Apache-2.0 runtime fixture. It shows a signed
manifest that verifies on every axis.

## Repository Layout

```text
spec/                    five normative specifications (prose: CCL 1.0)
schemas/v1/              six JSON Schemas, Draft 2020-12
conformance/             offline runner, golden vectors, generator, tests (Apache-2.0)
examples/quickstart-demo/  offline end-to-end run
implementations/         reference offline verifier, and the list of known implementations
docs/                    LF proposal and enterprise use cases
scripts/                 public-boundary check, independent schema check
tests/                   repository-level tests
```

## Reference Implementations

Known implementations are listed, without endorsement, in
[`implementations/README.md`](implementations/README.md). OAGS does not require any of them.

## Governance, Licensing, and Contributing

- Governance: [`GOVERNANCE.md`](GOVERNANCE.md) and the draft [`CHARTER.md`](CHARTER.md).
- Code, schemas, vectors: Apache License 2.0 ([`LICENSE`](LICENSE)).
- Specification prose: Community Specification License 1.0 ([`SPEC-LICENSE.md`](SPEC-LICENSE.md)).
- Contributions need a Developer Certificate of Origin sign-off ([`DCO`](DCO)).
- Start with [`CONTRIBUTING.md`](CONTRIBUTING.md). Report security issues through [`SECURITY.md`](SECURITY.md).
- Project proposal: [`docs/LF-PROPOSAL.md`](docs/LF-PROPOSAL.md). Enterprise scenarios: [`docs/USE-CASES.md`](docs/USE-CASES.md).

OAGS is a draft. No foundation has accepted it yet.
