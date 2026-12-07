# Foundation Proposal: Open Agent Governance Standard (OAGS)

> **Status:** Pre-submission draft, version `1.0.0-draft`. It is ready for public review and for
> the first adopters. It is not a submission to a foundation yet.

## 1. Summary

Agents now take real actions. They change code, move data, and call paid services. Each system
that wants governance today builds its own approval flow, audit log, and policy engine. Each
design is different, so auditors cannot compare them, and no two can verify each other's record.

The Open Agent Governance Standard (OAGS) defines the common parts. It defines:

1. The authority rule that a local runtime checks before each effect leaves the runtime.
2. The approval object that a human signs, with a digest that names the exact operation.
3. The evidence bundle that an auditor checks offline, with no service.
4. The coordinator protocol that lets an outside console relay decisions, while the runtime keeps
   the final say.
5. The conformance suite that proves an implementation follows these rules.

## 2. Why a Neutral Home

An authority standard cannot succeed if one vendor controls it. The buyer of a governed runtime
must be able to check the runtime, and the runtime's maker must not be the only judge. A neutral
foundation gives:

- a trademark that no single company holds,
- an open change process with more than one organization in the maintainer group,
- patent and copyright commitments that implementers can rely on,
- a conformance mark that a runtime may claim only when a report supports it.

## 3. Proposed Foundation

| Option | Fit | Reason |
| --- | --- | --- |
| LF AI & Data Foundation, Sandbox | Preferred | Governs agent and AI system standards. Fits the schema, vector, and conformance model. |
| OpenSSF | Alternative | Fits the security-focused specs: approval binding, evidence bundle, and signed requests. |
| CNCF Sandbox | Alternative | Fits if the coordinator protocol becomes a cloud-native control plane interface. |

The preferred host is the LF AI & Data Foundation. The project will ask the host's technical
advisory committee which home fits best, and it will accept the host's decision.

## 4. Material to Be Transferred

| Material | License |
| --- | --- |
| Specifications in `spec/` | Community Specification License 1.0 |
| Schemas, vectors, runner, verifier, examples, tests | Apache License 2.0 |
| Governance, charter, contributing, security, conduct files | Apache License 2.0, or as the host requires |
| Project name and any certification mark | Transferred to the host, under its trademark rules |

## 5. Readiness

| Criterion | Status |
| --- | --- |
| Normative specifications, five documents | Complete for version 1.0.0-draft. |
| JSON Schemas, six documents | Complete. The CI checks them with a second validator. |
| Golden vectors and offline runner | Complete. 94 vectors cover 31 test cases. |
| Golden values from a public, independent runtime | Complete. Five approval bindings and one signed bundle come from a public Apache-2.0 fixture. |
| Developer Certificate of Origin enforcement | In CI. |
| Public-boundary check | In CI. |
| Second independent implementation | Open. Needed before a foundation can accept the standard. |
| Multi-organization maintainer group | Open. Needed before a foundation can accept the standard. |
| Public review period | Open. |

## 6. Plan

1. Publish the draft and invite public review of the five specifications.
2. Ask at least two outside organizations to run the conformance suite against their own code.
3. Collect the reports, and fix any gap in the vectors that the reports reveal.
4. Name maintainers from at least two organizations.
5. Submit to the chosen host, with the charter and this proposal.

## 7. Risks

| Risk | Response |
| --- | --- |
| The standard matches one implementation too closely. | The vectors come from a public fixture and from a separate generator. An outside implementation must pass the same vectors. |
| The evidence bundle claims more than it proves. | Spec 03 section 12 lists what the bundle does not prove. The completeness axis is never `valid`. |
| A coordinator becomes an authority. | Spec 04 forbids a coordinator from widening local authority. Test case OAGS-TC-031 checks the preflight deny. |
| Cryptographic code has an error. | The runner checks RFC 8032 test vector 1, and the approval digests match a public fixture. Crypto changes need an independent review before merge. |
