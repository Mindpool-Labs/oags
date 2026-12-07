# Draft Technical Charter: Open Agent Governance Standard (OAGS)

> **Status:** Pre-donation draft. It prepares the project for submission to a neutral open source
> foundation. It becomes binding only when a foundation accepts and adopts it.

## 1. Mission and Scope

The mission of the Open Agent Governance Standard (OAGS) project is to develop, maintain, and
advance open, vendor-neutral specifications, machine-readable JSON schemas, golden test vectors,
and an executable conformance suite for governed agent work.

Governed agent work means that an agent may propose an effect, and that a local runtime decides
whether the effect may leave the runtime. The runtime keeps the final decision. A human approves
an exact operation. Evidence of each step can be checked later, offline.

The scope of the project includes:

1. Normative specifications for:
   - the durable task, grant, lease, and action lifecycle, and the integer budget rules,
   - the approval binding, its canonical digest, and the offline check of a human assertion,
   - the tamper-evident evidence bundle and its offline verification,
   - the optional external coordinator protocol and its signed requests,
   - the substrate interfaces and the conformance profiles.
2. JSON Schema (Draft 2020-12) definitions under `schemas/v1/`.
3. Golden conformance vectors and an offline conformance runner under `conformance/`.
4. A reference offline verifier and a runnable quickstart.

The project does **not** mandate any specific vendor, model family, cloud provider, identity
provider, or commercial service.

## 2. Technical Steering Committee and Governance

1. Technical decisions are made by the maintainers, acting as the Technical Steering Committee
   (TSC), as [`GOVERNANCE.md`](GOVERNANCE.md) describes.
2. All technical discussion, specification edits, and conformance changes happen in public
   repositories and issue trackers.
3. No single organization may hold a majority of voting seats once the project has five or more
   maintainers.
4. A change to a normative requirement, a schema, or a conformance vector follows the review rules
   in [`GOVERNANCE.md`](GOVERNANCE.md).

## 3. Intellectual Property Policy

1. **Code, schemas, and conformance vectors:** Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
2. **Specification prose:** Community Specification License 1.0 ([`SPEC-LICENSE.md`](SPEC-LICENSE.md)).
   It gives clear copyright and patent commitments to implementers.
3. **Inbound contributions:** Every contribution carries a Developer Certificate of Origin
   `Signed-off-by` line ([`DCO`](DCO)).
4. **Trademarks:** After transfer to a neutral foundation, the OAGS name and any certification
   mark belong to the host foundation and follow its trademark guidelines.

## 4. Amendments

An amendment to this charter needs a two-thirds vote of the maintainers. After foundation
onboarding, the foundation's charter amendment process also applies.
