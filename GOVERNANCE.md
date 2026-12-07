# Governance

The Open Agent Governance Standard (OAGS) is an open, vendor-neutral specification project. This
document describes how the project makes decisions. The project is designed to be hosted by a
neutral open source foundation.

## Principles

1. **Vendor neutrality.** Normative text, schemas, and conformance vectors name no vendor, product,
   or commercial service. Reference implementations appear only as non-normative examples in
   [`implementations/README.md`](implementations/README.md).
2. **Open participation.** Anyone can open an issue, propose a change, or review a change.
3. **Decisions in public.** Specification decisions happen in public issues and pull requests.
4. **Conformance by evidence.** A behavior is normative when a schema, a vector, or a runner check
   can test it. Where a check is not possible, the text says why.

## Roles

| Role | Responsibility | How to join |
| --- | --- | --- |
| Contributor | Opens issues, proposes changes, reviews. | Make a signed-off contribution. |
| Maintainer | Reviews and merges changes, triages issues, prepares releases. | Nomination by a maintainer and lazy consensus of the maintainers. |
| Specification Editor | Owns the coherence of one specification document. | Appointment by the maintainers. |

The current maintainers are listed in [`MAINTAINERS.md`](MAINTAINERS.md). Maintainers come from
more than one organization. No single organization may hold a majority of maintainer seats once
the project has five or more maintainers.

## Decision Process

1. **Lazy consensus.** Most changes merge after review by one maintainer and no unresolved
   objection for at least three business days.
2. **Normative changes.** A change to a `MUST`, `MUST NOT`, `SHOULD`, or `SHOULD NOT`, to a schema,
   or to a conformance vector needs approval from two maintainers from different organizations,
   and at least seven calendar days of public review.
3. **Voting.** When consensus fails, any maintainer can call a vote. A change passes with a
   two-thirds majority of the maintainers who vote, and at least half of all maintainers vote.
4. **Conflicts of interest.** A maintainer discloses a conflict of interest and abstains from a
   vote that directly favors the maintainer's employer's implementation over another.

## Versioning

1. Releases use semantic versioning, `MAJOR.MINOR.PATCH`, with an optional pre-release label such
   as `-draft`.
2. A change that makes a previously conformant implementation non-conformant is a major change.
3. Schemas carry the major version in their `$id` path (`/schemas/v1/`).
4. Case identifiers (`OAGS-TC-nnn`) are never reused for a different check.

## Intellectual Property

- Specification prose: Community Specification License 1.0 ([`SPEC-LICENSE.md`](SPEC-LICENSE.md)).
- Schemas, vectors, and code: Apache License 2.0 ([`LICENSE`](LICENSE)).
- Every commit carries a Developer Certificate of Origin sign-off ([`DCO`](DCO)).

## Changes to This Document

A change to this document follows the process for normative changes.
