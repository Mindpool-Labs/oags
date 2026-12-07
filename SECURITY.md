# Security Policy

## Scope

This policy covers:

- A defect in a normative specification that weakens a trust boundary. An example is a rule
  that lets credential material reach a workspace, or lets a coordinator widen local authority.
- A schema that accepts a document that the specification forbids.
- A defect in the conformance runner or the reference verifier. An example is a check that
  accepts a forged signature, a window that is not enforced, or a bundle path that escapes its
  directory.

A defect in a specific implementation belongs to that implementation's own security process.

## Reporting a Vulnerability

Report privately through the repository host's private vulnerability reporting feature
("Report a vulnerability" on the Security tab). Do not open a public issue for an unfixed
vulnerability.

Include:

1. The affected document, schema, vector, or program, and its version.
2. A minimal document or command that shows the problem.
3. The expected result and the observed result.

Do not include real credentials, prompts, or customer data in a report.

## Process

| Step | Target |
| --- | --- |
| Acknowledge the report | 3 business days |
| Initial assessment | 10 business days |
| Fix or mitigation plan | 30 days for a confirmed issue |
| Public advisory | After a fix is available, coordinated with the reporter |

The maintainers credit the reporter in the advisory unless the reporter asks otherwise.

## Runner Hardening

The conformance runner and the reference verifier use the Python 3 standard library only. They
open no socket and read no network state. They run no shell and no dynamic code evaluation. They
refuse duplicate JSON members, non-JSON constants, and symbolic links in a bundle. They bound
every file read to a documented size. They never write a secret into a report.
