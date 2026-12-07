# Quickstart Demo

`run_demo.py` runs four checks, offline, in about a second. It uses the Python 3 standard library
only. It writes no file and opens no socket.

```sh
python3 examples/quickstart-demo/run_demo.py
```

## What It Checks

| Step | What it shows |
| --- | --- |
| Binding digest | A golden approval binding has the digest that the specification gives. |
| Approver assertion | A simulated WebAuthn assertion over the approval statement verifies offline. |
| Use window | The approval is accepted inside its window and refused at its expiry. |
| Evidence bundle | A signed bundle verifies on the schema, chain, key, and signature axes. |
| Conformance | The suite reports every case passing. |

The approver key in the demo is a public test value. It protects nothing.

## Expected Output

```text
OAGS v1 quickstart (offline, no network, no files written)
  PASS  binding digest matches the golden value: sha-256:2812d78f8c8032c8b623107a4e1ac6bc45f4e52f0b8f3755bb4ebbf5c0683493
  PASS  approver assertion verifies offline: sign counter 5
  PASS  approval accepted inside its window: nonce unused
  PASS  approval refused at its expiry: APPROVAL_EXPIRED
  PASS  evidence bundle verifies offline: exit 0: schema=valid, chain=valid, key_trust=valid, signature=valid
  PASS  conformance suite reports every case: 31/31 cases, 94/94 vectors
ALL CHECKS PASSED
```

Exit status is 0 when every check passes, and 1 otherwise.
