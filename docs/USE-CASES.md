# Enterprise Use Cases

Four scenarios show where OAGS adds control that a log alone does not give. Each scenario shows
the problem, the flow, and the proof that a verifier can check.

## 1. Regulated Code and Pull-Request Execution

**Problem.** An agent opens a pull request and then merges it. A regulator asks who approved the
merge, which exact change was merged, and whether the agent could have merged a different change.

**Flow.**

```text
 agent: open PR #17          runtime: check grant, policy, lease
        |                              |
        v                              v
 approval binding names:   reviewer approves the digest on a hardware key
 repo, PR 17, commit abc,   (the rendered text shows the digest in full)
 method = merge                        |
                                       v
                           intent, marker, one send to the forge
                                       |
                                       v
                           signed evidence bundle for the task
```

**What OAGS gives.** The approval covers one canonical digest. A changed commit or a changed
method gives a different digest, and the merge is refused with `APPROVAL_DIGEST_MISMATCH`. The
bundle proves the order of events. The auditor checks the bundle with the reference verifier.

## 2. Financial and Data Operations

**Problem.** An agent batch-updates records in a ledger. A budget error or a repeated send can
move money twice. The operations team needs a bound on what the agent may spend.

**Flow.** The budget is an integer ledger for each unit, such as operations or currency minor
units. A hard cap reserves the amount before the send. A reservation above the available amount
is refused with `BUDGET_UNAVAILABLE`. An unknown provider result stops retries until a named
reconciler checks the ledger.

**What OAGS gives.** Integer arithmetic removes rounding error. The single-send rule means one
marker per attempt, so a crash never sends the same payment twice. An unknown result becomes
`reconcile_needed`. It does not become success.

## 3. Human-in-the-Loop Step-Up with a Hardware Key

**Problem.** A high-value action needs a person to confirm it. A password or a chat click does not
prove that the person saw the exact action.

**Flow.** The runtime pauses the task in `paused_approval`. The approver's hardware key signs a
WebAuthn assertion over the statement. The statement holds the binding digest. The runtime checks
the assertion offline: the origin, the challenge, the user-verified flag, the sign counter, and the
signature. It then checks the approval at use: the digest, the window, and the nonce.

```text
 runtime                         approver's device
 --------                        -----------------
 binding digest D  ---------->   shows: "approve digest D" (escaped text)
                                 signs challenge = base64url(SHA-256(statement))
 <-------- assertion ----------
 verify offline: origin, flags, counter, signature
 check at use: digest == D, now < expires_at, nonce unused
```

**What OAGS gives.** The approver cannot approve a different operation without changing the
digest. A display that hides a control character is escaped. A person cannot accept a credential
for that same person.

## 4. Offline Auditor Verification

**Problem.** A regulator or an internal audit team must check the record without access to the
runtime's database or the vendor's service. Some auditors work in networks with no outside access.

**Flow.** The auditor receives the bundle directory and the trust table of public keys. The
auditor runs the verifier on a laptop with no network.

```sh
python3 implementations/reference-verifier/oags_verify.py verify-bundle ./bundle --trust ./keys.toml
```

**What OAGS gives.** Each file has a digest in a signed manifest. The chain links each record to a
row. The verifier reports each axis: schema, chain, key trust, and signature. It reports
completeness as `unknown`, because a chain file cannot prove that no row is missing. The auditor
knows exactly what the bundle proves and what it does not.
