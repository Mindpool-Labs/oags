# 06. Browser Governance Profile (`oags-browser-v1`)

**Version:** 1.0.0-draft
**Status:** Normative for browser tool governance, wire schemas, transport admission, and receipt chaining
**Reference Implementation:** `oags-browser-guard` (`v0.1.0` Chromium CDP pipe; `v0.2.0` W3C WebDriver BiDi read-only)

## 1. Scope

This specification defines the OAGS Browser Governance Profile (`oags-browser-v1`). It governs how an OAGS runtime mediates an untrusted web browser engine on behalf of an autonomous agent without exposing raw browser control protocols, host credentials, or unapproved network mutations.

A conformant browser guard wraps unmodified upstream browser engines (for example, Chromium or Firefox). It MUST NOT require a custom browser engine fork.

## 2. Trust Model and Boundaries

1. **Untrusted surfaces:** The agent, proposed tool arguments, page DOM, page JavaScript, downloaded bytes, and DNS answers are untrusted.
2. **Trusted authority:** The operator (or OAGS runtime) owns grant issuance, mutation approval, and durable mutation intent checkpoints.
3. **Guard isolation:** The guard MUST keep its ephemeral session signing key, proxy credentials, browser control pipe, and operator socket inaccessible to both the agent and page code.
4. **Zero pre-provisioned credentials:** No pre-provisioned cookies, API keys, passwords, or private keys may enter the browser profile.
5. **Deployment boundary:** On a single-user workstation, the guard enforces policy over a private control pipe and loopback egress proxy. On multi-user hosts or untrusted workloads, the browser MUST run inside an isolated microVM or confidential VM whose kernel network boundary restricts browser egress strictly to the session proxy.

## 3. Wire Schemas and Canonical Signing

All signed records use strict UTF-8 JSON with unknown fields rejected fail-closed (`null` distinguished from absent), RFC 8785 JSON Canonicalization Scheme (JCS, UTF-16 code-unit object key ordering and ES6 number serialization), and domain-separated Ed25519 signatures over `domain_tag || jcs(payload_without_signature)`.

| Schema | Domain Tag (NUL-terminated) | Purpose |
| --- | --- | --- |
| `oags.browser.grant.v1` | `oags.browser.grant.v1\0` | Scoped session authority bound to `audience_sha256 = sha256(session_pubkey)`, allowed origins, read path prefixes, tool/snapshot/duration budgets, screenshot opt-in, and optional private CIDR allowlist. |
| `oags.browser.approval.v1` | `oags.browser.approval.v1\0` | Single-use operator approval bound to `(grant_id, session_id, action_hash, approval_nonce, issued_at, expires_at)`. |
| `oags.browser.genesis.v1` | `oags.browser.genesis.v1\0` | First record of a session ledger binding `session_pubkey`, `audience_sha256`, grant digest, and optional `attestation_ref` (`null` when absent). |
| `oags.browser.receipt.v1` | `oags.browser.receipt.v1\0` | Hash-chained Ed25519 receipt linking `prev_hash`, monotonic sequence, tool/action outcome, denial reason code, and embedded approval when a mutation was released. |

Any receipt chain verifier MUST verify the genesis signature, `audience_sha256 == sha256(session_pubkey)`, every `prev_hash` link, monotonic sequence numbers, and every embedded approval against the genesis grant and trusted issuer keys.

## 4. Network, Method, and DOM Enforcement

### 4.1 URL and Network Guard

1. **Scheme restriction:** Only `https://` is permitted. `file://`, `chrome://`, `chrome-extension://`, `devtools://`, `about:config`, `javascript:`, `data:`, `view-source:`, `blob:` (cross-origin), `ws://`, and `wss://` MUST be rejected fail-closed.
2. **Non-overridable address denies:** Loopback (`127.0.0.0/8`, `::1`), link-local and metadata ranges (`169.254.0.0/16`, `fe80::/10`), multicast, unspecified, and reserved ranges MUST be denied unconditionally before connection, including after IPv4-mapped IPv6 normalization.
3. **Connect-time IP pinning:** Every DNS resolution MUST be validated against the address policy before dialing, and the proxy MUST connect directly to the validated IP without a second lookup.
4. **Proxy authentication isolation:** The session egress proxy MUST require a fresh per-session 256-bit `Proxy-Authorization` credential and answer authentication challenges ONLY when the browser reports `source == "Proxy"`.

### 4.2 Method Gate and Mutation Ceremony

1. **Read-only baseline:** `GET`, `HEAD`, and `OPTIONS` with an empty request body are eligible for scoped read grants. Any non-empty request body on `GET`, `HEAD`, or `OPTIONS` MUST be treated as a mutation.
2. **Fail-closed body inspection:** Mutating requests require deterministic preview parsing (`application/json` or `application/x-www-form-urlencoded`, capped at 8 KiB, rejecting lossy numbers). Uninspectable or oversized bodies MUST fail closed without prompting for approval.
3. **Exact held-request release:** A paused mutating request may be released ONLY after:
   - The operator signs a single-use `oags.browser.approval.v1` matching the exact `action_hash`.
   - The operator durably acknowledges the synchronous mutation intent checkpoint.
   - Both grant and approval monotonic deadlines are re-checked after the checkpoint ack.
   - The held request bytes, URL, method, and headers match the approved `action_hash` without modification.

### 4.3 DOM Sanitization and Element References

1. Accessibility/DOM snapshots MUST strip `<script>`, `<style>`, `<noscript>`, `<template>`, comments, and hidden nodes, cap serialized output to `min(65536, grant.max_snapshot_bytes)`, and wrap content in a structured envelope marked `untrusted_page_data: true`.
2. Element references (`ref_id`) MUST be opaque, bound to `(session_id, frame_id, doc_epoch, backend_node_id)`, cleared on main-frame navigation commit, and convey no independent authority.
3. `fill` MUST fail closed on secret fields (`type=password`, `autocomplete=current-password|new-password|one-time-code`).

## 5. Transport Admission Profiles

| Profile | Engine Transport | Capabilities | Admission Requirement |
| --- | --- | --- | --- |
| `cdp_pipe` | Chromium `--remote-debugging-pipe` (FD 3/4, zero TCP listener) | Read + Approved Mutations | `RLIMIT_CORE=0`, verified `Browser.getBrowserCommandLine` allowlist (including exact `--proxy-server` and `--user-data-dir`), WebSocket constructor disabled, native browser sandbox retained. |
| `webdriver_bidi_readonly` | W3C WebDriver BiDi (`network.beforeRequestSent`) | Read-Only Only | Admitted ONLY when every page-initiated write (`POST`/`PUT`/`PATCH`/`DELETE`, `GET`-with-body, `ws://`/`wss://`) is deterministically failed closed via `network.failRequest`. Mutating tools MUST fail closed until BiDi supports full request-body pause. |

## 6. Conformance Case Matrix

| Case ID | Requirement Verified |
| --- | --- |
| `OAGS-BR-001` | RFC 8785 JCS UTF-16 key ordering and string escaping match published golden vectors. |
| `OAGS-BR-002` | `oags.browser.grant.v1` signature, `audience_sha256`, and strict key-set validation. |
| `OAGS-BR-003` | `oags.browser.approval.v1` single-use nonce, expiry, and `action_hash` binding. |
| `OAGS-BR-004` | Non-overridable loopback, link-local, metadata (`169.254.169.254`), and IPv4-mapped IPv6 denial. |
| `OAGS-BR-005` | Forbidden schemes (`file://`, `chrome://`, `javascript:`, `data:`, `ws://`, `wss://`) fail closed offline. |
| `OAGS-BR-006` | Non-empty body on `GET`/`HEAD`/`OPTIONS` treated as mutation fail-closed. |
| `OAGS-BR-007` | Uninspectable, oversized (`> 8 KiB`), or lossy-number mutation bodies rejected with zero prompt. |
| `OAGS-BR-008` | Held request release blocked until synchronous operator checkpoint ack and post-ack deadline re-check. |
| `OAGS-BR-009` | Body/header/URL tamper between approval and release aborts fail-closed. |
| `OAGS-BR-010` | DOM snapshot strips hidden/script/style nodes, enforces byte cap, and sets `untrusted_page_data: true`. |
| `OAGS-BR-011` | Stale `ref_id` rejected after navigation commit; password/OTP fields rejected on `fill`. |
| `OAGS-BR-012` | `cdp_pipe` validates `Browser.getBrowserCommandLine` allowlist and rejects script launchers under SHA-256 pin. |
| `OAGS-BR-013` | `webdriver_bidi_readonly` fails closed on `Submit` and all page-initiated writes. |
| `OAGS-BR-014` | Offline ledger verifier detects genesis mismatch, `prev_hash` tampering, truncation, and untrusted signers. |
