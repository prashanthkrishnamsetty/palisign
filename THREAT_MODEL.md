# Palisign Threat Model

The scenarios Palisign defends against, what it does about each, and what it
deliberately does not claim to solve. Mapped to the OWASP Top 10 for Agentic
Applications (2026) where applicable.

## Why these scenarios

Field data that shaped this design:

- Only ~2.3% of legitimate AI agent sessions carry a verified Web Bot Auth
  signature (Arkose Labs, Q3 2026). A product that hard-denies unsigned
  traffic blocks 97% of legitimate agents.
- False-positive declines are merchants' #1 complaint: 65% report a
  false-positive rate between 2% and 10% of orders (MRC 2026), and real
  incidents (Sephora, Walmart, AutoZone) blocked legitimate purchase agents.
- Agent traffic to US retail grew over 4,700% in a year (Adobe), and verified
  agents convert 2 to 3 times better than average traffic (Spreedly).

Conclusion: the job is not "block bots." The job is graduated trust with
evidence, deployed without ever causing a false decline. That is why monitor
mode exists and why unsigned traffic gets a configurable tier instead of a
hardcoded deny.

## Threat scenarios and controls

| # | Scenario | Control | Status |
|---|----------|---------|--------|
| 1 | Agent impersonation: attacker claims to be a known agent | RFC 9421 signature (Web Bot Auth, Visa TAP, Agent Pay profiles), Ed25519 strict verification; key looked up by the (Signature-Agent URL, keyid) pair, never by keyid alone | Implemented |
| 2 | Replay: attacker captures a valid signed request and resends it | Nonce required for state-changing actions; nonce store keyed by key and nonce, kept until the signature expires; per-key quotas; full store fails closed; nonce'd signatures created before the process started are refused | Implemented |
| 3 | Tampering: attacker modifies the request in flight | State-changing actions need `@method`, `@path`, `@query` (or `@target-uri`) and `content-digest`; the digest is checked against the body. Read-only actions accept Web Bot Auth's `@authority` minimum and report `binding: authority` | Implemented |
| 4 | Stale credential reuse | `created` and `expires` required; 5 min default window for reads (24 h ceiling), 8 min for state-changing actions, 60 s skew | Implemented |
| 5 | Revoked agent | Revoking an entry revokes its id, directory URL and keys in every source; local overrides can revoke agents from read-only sources | Implemented |
| 6 | Reputation shopping: agent active in a weak registry only | `min_registries`; per-registry statuses itemized in the verdict; tags accepted per source | Implemented |
| 7 | Excessive agency (OWASP): compromised or buggy agent overspends | Per-order cap; daily cap reserved atomically, so concurrent orders cannot both slip under it | Implemented |
| 8 | Scope creep (OWASP tool misuse) | Per-tier and per-agent action allowlists | Implemented |
| 9 | Volumetric abuse | Per-client-IP ingress limit before any verification (429, not recorded); sliding-window rate limit keyed by verified identity, else client IP (IPv6 by /64); bounded memory | Implemented |
| 10 | Key compromise and rotation | Directories and entries list several keys; a refetched directory that drops a key stops it verifying; `nbf`/`exp` honored | Implemented |
| 11 | False-positive declines | Monitor mode; graduated tiers; `unclassified` read-only stance for traffic that may be human; 401 + Privacy Pass challenge instead of a flat 403 | Implemented |
| 12 | Audit and dispute | Hash-chained log; every check itemized per decision; decisions fail with 503 if they cannot be recorded; records carrying spend are fsynced | Implemented |
| 13 | Evidence tampering by someone who can write the log | Signed chain heads (`GET /v1/evidence/head`); verifying against a head stored elsewhere detects rewrites and truncation up to that head. The chain alone does not | Implemented (needs heads stored off-box) |
| 14 | Alert fatigue | Optional webhook on every enforced deny | Implemented |
| 15 | Name squatting: exhausting a named agent's rate limit or spend with unsigned requests in its name | Limits and spend keyed by verified identity only; unverified claims never get policy (Web Bot Auth §4.1) | Implemented |
| 16 | Cross-site relay: a signature made for another site replayed here | `origins` allowlist; a signature over any other authority is invalid | Implemented |
| 17 | SSRF through Signature-Agent | HTTPS only, no redirects, no proxies, public addresses only (filtered at DNS resolution), 64 KiB and 3 s limits, 64 keys, coalesced fetches, 8 in flight | Implemented |
| 18 | Signing with published example keys | Known test keys (RFC 9421 B.1.4) rejected by default | Implemented |
| 19 | Crawler impersonation by User-Agent | Registered crawlers verified by IP range plus User-Agent; a User-Agent claiming a registered agent without verification is `impersonation_suspected` | Implemented |
| 20 | Humans mistaken for bots, or bots posing as humans | Privacy Pass tokens (RFC 9578 type 2) bound to a time window, double-spend checked; header heuristics only ever say "likely" | Implemented |
| 21 | Unauthenticated use of the decision and admin APIs | API keys (hashed at rest, constant-time compare, `decide`/`admin` scopes); fail closed with no keys; loopback bind by default; `--insecure-no-auth` refused on non-loopback binds | Implemented |
| 22 | Resource exhaustion through discovery: minting unlisted agents to fill the nonce store, the rate limiter or the directory cache, or to make Palisign fetch arbitrary URLs | Ingress limit per client; unlisted agents fetched only at the well-known path, 5 new directories per client and 60 overall per minute; separate nonce store and rate limiter for attacker-mintable identities, so registered agents are never locked out | Implemented |
| 23 | Mislabelled actions: an integration calls a POST `read_catalog`, so the loose read rules apply to an order | Any unsafe method (POST, PUT, PATCH, DELETE, ...) is state-changing regardless of the action label | Implemented |
| 24 | Rate-limit lockout by replaying a captured nonce-less signature | Nonce-less signatures are rate-limited per (agent, client IP), apart from the agent's own bucket; reads default to 5-minute lifetimes | Implemented |
| 25 | Restart resets: daily caps and replay state lost on restart or crash | Daily spend rebuilt from the evidence log at startup; nonce'd signatures created before startup refused | Implemented |
| 26 | False declines of real crawlers outside a stale IP list | Complete published ranges (IPv4 and IPv6) plus forward-confirmed reverse DNS fallback, cached and budgeted | Implemented |
| 27 | Policy disclosure: verdicts reveal caps, spend, registries and rules to the requester | Clients get only decision, coarse reason, evidence id and challenge headers; the full verdict stays with API-key holders; `/verify` shows signature details only | Implemented |
| 28 | Unaudited or forged trust changes: registry files edited, admin changes unrecorded, a rule inherited by a reused name | Signed registry files (`registry.signers`); server-signed writable registry; `startup` and `registry_change` records in the evidence log; submissions may not shadow curated ids; rules can be bound to the operator's domain | Implemented |
| 29 | Understated amount: the forwarded envelope claims less than the signed body | When both state an amount they must match | Implemented |

## OWASP Top 10 for Agentic Applications mapping

- **Identity abuse / agent impersonation** → scenarios 1, 2, 5, 10, 15, 16, 18, 19, 24, 26, 28
- **Excessive agency** → scenarios 7, 8, 9, 23, 25, 29
- **Resource exhaustion** → scenarios 9, 17, 22
- **Insecure inter-agent communication (ASI07)** → scenarios 1, 3, 16 (Palisign
  sits at the boundary where another party's agent talks to your system)
- **Rogue agents** → scenarios 5, 7, 9, 12

## Out of scope (honest limits)

1. **Signature proves key possession, not intent.** A verified agent can still
   be driven by a fraudster or hijacked via prompt injection upstream. Palisign
   limits the blast radius (caps, scopes, rates); it does not read minds.
   Pair with transaction-level fraud scoring.
2. **Prompt injection inside the agent** happens before the request reaches us.
   Our caps and scopes are containment, not prevention.
3. **Who the human is.** Privacy Pass proves an attester vouched for the
   client, not who the person is, and tokens can be farmed by people who pass
   attestation. Identity of the principal behind an agent belongs to KYC
   providers and to payment-network consumer tokens (Visa TAP's consumer
   recognition object, which Palisign does not verify yet).
4. **Unsigned bots that imitate browsers well.** Header heuristics catch
   careless automation only. Network-wide fingerprinting (JA4, behavior) is
   what edges like Cloudflare are for; Palisign consumes their score.
5. **Authority-bound signatures are replayable until they expire.** Web Bot
   Auth allows signatures over `@authority` alone. Palisign accepts them for
   read-only actions and reports `binding: authority`; rate limits bound the
   damage.
6. **Single-node state.** Nonces and rate limits are in-process; spend is
   rebuilt from the local evidence log. Several nodes need shared state or
   sticky routing, and rate limits reset on restart.
9. **Client IP behind a proxy.** Direct endpoints use the TCP peer address.
   Behind a CDN or load balancer every client shares the proxy's IP until
   trusted-proxy handling lands; use `/v1/decisions` with `client_ip` there.
10. **Evidence log growth.** The log is not rotated yet, and signed heads are
    only produced on request. Store heads off the machine yourself.
7. **Mock payment-network registries.** Live Visa TAP and Mastercard Agent Pay
   key stores need partnership agreements; until then those sources are local
   mirrors.
8. **Directory domain binding.** Web Bot Auth's signed directory responses
   (Appendix B) are not verified yet, so a directory URL is trusted as "whoever
   controls this URL", nothing more.
