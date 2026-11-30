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
| 1 | Agent impersonation: attacker claims to be a known agent | Ed25519 signature over method, path, body digest, timestamp, nonce, agent id; key fetched from registries | Implemented |
| 2 | Replay: attacker captures a valid signed request and resends it | Per-signature nonce, server-side nonce cache with TTL; second presentation returns `replayed` | Implemented |
| 3 | Tampering: attacker modifies body/path of a signed request in flight | Body digest and path are inside the signed canonical string | Implemented |
| 4 | Stale credential reuse: signature generated long ago | `Signature-Created` timestamp, 300s max clock skew | Implemented |
| 5 | Revoked agent: credentials pulled by a registry after compromise | Revocation checked across ALL registries; revoked anywhere = denied everywhere | Implemented |
| 6 | Reputation shopping: agent active in a weak registry only | `min_registries` policy knob; registry statuses itemized in the verdict | Implemented |
| 7 | Excessive agency (OWASP): compromised or buggy agent overspends | Per-order cap + cumulative daily cap per agent | Implemented |
| 8 | Scope creep (OWASP tool misuse): agent performs actions beyond its mandate | Per-tier/per-agent action allowlists | Implemented |
| 9 | Volumetric abuse: scraping, inventory-hoarding, runaway loops | Sliding-window rate limit per agent, per-rule override | Implemented |
| 10 | Key compromise and rotation: operator must rotate without downtime | Registry entries accept multiple concurrent public keys | Implemented |
| 11 | False-positive declines: legitimate agents blocked, revenue lost | Monitor mode (classify, never block) + graduated tiers (verified-unknown gets read-only, not a 403) | Implemented |
| 12 | Audit/dispute: "why did the agent's order go through / get blocked?" | Hash-chained, tamper-evident evidence log; every check itemized per decision | Implemented |
| 13 | Evidence tampering: insider edits history after an incident | Each record's hash covers the previous record's hash; `python -m palisign.evidence` verifies the chain | Implemented |
| 14 | Alert fatigue: denies go unnoticed | Optional webhook on every enforced deny (`PALISIGN_ALERT_WEBHOOK`) | Implemented |

## OWASP Top 10 for Agentic Applications mapping

- **Identity abuse / agent impersonation** → scenarios 1, 2, 5, 10
- **Excessive agency** → scenarios 7, 8, 9
- **Insecure inter-agent communication (ASI07)** → scenarios 1, 3 (Palisign sits
  at the boundary where another party's agent talks to your system)
- **Rogue agents** → scenarios 5, 7, 9, 12

## Out of scope (honest limits)

1. **Signature proves key possession, not intent.** A verified agent can still
   be driven by a fraudster or hijacked via prompt injection upstream. Palisign
   limits the blast radius (caps, scopes, rates); it does not read minds.
   Pair with transaction-level fraud scoring.
2. **Prompt injection inside the agent** happens before the request reaches us.
   OWASP's own guidance: assume a working injection and contain it. Our caps
   and scopes are that containment, not a prevention claim.
3. **Human-behind-the-agent verification** (is the principal a real customer?)
   belongs to KYC providers (Sumsub, Experian Agent Trust). We consume and
   surface their signals; we do not replace them.
4. **Single-node state.** Nonce cache, rate limits, and spend ledgers are
   in-process. Multi-node deployments need the Redis backend (roadmap) or
   sticky routing; semantics are already defined for that move.
5. **Mock registries.** Live Visa TAP / Mastercard Agent Pay directory access
   requires partnership agreements; until then the registry hub normalizes
   local mirrors and Web Bot Auth key directories.
