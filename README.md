# Palisign

**The decision layer for AI agent traffic. Verify across every registry. Decide
with your policy. Prove it with evidence.**

AI agents are already transacting on the open internet, and the numbers say the
current defenses are failing in both directions:

- Agent traffic to US retail grew **4,700%+ in a year** (Adobe), and verified
  agents **convert 2 to 3x better** than average traffic (Spreedly).
- Yet only **~2.3% of legitimate agent sessions** carry a verified Web Bot Auth
  signature (Arkose Labs, Q3 2026), so bot defenses built to block automation
  block paying customers: Sephora, Walmart, and AutoZone all blocked
  legitimate purchase agents in documented tests.
- **65% of merchants** already report false-positive decline rates of 2-10% of
  orders (MRC 2026). Blocking agents is now a revenue problem, not a security
  win.

The rails are shipping identity primitives (Visa Trusted Agent Protocol,
Mastercard Agent Pay, Google AP2, OpenAI/Stripe ACP) and the edge ships
signature checks (Cloudflare, Akamai via Web Bot Auth). What nobody sells is
the layer a business actually needs:

1. **Cross-registry normalization.** Which agent is this, who operates it, and
   which registries vouch for it? No single rail scores its competitors' agents.
2. **Customer-defined policy with graduated trust.** Not "bot or human" but
   *tiers*: explicit per-agent rules, per-operator rules, read-only for
   verified-but-unknown agents, and a configurable stance on the unsigned 97%.
3. **Evidence.** A hash-chained, tamper-evident record of every decision, ready
   for an auditor, a dispute, or an incident review.

Cloudflare tells you the signature is valid. Palisign tells you whether to let
this agent place a $40,000 order, and hands you the evidence file when someone
asks why.

## Features

| Capability | Detail |
|---|---|
| Signature verification | Ed25519 over method + path + body digest + timestamp + nonce + agent id (Web Bot Auth model) |
| Replay protection | Per-signature nonce with server-side cache; a captured request cannot be resent |
| Key rotation | Registry entries accept multiple concurrent public keys |
| Multi-registry lookup | One normalized answer across Web Bot Auth directories, Visa TAP, Mastercard Agent Pay (mocked today, connector interface stable) |
| Revocation | Revoked in *any* registry = denied everywhere |
| Trust tiers | agent-rule → operator-rule → verified-default → unsigned-default |
| Action scopes | Per-tier allowlists: let an unknown-but-verified agent read your catalog without letting it order |
| Spend controls | Per-order caps and cumulative daily caps per agent |
| Rate limiting | Sliding-window per agent, per-rule override |
| **Monitor mode** | Deploy without blocking anything: every would-be decision is recorded so you see what a policy would do before enforcing it. Zero false-positive rollouts. |
| Evidence chain | Append-only, hash-chained log; `python -m palisign.evidence` verifies integrity |
| Alerts | Optional webhook on every enforced deny |
| Stats | `/stats` endpoint: decisions, tiers, signature states since startup |

The full scenario list, OWASP Agentic Top 10 mapping, and honest limits are in
[THREAT_MODEL.md](THREAT_MODEL.md).

## Integrate in three lines

```python
from palisign import guard

@app.post("/checkout")
@guard(action="create_order")
async def checkout(request: Request, agent: VerifiedAgent):
    ...  # only verified, in-policy agents ever reach this line
```

The guard forwards the request's verification material (and nothing else — no
cookies, no auth headers) to a Palisign server's `POST /v1/decisions` and turns
denies into a 403 carrying the full verdict. A working customer app is in
`demo/integration_app.py`. Framework-free, use the client directly:

```python
from palisign import Palisign

verdict = Palisign().verify(method="POST", path="/api/orders",
                            headers=request.headers, body=body,
                            action="create_order")
if verdict.allowed: ...
```

## Rust core

The same API is implemented in Rust (`rust/`, axum + ed25519-dalek) for the
hot path — a verdict sits in front of every protected request, so it has to be
cheap. Same endpoints, same verdict JSON, same policy YAML and registry files:
the nine-scenario demo client runs unchanged against either server.

```bash
cd rust && cargo run --release   # reads ../policies and ../registries via env or CWD
PALISIGN_PORT=8402 cargo run --release
```

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python demo/keygen.py   # demo agent keys + mock registries
bash demo/run_demo.sh             # one-command, nine-scenario demo
```

Or with Docker:

```bash
docker build -t palisign . && docker run -p 8400:8400 palisign
```

## What the demo shows

Nine scenarios against a protected orders/catalog API:

| # | Scenario | Outcome |
|---|----------|---------|
| 1 | Unsigned agent orders (97% of real traffic looks like this) | DENY (configurable to read-only) |
| 2 | `shopbot`, verified in 2 registries, $120 order | ALLOW |
| 3 | Same agent, $40,000 order | DENY (per-order cap) |
| 4 | Same agent keeps buying past its $800 daily cap | third order DENIED |
| 5 | `newbot`: registered but unknown to you | catalog read ALLOWED, order DENIED (verified-default tier) |
| 6 | `travelbot`: read-only operator tries to order | DENY (action scope) |
| 7 | `roguebot`: revoked credentials | DENY (revocation) |
| 8 | Captured signed request resent by an attacker | DENY (replay detected) |
| 9 | 7 rapid calls against a 5/min limit | last 3 DENIED (rate limit) |

Every decision lands in the evidence chain; the demo ends by verifying all
records. Edit any line of `evidence.log` by hand and verification fails,
which is the point.

## Configuration

Policy is YAML (`policies/default.yaml`):

```yaml
mode: enforce            # or: monitor (classify everything, block nothing)
defaults:
  min_registries: 1
  rate_limit_per_minute: 60
  read_only_actions: [read_catalog, verify]
  unsigned_agents: deny            # deny | read_only
  verified_unknown_agents: read_only
operators:
  acme-shopping-ai:
    allow_actions: [create_order, read_catalog]
    max_order_usd: 1000
    daily_cap_usd: 5000
agents:
  shopbot:               # overrides the operator rule
    allow_actions: [create_order, read_catalog]
    max_order_usd: 500
    daily_cap_usd: 800
```

Server environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `PALISIGN_POLICY` | `policies/default.yaml` | policy file |
| `PALISIGN_REGISTRY_DIR` | `registries/` | registry directory |
| `PALISIGN_EVIDENCE_LOG` | `evidence.log` | evidence chain path |
| `PALISIGN_ALERT_WEBHOOK` | unset | POST every enforced deny here |

## Adopting without breaking anything

1. Set `mode: monitor` and point `POST /verify` at your traffic (or mirror it).
   Nothing is blocked; you get a classified picture of the agent traffic you're
   currently letting in blind.
2. Read the evidence log and `/stats`. Write rules for the agents you see.
3. Flip to `mode: enforce` once the monitor-mode decisions look right.

This sequence exists because false-positive declines are the #1 way trust
products get ripped out. Palisign is designed to never cause one you didn't
explicitly choose.

## Architecture

```
agent request (signed headers: agent, created, nonce, signature)
        |
  [ verifier ]      Ed25519 + replay check + clock skew + key rotation
        |
  [ registry hub ]  normalize across N registries -> active/revoked/unknown
        |
  [ policy engine ] tiers, action scopes, order/daily caps, rate limits
        |
  [ evidence log ]  append-only hash chain
        |
  verdict: decision + tier + itemized checks + evidence_id
  (monitor mode: decision=allow, policy_decision recorded)
```

## Project layout

- `palisign/verifier.py` — signatures, replay, rotation
- `palisign/registry.py` — multi-registry normalization
- `palisign/policy.py` — tiers + policy evaluation
- `palisign/state.py` — nonce cache, rate limiter, spend ledger
- `palisign/evidence.py` — tamper-evident log + verifier CLI
- `palisign/server.py` — FastAPI app
- `demo/` — keygen + nine-scenario client + one-command demo
- `docs/` — landing site (GitHub Pages)
- `THREAT_MODEL.md` — scenarios, OWASP mapping, honest limits

## Tests

```bash
.venv/bin/python -m pytest tests/ -q    # 21 tests
```

## Roadmap

- Live Web Bot Auth (RFC 9421) wire format and key-directory fetching
- Visa TAP / Mastercard Agent Pay directory connectors
- Redis backends for nonce/rate/spend state (multi-node)
- Express and Go middleware; published PyPI package with `@guard` decorator
- MCP server so agent builders can pre-check themselves before calling you
- Palisign reputation signal derived from observed decision outcomes

## License

Apache-2.0
