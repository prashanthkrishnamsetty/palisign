# Palisign

**The decision layer for AI agent traffic. Identify who sent the request.
Decide with your policy. Prove it with evidence.**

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

1. **Identification.** Is this a verified agent, a crawler, an attested human,
   an impostor, or unknown? Which registries vouch for it, and who operates it?
2. **Customer-defined policy with graduated trust.** Not "bot or human" but
   *tiers*: explicit per-agent rules, per-operator rules, read-only for
   verified-but-unknown agents, and a configurable stance on the unsigned 97%.
3. **Evidence.** A hash-chained record of every decision with signed heads,
   ready for an auditor, a dispute, or an incident review.

Cloudflare tells you the signature is valid. Palisign tells you whether to let
this agent place a $40,000 order, and hands you the evidence file when someone
asks why.

## How Palisign identifies the sender

Strongest evidence wins:

| # | Evidence | Result | Strength |
|---|---|---|---|
| 1 | RFC 9421 signature in the Web Bot Auth, Visa TAP or Mastercard Agent Pay profile | `bot / signed_agent`, with `acting_for_human` for user-initiated (`fetcher`) agents and payment-network tags | verified |
| 2 | Client IP inside a registered crawler's published ranges, or forward-confirmed reverse DNS under its domain (e.g. `googlebot.com`), with a matching User-Agent | `bot / ip_verified_bot` (how Cloudflare and Google verify Googlebot) | high |
| 3 | Your edge's verified-bot flag, forwarded by an authenticated caller | `bot / edge_verified_bot` | high |
| 4 | Privacy Pass token (RFC 9577/9578, e.g. Private Access Tokens) | `human / attested_human`, without a CAPTCHA and without identifying the person | high |
| 5 | Failed signature, HTTP-library or bot User-Agent, User-Agent claiming a registered agent it could not be verified as | `bot / failed_signature`, `automation_tool`, `declared_bot`, `impersonation_suspected` | high |
| 6 | Your edge's bot score (Cloudflare scale: 1-29 automated) | `edge_scored_bot` / `edge_scored_human` | medium |
| 7 | Header consistency (a browser User-Agent without Accept-Language, Sec-Fetch-*, client hints) | `suspected_automation` / `likely_human` | low |

Anything else is `unknown`. Every verdict lists the signals behind it. Header
heuristics can only say "likely": a script can copy a browser's headers. The
only ways to *know* are a signature (bots) and an attestation token (humans).

## The agent registry

Modeled on Cloudflare's verified-bots and signed-agents directory and on
[draft-meunier-webbotauth-registry](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-registry/).
Each file in `registries/` is one source:

- `*.json`: Palisign registry with `accepted_tags` and agents. An agent entry
  has an `id`, `status` (`active`, `pending`, `revoked`), `operator`,
  `category`, and one or more ways to prove itself: `signature_agent` (its key
  directory URL), pinned `jwks`, `ip_ranges`, or `reverse_dns` domain
  suffixes. An optional `card` carries Signature Agent Card metadata
  (`expected-user-agent`, `trigger`, `purpose`).
- `*.txt`: the draft's plain format, one key-directory `https://` URL or
  `data:` inline card per line.

Registry files decide who is trusted, so they are signed. With
`registry.signers` in the policy, every file needs a `<file>.sig` from one of
those keys (`palisign registry sign --key <key> registries/*.json`) or the
server refuses to start. The writable registry is signed by the server's own
evidence key, and an edit made outside Palisign stops it loading.

Agents nobody lists can still be verified through their own key directory
(`discovery.enabled`); they get the `verified-unlisted` tier. Discovery is
bounded because anyone can mint such an agent:
- only the well-known path is fetched;
- a client may trigger 5 new fetches a minute, and everyone together 60;
- unlisted agents keep their nonces and rate counters apart from registered
  agents, so a flood of them cannot lock registered agents out.

Directory fetches follow the Web Bot Auth draft: HTTPS only, no redirects or
proxies, 64 KiB and 3 s limits, public addresses only (checked at DNS
resolution), cache per `Cache-Control`, failures never evict cached keys,
five-minute negative cache.

`registries/crawlers.json` holds Google's complete published crawler list
(IPv4 and IPv6). A Googlebot outside it is still recognized by
forward-confirmed reverse DNS: its IP must resolve to a `googlebot.com`,
`google.com` or `googleusercontent.com` name that resolves back to the same
IP. A forged PTR record alone is not enough.

Revocation is Palisign's addition: revoking an entry revokes its id, its
directory URL and every key it lists, in every source. The admin API adds
agents to a writable `local` source (`registry-state.json`). Every change is
written to the evidence log with the API key's name, and a submission may not
reuse an id that a signed source already defines:

```bash
# submit: Palisign fetches the directory, checks the keys, lists it as pending
curl -H "Authorization: Bearer $ADMIN_KEY" -X POST http://127.0.0.1:8400/v1/registry/agents \
  -d '{"id": "acme-agent", "operator": "acme", "signature_agent": "https://agent.acme.example/.well-known/http-message-signatures-directory"}'
# approve, or revoke (works for agents in read-only sources too)
curl -H "Authorization: Bearer $ADMIN_KEY" -X POST http://127.0.0.1:8400/v1/registry/agents/acme-agent/status -d '{"status": "active"}'
```

## Integrate

Your backend (or edge worker) forwards the request's identity material to
`POST /v1/decisions` with a `decide` API key, and acts on `decision`:

```bash
curl -s -H "Authorization: Bearer $PALISIGN_API_KEY" http://127.0.0.1:8400/v1/decisions -d '{
  "method": "POST",
  "url": "https://shop.example.com/api/orders?ref=agent",
  "headers": {"signature-input": "...", "signature": "...", "signature-agent": "...",
              "content-digest": "...", "user-agent": "...", "accept-language": "..."},
  "body_b64": "eyJhbW91bnRfdXNkIjogMTIwfQ==",
  "action": "create_order",
  "client_ip": "203.0.113.7",
  "edge": {"provider": "cloudflare", "bot_score": 12, "verified_bot": false}
}'
```

Forward the signature fields, `content-digest`, `user-agent`, `accept-language`,
`sec-fetch-*`, `sec-ch-ua*`, and `authorization` only when it is a
`PrivateToken`. Never forward cookies or your own auth headers. `url` must be
the absolute URL your app received, query included, and its origin must be in
the policy's `origins`. If you pass `amount_usd` and the body also states one,
they must match.

The verdict is for you, not for the client. Send the client only
`verdict.public`: its `status`, `body` (`decision`, a coarse `reason` such as
`not_permitted` or `signature_rejected`, and the `evidence_id`) and `headers`
(`Accept-Signature` for agents, a `WWW-Authenticate: PrivateToken` challenge
for possible humans, `Retry-After` on 429). Caps, spend, registries and rules
never leave your side. Look a decision up later with
`GET /v1/decisions/{evidence_id}`.

What counts as state-changing is the `action` you name **or** the HTTP
method: a POST, PUT, PATCH or DELETE always gets the strict signature rules
(8-minute lifetime, nonce, method, path, query and body digest covered), even
if it is labelled as a read.

## Quickstart

```bash
cargo build --release
bash demo/run_demo.sh        # starts a loopback server, runs the scenarios, verifies evidence
```

Run the server yourself:

```bash
./target/release/palisign apikey new --name ops --scope admin     # prints the key once + a keys-file line
echo "<keys-file line>" > api-keys
PALISIGN_API_KEYS_FILE=api-keys ./target/release/palisign serve   # listens on 127.0.0.1:8400
```

Docker (the container binds its own interface; publish it to loopback only):

```bash
docker build -t palisign .
chmod 644 api-keys    # the container runs as an unprivileged user; the file holds only key hashes
docker run -p 127.0.0.1:8400:8400 -v "$PWD/api-keys:/keys:ro" -e PALISIGN_API_KEYS_FILE=/keys palisign
```

The demo policy's `origins` assume port 8400. On another host port, set
`-e PALISIGN_ORIGINS=http://127.0.0.1:<port>`. Evidence, its signing key and
the writable registry live in the `/data` volume.

Other commands: `palisign sign` prints Web Bot Auth headers for a curl request,
`palisign directory <url>` fetches and lists a key directory,
`palisign registry sign` / `registry public-key` sign registry files and print
the key to trust, and `palisign keygen` regenerates the demo keys and
registries and signs them.

## What the demo shows

| # | Scenario | Outcome |
|---|----------|---------|
| 1 | Unsigned script (curl) places an order | DENY, `bot/automation_tool` |
| 2 | Browser visitor reads the catalog | ALLOW (read-only), `human/likely_human` |
| 3-5 | `shopbot` orders $120, then $40,000, then past its $800 daily cap | ALLOW, DENY (order cap), third order DENY |
| 6 | `newbot`: registered but no rule | catalog ALLOW, order DENY |
| 7 | `travelbot` (read-only rule) orders | DENY (action scope) |
| 8 | `roguebot` with revoked credentials | DENY (tier `revoked`) |
| 9 | Captured signed request resent | DENY (replayed) |
| 10 | 7 rapid calls against a 5/min limit | last 3 DENY |
| 11 | Signed order without a nonce | DENY |
| 12 | Order signed over `@authority` only | DENY (must cover method, path, query, digest) |
| 13 | Query string added after signing | DENY (signature does not verify) |
| 14 | Browser orders, gets a Privacy Pass challenge, retries with a token, reuses it | 401, ALLOW (`human-attested`), 401 |
| 15 | 61 unsigned requests claiming `newbot`, then the real `newbot` | impostors get 429 on their IP's bucket, real agent ALLOW |
| 16 | `shopbot`'s signature for another site relayed here | DENY (origin not served) |
| 17 | Googlebot User-Agent from Google's range, then from elsewhere | ALLOW `ip_verified_bot`, DENY `impersonation_suspected` |
| 18 | Browser-looking request the edge scored 4 | DENY `edge_scored_bot` |
| 19 | A POST mislabelled `read_catalog`, signed over `@authority` only | DENY (the method makes it state-changing) |
| 20 | A nonce-less read replayed from another IP | its own rate bucket, the agent's untouched |
| 21 | Googlebot over IPv6 from Google's list | ALLOW `ip_verified_bot` |
| 22 | Signed evidence head saved; log verified against it | OK |

Every deny also shows the short answer the client actually receives.

## Configuration

Policy is YAML (`policies/default.yaml`, the demo policy, commented). Unknown
keys are rejected. The main settings:

| Key | Default | Meaning |
|---|---|---|
| `mode` | `enforce` | `monitor` records would-be decisions and blocks nothing |
| `origins` | required | `scheme://host[:port]` this deployment serves; other authorities are rejected |
| `signatures.max_lifetime_seconds` | 300 | longest signature window for reads (nonce-less ones replay for this long) |
| `signatures.sensitive_max_lifetime_seconds` | 480 | longest signature window for state-changing actions |
| `signatures.require_request_binding` | true | state-changing actions need `@method @path @query` + `content-digest` |
| `discovery.enabled` / `well_known_only` | true / true | verify unlisted agents through their key directory, at the well-known path only |
| `discovery.max_new_per_minute` / `max_new_per_client_per_minute` | 60 / 5 | new directory fetches allowed |
| `registry.signers` | none | keys that must sign every registry file |
| `humans.privacy_pass.issuers` | none | Privacy Pass issuers you trust |
| `defaults.ingress_rate_limit_per_minute` | 600 | per client IP, before any verification; excess gets 429 |
| `defaults.unsigned_agents` / `unclassified` | deny / = unsigned | stance for automated-looking / unclassified unsigned traffic |
| `defaults.attested_humans` | none | rule for Privacy Pass-attested clients |
| `agents.<id>.domain`, `operators.<name>.domain` | none | apply the rule only when the agent's key directory is on this domain |

Server environment variables (or `palisign serve --help`):

| Variable | Default | Purpose |
|---|---|---|
| `PALISIGN_BIND` | `127.0.0.1:8400` | listen address |
| `PALISIGN_API_KEYS_FILE` | unset | API keys; without it every `/v1` route answers 401 |
| `PALISIGN_POLICY` | `policies/default.yaml` | policy file |
| `PALISIGN_ORIGINS` | from policy | comma-separated origins override |
| `PALISIGN_REGISTRY_DIR` | `registries` | read-only registry sources |
| `PALISIGN_REGISTRY_STATE` | `registry-state.json` | writable `local` registry |
| `PALISIGN_EVIDENCE_LOG` / `PALISIGN_EVIDENCE_KEY` | `evidence.log` / `evidence.key` | log and head-signing key |
| `PALISIGN_ALERT_WEBHOOK` | unset | POST every enforced deny here |

## Evidence

Every decision is appended to `evidence.log`. Each record's hash covers its
canonical JSON, sequence number and the previous hash. A chain alone only
catches careless edits, because whoever can write the file can recompute every
later hash. So save `GET /v1/evidence/head` (signed with `evidence.key`)
somewhere the log's writers cannot change, then verify against it:

```bash
palisign evidence verify evidence.log --anchor head.json --public-key=<key printed at startup>
```

That detects rewrites and truncation of everything up to the anchored head.

The log also records what the server trusted: a `startup` record with the
policy's and every registry file's SHA-256, and a `registry_change` record
(who, what, previous status) for every submission, approval and revocation.
Records that carry spend are written with `fsync`, and daily caps are rebuilt
from the log at startup, so a restart or crash does not reset them. Signatures
with a nonce that were created before the server started are refused, because
the in-memory replay store could not have seen their nonces.

## API

| Route | Auth | Purpose |
|---|---|---|
| `GET /health` | none | liveness |
| `POST /verify` | none | signature self-check for agents: what was verified, nothing about policy |
| `POST /api/orders`, `GET /api/catalog` | none | demo protected endpoints (clients get the short answer) |
| `POST /v1/decisions` | `decide` | decide on a forwarded request |
| `GET /v1/decisions/{evidence_id}` | `admin` | full verdict of one of the last 10,000 decisions |
| `GET /stats` | `admin` | counters since startup |
| `GET, POST /v1/registry/agents`, `GET /v1/registry/agents/{id}`, `POST /v1/registry/agents/{id}/status` | `admin` | registry |
| `GET /v1/registry.txt` | `admin` | export in the draft's text format |
| `GET /v1/evidence/head` | `admin` | signed chain head |

## Project layout

- `src/httpsig.rs`: RFC 9421 parsing, signature base, Ed25519, Content-Digest
- `src/verifier.rs`: profiles, freshness, coverage rules, key resolution, replay
- `src/registry.rs`, `src/directory.rs`, `src/net.rs`: signed registry sources, key-directory cache, SSRF-guarded fetches
- `src/rdns.rs`: forward-confirmed reverse DNS for crawlers
- `src/classify.rs`, `src/privacypass.rs`: bot / human / unknown
- `src/policy.rs`, `src/state.rs`: tiers, checks, rate limits, spend
- `src/evidence.rs`, `src/auth.rs`, `src/server.rs`, `src/main.rs`
- `src/demo.rs`, `demo/`: demo keys, signer, scenario client, one-command demo
- `docs/`: landing site (GitHub Pages)
- `THREAT_MODEL.md`: scenarios, controls and honest limits

## Tests

```bash
cargo test            # unit tests (RFC 9421, Web Bot Auth and RFC 9578 vectors) + end-to-end server tests
```

## Roadmap

- Directory response signatures (Web Bot Auth Appendix B domain binding)
- Fetching `ips_uri` lists and Signature Agent Cards by URL, on a schedule
- Trusted-proxy handling (`Forwarded` / `X-Forwarded-For`) for direct endpoints behind a CDN
- Evidence log rotation and automatic off-box anchoring of signed heads
- Live Visa TAP / Mastercard Agent Pay key-store connectors
- Shared state (Redis) for nonces, rate limits and spend across nodes
- Middleware for common frameworks, and an MCP server so agents can pre-check
- Reputation signal derived from observed decision outcomes

## License

Apache-2.0
