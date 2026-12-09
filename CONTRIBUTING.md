# Contributing to Palisign

Thanks for your interest. Until the 0.3 interfaces settle, the highest-value
contributions are:

- **Registry connectors**: Visa TAP and Mastercard Agent Pay key stores,
  `ips_uri` lists, Signature Agent Cards fetched by URL.
- **Directory domain binding**: verifying Web Bot Auth signed directory
  responses (draft Appendix B).
- **Shared state** for the nonce store, rate limiter, and spend ledger.
- **Middleware** for common web frameworks that forwards to `/v1/decisions`.
- **Real-world agent traces**: anonymized header captures of agent traffic
  help us harden verification against what agents actually send.

## Development setup

```bash
cargo build
cargo test
cargo fmt --check && cargo clippy --all-targets -- -D warnings
bash demo/run_demo.sh
```

## Ground rules

- Every behavior change ships with a test. Security fixes also need a test
  that fails when the fix is removed.
- The evidence chain format is append-only in spirit: never make old logs
  unverifiable.
- Policy semantics changes need a THREAT_MODEL.md update in the same PR.
