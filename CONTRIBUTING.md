# Contributing to Palisign

Thanks for your interest. Until the 0.2 interfaces settle, the highest-value
contributions are:

- **Registry connectors**: live Web Bot Auth key-directory fetching, Visa TAP
  and Mastercard Agent Pay directory clients.
- **Middleware**: Express/Node and Go equivalents of the FastAPI guard.
- **Redis backends** for the nonce cache, rate limiter, and spend ledger.
- **Real-world agent traces**: anonymized header captures of agent traffic
  help us harden verification against what agents actually send.

## Development setup

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python demo/keygen.py
.venv/bin/python -m pytest tests/ -q
bash demo/run_demo.sh
```

## Ground rules

- Every behavior change ships with a test.
- The evidence chain format is append-only in spirit: never make old logs
  unverifiable.
- Policy semantics changes need a THREAT_MODEL.md update in the same PR.
