# Security Policy

## Reporting a vulnerability

Please email security@palisign.com (or open a GitHub Security Advisory) with a
description and reproduction steps. Do not open a public issue for
vulnerabilities. We aim to acknowledge within 48 hours.

## Scope notes

- Palisign is pre-1.0. The wire format (header names, canonical string) may
  change before a stable release.
- The threat model, including explicit non-goals, is documented in
  [THREAT_MODEL.md](THREAT_MODEL.md). Reports about documented out-of-scope
  items (e.g., prompt injection inside a calling agent) are welcome as
  discussions rather than advisories.
- Demo keys under `demo/keys/` are intentionally committed and carry no trust.
