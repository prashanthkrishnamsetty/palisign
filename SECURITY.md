# Security Policy

## Reporting a vulnerability

Please email security@palisign.com (or open a GitHub Security Advisory) with a
description and reproduction steps. Do not open a public issue for
vulnerabilities. We aim to acknowledge within 48 hours.

## Scope notes

- Palisign is pre-1.0. Policy keys and the verdict JSON may change before a
  stable release. Signatures follow RFC 9421 and the Web Bot Auth drafts.
- The threat model, including explicit non-goals, is documented in
  [THREAT_MODEL.md](THREAT_MODEL.md). Reports about documented out-of-scope
  items (e.g., prompt injection inside a calling agent) are welcome as
  discussions rather than advisories.
- Demo keys under `demo/keys/` (agent keys, the Privacy Pass demo issuer and
  the demo registry signer) are intentionally committed and carry no trust.
  `policies/default.yaml` is the demo policy and trusts them; do not deploy it
  unchanged. Anyone holding the demo registry signer can sign registry files
  this policy accepts.
