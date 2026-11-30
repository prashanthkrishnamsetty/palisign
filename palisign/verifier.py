"""Signature verification for incoming agent requests.

Modeled on the Web Bot Auth concept (IETF HTTP Message Signatures,
RFC 9421): the agent signs a canonical string covering method, path,
body digest, timestamp, nonce, and its own identity with an Ed25519
key published in one or more registries.

Signature states:
  valid         signature checks out against an active registry key
  missing       no signature headers at all (97%+ of real agent traffic
                today ships unsigned - policy decides what to do with it)
  invalid       signature present but does not verify
  expired       timestamp outside the allowed clock skew
  replayed      valid signature, but the nonce was already used
  unverifiable  signed, but no active key found in any registry
"""

from __future__ import annotations

import base64
import hashlib
import time
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .registry import RegistryHub
from .state import NonceCache

MAX_CLOCK_SKEW_SECONDS = 300


def canonical_string(
    method: str, path: str, body: bytes, created: int, nonce: str, agent_id: str
) -> bytes:
    body_digest = hashlib.sha256(body).hexdigest()
    return "\n".join(
        [method.upper(), path, body_digest, str(created), nonce, agent_id]
    ).encode()


def sign(
    private_key, method: str, path: str, body: bytes, created: int, nonce: str, agent_id: str
) -> str:
    """Produce a base64 signature. Used by the demo agent and tests."""
    return base64.b64encode(
        private_key.sign(canonical_string(method, path, body, created, nonce, agent_id))
    ).decode()


def _candidate_keys(entry: dict) -> list[str]:
    """Support key rotation: an entry may carry one key or a list."""
    if "public_keys" in entry:
        return list(entry["public_keys"])
    return [entry["public_key"]]


def verify_request(
    method: str,
    path: str,
    body: bytes,
    headers: Mapping[str, str],
    hub: RegistryHub,
    nonces: NonceCache | None = None,
) -> dict:
    """Verify an incoming request and return a normalized verification result."""
    agent_id = headers.get("signature-agent")
    sig_b64 = headers.get("signature")
    created_raw = headers.get("signature-created")
    nonce = headers.get("signature-nonce", "")

    result: dict = {
        "agent_id": agent_id,
        "operator": None,
        "signature": "missing",
        "registries": {},
        "revoked_anywhere": False,
    }
    if not agent_id:
        return result

    result["registries"] = hub.lookup(agent_id)
    result["revoked_anywhere"] = "revoked" in result["registries"].values()
    entry = hub.get_active_entry(agent_id)
    if entry:
        result["operator"] = entry.get("operator")

    if not sig_b64 or not created_raw:
        return result

    try:
        created = int(created_raw)
    except ValueError:
        result["signature"] = "invalid"
        return result

    if abs(time.time() - created) > MAX_CLOCK_SKEW_SECONDS:
        result["signature"] = "expired"
        return result

    if not entry:
        result["signature"] = "unverifiable"
        return result

    message = canonical_string(method, path, body, created, nonce, agent_id)
    verified = False
    for key_b64 in _candidate_keys(entry):
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key_b64)).verify(
                base64.b64decode(sig_b64), message
            )
            verified = True
            break
        except (InvalidSignature, ValueError):
            continue

    if not verified:
        result["signature"] = "invalid"
        return result

    # Replay protection: a valid signature may only be presented once.
    if nonces is not None and nonce and nonces.is_replay(nonce):
        result["signature"] = "replayed"
        return result

    result["signature"] = "valid"
    return result
