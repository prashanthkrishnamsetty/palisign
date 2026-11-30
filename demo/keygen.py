"""Generate demo agent keypairs and the mock registry directories.

Creates:
  demo/keys/<agent>.key          Ed25519 private keys (demo only!)
  registries/webbotauth.json     mock Web Bot Auth key directory
  registries/visa-tap.json       mock Visa Trusted Agent Protocol directory
  registries/mc-agentpay.json    mock Mastercard Agent Pay directory
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

BASE = Path(__file__).resolve().parent.parent
KEYS = BASE / "demo" / "keys"
REGISTRIES = BASE / "registries"

AGENTS = {
    "shopbot": {"operator": "acme-shopping-ai"},
    "travelbot": {"operator": "globetrot-ai"},
    "roguebot": {"operator": "unknown-operator"},
    "newbot": {"operator": "fresh-startup-ai"},
}


def main() -> None:
    KEYS.mkdir(parents=True, exist_ok=True)
    REGISTRIES.mkdir(parents=True, exist_ok=True)

    public_keys = {}
    for agent_id in AGENTS:
        private_key = Ed25519PrivateKey.generate()
        raw_private = private_key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        (KEYS / f"{agent_id}.key").write_text(base64.b64encode(raw_private).decode())
        raw_public = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        public_keys[agent_id] = base64.b64encode(raw_public).decode()

    def entry(agent_id: str, status: str) -> dict:
        return {
            "public_key": public_keys[agent_id],
            "operator": AGENTS[agent_id]["operator"],
            "status": status,
        }

    # shopbot: well-known, present in two registries.
    # travelbot: only known to Mastercard.
    # roguebot: had credentials, since revoked.
    # newbot: properly registered, but the customer has no rule for it.
    (REGISTRIES / "webbotauth.json").write_text(
        json.dumps(
            {
                "shopbot": entry("shopbot", "active"),
                "roguebot": entry("roguebot", "revoked"),
                "newbot": entry("newbot", "active"),
            },
            indent=2,
        )
    )
    (REGISTRIES / "visa-tap.json").write_text(
        json.dumps({"shopbot": entry("shopbot", "active")}, indent=2)
    )
    (REGISTRIES / "mc-agentpay.json").write_text(
        json.dumps({"travelbot": entry("travelbot", "active")}, indent=2)
    )
    print(f"Wrote {len(AGENTS)} keypairs to {KEYS} and 3 registries to {REGISTRIES}")


if __name__ == "__main__":
    main()
