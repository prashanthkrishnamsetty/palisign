"""Multi-registry lookup.

Each JSON file in the registries/ directory simulates one external
agent directory (Web Bot Auth key directory, Visa TAP, Mastercard
Agent Pay, ...). In production these become live API/directory
lookups; the normalization logic stays the same.
"""

from __future__ import annotations

import json
from pathlib import Path


class RegistryHub:
    def __init__(self, registry_dir: Path):
        self.registries: dict[str, dict] = {}
        for path in sorted(Path(registry_dir).glob("*.json")):
            self.registries[path.stem] = json.loads(path.read_text())

    def lookup(self, agent_id: str) -> dict[str, str]:
        """Return {registry_name: status} for every known registry.

        status: active | revoked | unknown
        """
        out = {}
        for name, registry in self.registries.items():
            entry = registry.get(agent_id)
            out[name] = entry["status"] if entry else "unknown"
        return out

    def get_active_entry(self, agent_id: str) -> dict | None:
        """First active entry across registries (key material + operator).

        Entries may carry a single `public_key` or a `public_keys` list
        (key rotation): the verifier accepts any listed key.
        """
        for registry in self.registries.values():
            entry = registry.get(agent_id)
            if entry and entry.get("status") == "active":
                return entry
        return None
