"""Append-only, hash-chained evidence log.

Every decision is recorded as a JSON line whose hash covers the record
plus the previous record's hash, so any tampering breaks the chain.
Run `python -m palisign.evidence <logfile>` to verify integrity.
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def _record_hash(record: dict) -> str:
    material = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


class EvidenceLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._prev_hash = GENESIS
        if self.path.exists():
            lines = self.path.read_text().strip().splitlines()
            if lines:
                self._prev_hash = json.loads(lines[-1])["hash"]

    def append(self, payload: dict) -> str:
        with self._lock:
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "prev_hash": self._prev_hash,
                **payload,
            }
            record["hash"] = _record_hash(record)
            with self.path.open("a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
            self._prev_hash = record["hash"]
            return record["hash"]


def verify_chain(path: Path) -> tuple[bool, int, str]:
    """Return (intact, record_count, message)."""
    lines = Path(path).read_text().strip().splitlines()
    prev = GENESIS
    for i, line in enumerate(lines, 1):
        record = json.loads(line)
        if record["prev_hash"] != prev:
            return False, i, f"record {i}: prev_hash mismatch (chain broken)"
        if record["hash"] != _record_hash(record):
            return False, i, f"record {i}: content hash mismatch (record tampered)"
        prev = record["hash"]
    return True, len(lines), f"chain intact: {len(lines)} records verified"


if __name__ == "__main__":
    log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("evidence.log")
    ok, count, message = verify_chain(log_path)
    print(("OK  " if ok else "FAIL ") + message)
    sys.exit(0 if ok else 1)
