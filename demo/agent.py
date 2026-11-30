"""Demo agent client: runs nine scenarios against a local Palisign server.

Usage: python demo/agent.py [base_url]   (default http://127.0.0.1:8400)
"""

from __future__ import annotations

import base64
import json
import secrets
import sys
import time
from pathlib import Path

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from palisign.verifier import sign  # noqa: E402

BASE = Path(__file__).resolve().parent.parent
KEYS = BASE / "demo" / "keys"


def load_key(agent_id: str) -> Ed25519PrivateKey:
    raw = base64.b64decode((KEYS / f"{agent_id}.key").read_text())
    return Ed25519PrivateKey.from_private_bytes(raw)


def build(agent_id: str | None, amount: float, method: str = "POST", path: str = "/api/orders"):
    """Build (method, path, body, headers) for a request, signing if an agent is given."""
    body = b"" if method == "GET" else json.dumps({"amount_usd": amount, "item": "demo-item"}).encode()
    headers = {"Content-Type": "application/json"}
    if agent_id:
        created = int(time.time())
        nonce = secrets.token_hex(8)
        headers["Signature-Agent"] = agent_id
        headers["Signature-Created"] = str(created)
        headers["Signature-Nonce"] = nonce
        headers["Signature"] = sign(load_key(agent_id), method, path, body, created, nonce, agent_id)
    return method, path, body, headers


def send(base_url: str, prepared):
    method, path, body, headers = prepared
    return requests.request(method, base_url + path, data=body or None, headers=headers, timeout=10)


def show(title: str, response, compact: bool = False) -> None:
    verdict = response.json()
    print(f"\n=== {title}")
    print(f"    HTTP {response.status_code}  decision={verdict['decision'].upper()}"
          f"  tier={verdict['tier']}")
    if not compact:
        print(f"    agent={verdict['agent']['id']}  operator={verdict['agent']['operator']}")
        print(f"    signature={verdict['verification']['signature']}  "
              f"registries={verdict['verification']['registries']}")
    if verdict["reasons"]:
        print(f"    denied because: {'; '.join(verdict['reasons'])}")
    print(f"    evidence_id={verdict['evidence_id'][:16]}...")


def main() -> None:
    base_url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8400"

    show("1. Unsigned agent places an order (97% of real agent traffic looks like this)",
         send(base_url, build(None, 120)))

    show("2. shopbot (verified in 2 registries) orders $120 — per-order cap $500",
         send(base_url, build("shopbot", 120)))

    show("3. Same shopbot tries a $40,000 order",
         send(base_url, build("shopbot", 40_000)))

    print("\n=== 4. shopbot keeps buying: daily cap is $800")
    for amount in (300, 300, 300):
        r = send(base_url, build("shopbot", amount))
        v = r.json()
        spent_note = "; ".join(v["reasons"]) if v["reasons"] else "within caps"
        print(f"    ${amount}: {v['decision'].upper()} ({spent_note})")

    show("5a. newbot: properly registered, but you have no rule for it — reads catalog",
         send(base_url, build("newbot", 0, method="GET", path="/api/catalog")), compact=True)
    show("5b. Same newbot tries to place an order",
         send(base_url, build("newbot", 25)), compact=True)

    show("6. travelbot (read-only policy) tries to order",
         send(base_url, build("travelbot", 50)))

    show("7. roguebot (credentials revoked) tries to order",
         send(base_url, build("roguebot", 10)))

    print("\n=== 8. Replay attack: an attacker captures shopbot's signed request and resends it")
    prepared = build("shopbot", 45)
    first = send(base_url, prepared)
    replayed = send(base_url, prepared)  # identical bytes, identical nonce
    print(f"    original:  {first.json()['decision'].upper()}")
    v = replayed.json()
    print(f"    replayed:  {v['decision'].upper()} "
          f"(signature={v['verification']['signature']})")

    print("\n=== 9. Rate limit: travelbot is capped at 5 requests/minute")
    decisions = []
    for _ in range(7):
        r = send(base_url, build("travelbot", 0, method="GET", path="/api/catalog"))
        decisions.append(r.json()["decision"])
    print(f"    7 rapid calls: {' '.join(d.upper() for d in decisions)}")

    stats = requests.get(base_url + "/stats", timeout=10).json()["since_startup"]
    print(f"\nServer stats: {json.dumps(stats, indent=2)}")
    print("\nEvery decision above was appended to the hash-chained evidence log.")
    print("Verify integrity with:  python -m palisign.evidence evidence.log")


if __name__ == "__main__":
    main()
