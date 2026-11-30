"""SDK tests: the envelope endpoint and the @guard decorator."""

import base64
import json
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from palisign import Palisign, VerifiedAgent, guard
from palisign.client import Verdict
from palisign.server import app as palisign_app
from palisign.verifier import sign

BASE = Path(__file__).resolve().parent.parent


def load_shopbot_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw = base64.b64decode((BASE / "demo" / "keys" / "shopbot.key").read_text())
    return Ed25519PrivateKey.from_private_bytes(raw)


def signed_envelope(action="create_order", amount=50.0, path="/checkout"):
    key = load_shopbot_key()
    body = json.dumps({"amount_usd": amount}).encode()
    created = int(time.time())
    nonce = secrets.token_hex(8)
    return {
        "method": "POST",
        "path": path,
        "headers": {
            "signature-agent": "shopbot",
            "signature-created": str(created),
            "signature-nonce": nonce,
            "signature": sign(key, "POST", path, body, created, nonce, "shopbot"),
        },
        "body_b64": base64.b64encode(body).decode(),
        "action": action,
        "amount_usd": amount,
    }


def test_decisions_unsigned_denied():
    client = TestClient(palisign_app)
    response = client.post(
        "/v1/decisions",
        json={"method": "POST", "path": "/x", "action": "create_order", "amount_usd": 10},
    )
    data = response.json()
    assert data["policy_decision"] == "deny"
    assert data["tier"] == "unsigned-default"


def test_decisions_signed_envelope_allowed():
    client = TestClient(palisign_app)
    response = client.post("/v1/decisions", json=signed_envelope())
    data = response.json()
    assert data["verification"]["signature"] == "valid", data
    assert data["policy_decision"] == "allow", data


def test_decisions_bad_envelope_is_400():
    client = TestClient(palisign_app)
    assert client.post("/v1/decisions", content=b"not json").status_code == 400


class FakePalisign:
    def __init__(self, decision: str):
        self._decision = decision

    def verify(self, **kwargs):
        return Verdict(
            allowed=self._decision == "allow",
            decision=self._decision,
            policy_decision=self._decision,
            mode="enforce",
            tier="agent-rule",
            reasons=[] if self._decision == "allow" else ["nope"],
            evidence_id="abc123",
            agent=VerifiedAgent(id="shopbot", operator="acme", tier="agent-rule", signature="valid"),
            raw={"decision": self._decision},
        )


def make_customer_app(decision: str) -> FastAPI:
    app = FastAPI()

    @app.post("/checkout")
    @guard(action="create_order", client=FakePalisign(decision))
    async def checkout(request: Request, agent: VerifiedAgent):
        return {"sold_to": agent.id}

    return app


def test_guard_allows_and_injects_agent():
    client = TestClient(make_customer_app("allow"))
    response = client.post("/checkout", json={"amount_usd": 10})
    assert response.status_code == 200
    assert response.json() == {"sold_to": "shopbot"}


def test_guard_denies_with_403_and_verdict():
    client = TestClient(make_customer_app("deny"))
    response = client.post("/checkout", json={"amount_usd": 10})
    assert response.status_code == 403
    assert response.json()["detail"]["decision"] == "deny"


def test_sdk_header_filtering():
    ps = Palisign("http://example.invalid")
    captured = {}

    class FakeSession:
        def post(self, url, json=None, timeout=None):
            captured.update(json)

            class R:
                @staticmethod
                def json():
                    return {"decision": "allow", "tier": "t", "verification": {}, "agent": {}}

            return R()

    ps.session = FakeSession()
    ps.verify(
        method="POST",
        path="/x",
        headers={"Signature-Agent": "bot", "Cookie": "secret", "Authorization": "Bearer x"},
        body=b"{}",
        action="verify",
    )
    assert captured["headers"] == {"signature-agent": "bot"}  # cookies/auth never forwarded
