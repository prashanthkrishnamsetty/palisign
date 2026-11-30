import base64
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from palisign.state import NonceCache
from palisign.verifier import sign, verify_request


class FakeHub:
    def __init__(self, entry):
        self.entry = entry

    def lookup(self, agent_id):
        return {"testreg": "active" if self.entry else "unknown"}

    def get_active_entry(self, agent_id):
        return self.entry


def make_hub(extra_entry_fields=None):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    entry = {"public_key": base64.b64encode(pub).decode(), "operator": "t", "status": "active"}
    entry.update(extra_entry_fields or {})
    return key, FakeHub(entry)


def signed_headers(key, method, path, body, agent_id="bot", nonce="n1", created=None):
    created = created or int(time.time())
    return {
        "signature-agent": agent_id,
        "signature-created": str(created),
        "signature-nonce": nonce,
        "signature": sign(key, method, path, body, created, nonce, agent_id),
    }


def test_signature_roundtrip():
    key, hub = make_hub()
    body = b'{"amount_usd": 10}'
    headers = signed_headers(key, "POST", "/api/orders", body)
    result = verify_request("POST", "/api/orders", body, headers, hub, NonceCache())
    assert result["signature"] == "valid"


def test_tampered_body_fails():
    key, hub = make_hub()
    headers = signed_headers(key, "POST", "/api/orders", b"original")
    result = verify_request("POST", "/api/orders", b"tampered", headers, hub, NonceCache())
    assert result["signature"] == "invalid"


def test_replay_detected():
    key, hub = make_hub()
    body = b"{}"
    headers = signed_headers(key, "POST", "/api/orders", body, nonce="same-nonce")
    nonces = NonceCache()
    first = verify_request("POST", "/api/orders", body, headers, hub, nonces)
    second = verify_request("POST", "/api/orders", body, headers, hub, nonces)
    assert first["signature"] == "valid"
    assert second["signature"] == "replayed"


def test_expired_timestamp():
    key, hub = make_hub()
    body = b"{}"
    headers = signed_headers(key, "POST", "/x", body, created=int(time.time()) - 3600)
    result = verify_request("POST", "/x", body, headers, hub, NonceCache())
    assert result["signature"] == "expired"


def test_key_rotation_accepts_second_key():
    old_key = Ed25519PrivateKey.generate()
    new_key, hub = make_hub()
    old_pub = old_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    # registry lists both keys; agent signs with the OLD one
    hub.entry["public_keys"] = [
        base64.b64encode(old_pub).decode(),
        hub.entry["public_key"],
    ]
    body = b"{}"
    headers = signed_headers(old_key, "POST", "/x", body)
    result = verify_request("POST", "/x", body, headers, hub, NonceCache())
    assert result["signature"] == "valid"


def test_unsigned_is_missing():
    _, hub = make_hub()
    result = verify_request("POST", "/x", b"{}", {}, hub, NonceCache())
    assert result["signature"] == "missing"
    assert result["agent_id"] is None
