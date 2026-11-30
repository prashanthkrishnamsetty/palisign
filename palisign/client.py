"""Palisign client SDK: Stripe-style integration in three lines.

    from palisign import guard

    @app.post("/checkout")
    @guard(action="create_order")
    async def checkout(request: Request):
        ...

The guard forwards the incoming request (method, path, signature
headers, body) to a Palisign server's /v1/decisions endpoint and
returns 403 with the full verdict when the decision is deny. Endpoints
that declare an `agent` parameter receive a VerifiedAgent.

Lower level, framework-free:

    from palisign import Palisign
    ps = Palisign("http://127.0.0.1:8400")
    verdict = ps.verify(method="POST", path="/api/orders",
                        headers=request.headers, body=body,
                        action="create_order")
    if verdict.allowed: ...
"""

from __future__ import annotations

import base64
import functools
import inspect
import json
import os
from dataclasses import dataclass, field
from typing import Mapping

import requests

DEFAULT_URL = os.environ.get("PALISIGN_URL", "http://127.0.0.1:8400")

# Only these request headers are relevant to verification; nothing else
# (cookies, auth tokens) ever leaves your app.
FORWARDED_HEADERS = ("signature-agent", "signature-created", "signature-nonce", "signature")


@dataclass
class VerifiedAgent:
    id: str | None
    operator: str | None
    tier: str
    signature: str
    registries: dict = field(default_factory=dict)


@dataclass
class Verdict:
    allowed: bool
    decision: str
    policy_decision: str
    mode: str
    tier: str
    reasons: list
    evidence_id: str
    agent: VerifiedAgent
    raw: dict

    @classmethod
    def from_response(cls, data: dict) -> "Verdict":
        return cls(
            allowed=data["decision"] == "allow",
            decision=data["decision"],
            policy_decision=data.get("policy_decision", data["decision"]),
            mode=data.get("mode", "enforce"),
            tier=data.get("tier", ""),
            reasons=data.get("reasons", []),
            evidence_id=data.get("evidence_id", ""),
            agent=VerifiedAgent(
                id=data.get("agent", {}).get("id"),
                operator=data.get("agent", {}).get("operator"),
                tier=data.get("tier", ""),
                signature=data.get("verification", {}).get("signature", "missing"),
                registries=data.get("verification", {}).get("registries", {}),
            ),
            raw=data,
        )


class PalisignError(Exception):
    """The Palisign service could not be reached or returned garbage."""


class Palisign:
    def __init__(self, url: str = DEFAULT_URL, timeout: float = 5.0, session=None):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.session = session or requests.Session()

    def verify(
        self,
        *,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes = b"",
        action: str = "verify",
        amount_usd: float | None = None,
    ) -> Verdict:
        """Forward a request's verification material and get a Verdict."""
        lowered = {k.lower(): v for k, v in headers.items()}
        envelope = {
            "method": method,
            "path": path,
            "headers": {h: lowered[h] for h in FORWARDED_HEADERS if h in lowered},
            "body_b64": base64.b64encode(body).decode(),
            "action": action,
        }
        if amount_usd is not None:
            envelope["amount_usd"] = amount_usd
        try:
            response = self.session.post(
                self.url + "/v1/decisions", json=envelope, timeout=self.timeout
            )
            return Verdict.from_response(response.json())
        except (requests.RequestException, ValueError, KeyError) as exc:
            raise PalisignError(f"verification service unavailable: {exc}") from exc


def guard(action: str, client: Palisign | None = None, amount_field: str = "amount_usd"):
    """Decorator for FastAPI/Starlette endpoints. Denied agents get a 403
    carrying the full verdict; allowed agents reach your handler.

    The wrapped endpoint must take a `request: Request` parameter. If it
    also declares `agent`, it receives the VerifiedAgent.
    """

    def decorator(endpoint):
        endpoint_sig = inspect.signature(endpoint)
        wants_agent = "agent" in endpoint_sig.parameters

        @functools.wraps(endpoint)
        async def wrapper(*args, **kwargs):
            from fastapi import HTTPException  # lazy: SDK works without fastapi

            request = kwargs.get("request") or next(
                (a for a in args if hasattr(a, "headers") and hasattr(a, "url")), None
            )
            if request is None:
                raise RuntimeError("@guard requires the endpoint to take `request: Request`")

            body = await request.body()
            amount = None
            try:
                payload = json.loads(body) if body else {}
                if isinstance(payload, dict) and amount_field in payload:
                    amount = float(payload[amount_field])
            except (ValueError, TypeError):
                pass

            verdict = (client or _default_client()).verify(
                method=request.method,
                path=request.url.path,
                headers=request.headers,
                body=body,
                action=action,
                amount_usd=amount,
            )
            if not verdict.allowed:
                raise HTTPException(status_code=403, detail=verdict.raw)
            if wants_agent:
                kwargs["agent"] = verdict.agent
            return await endpoint(*args, **kwargs)

        # Hide `agent` from FastAPI's dependency resolution: it is injected
        # by the guard, not parsed from the request.
        if wants_agent:
            wrapper.__signature__ = endpoint_sig.replace(
                parameters=[p for n, p in endpoint_sig.parameters.items() if n != "agent"]
            )
        return wrapper

    return decorator


_client_singleton: Palisign | None = None


def _default_client() -> Palisign:
    global _client_singleton
    if _client_singleton is None:
        _client_singleton = Palisign()
    return _client_singleton
