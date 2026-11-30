"""Palisign API server.

Endpoints:
  POST /v1/decisions  SDK/envelope endpoint: verify a FORWARDED request
                      against its original method/path/body (this is what
                      the client SDK and @guard call)
  POST /verify        direct verification: verify THIS request as received
  POST /api/orders    demo protected endpoint (action: create_order)
  GET  /api/catalog   demo protected read endpoint (action: read_catalog)
  GET  /stats         decision counters since startup
  GET  /health

Configuration (environment variables):
  PALISIGN_POLICY         path to policy YAML   (default: policies/default.yaml)
  PALISIGN_REGISTRY_DIR   registry directory    (default: registries/)
  PALISIGN_EVIDENCE_LOG   evidence log path     (default: evidence.log)
  PALISIGN_ALERT_WEBHOOK  optional URL; every enforced deny is POSTed to it
"""

from __future__ import annotations

import base64
import json
import os
import threading
from collections import Counter
from pathlib import Path
from typing import Mapping

from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.responses import JSONResponse

from . import __version__
from .evidence import EvidenceLog
from .policy import PolicyEngine
from .registry import RegistryHub
from .state import NonceCache
from .verifier import verify_request

BASE_DIR = Path(__file__).resolve().parent.parent

app = FastAPI(title="Palisign", version=__version__)
registries = RegistryHub(Path(os.environ.get("PALISIGN_REGISTRY_DIR", BASE_DIR / "registries")))
policy = PolicyEngine(Path(os.environ.get("PALISIGN_POLICY", BASE_DIR / "policies" / "default.yaml")))
evidence = EvidenceLog(Path(os.environ.get("PALISIGN_EVIDENCE_LOG", BASE_DIR / "evidence.log")))
nonces = NonceCache()
ALERT_WEBHOOK = os.environ.get("PALISIGN_ALERT_WEBHOOK")

_stats_lock = threading.Lock()
_stats: Counter = Counter()


def _post_alert(verdict: dict) -> None:
    try:
        import requests

        requests.post(ALERT_WEBHOOK, json=verdict, timeout=3)
    except Exception:
        pass  # alerts are best-effort; never take the data path down


def decide(
    method: str,
    path: str,
    body: bytes,
    headers: Mapping[str, str],
    action: str,
    amount: float | None,
    background: BackgroundTasks,
) -> dict:
    """Core decision pipeline: verify -> policy -> evidence -> verdict."""
    if amount is None:
        try:
            payload = json.loads(body) if body else {}
            amount = float(payload.get("amount_usd", 0)) if isinstance(payload, dict) else 0.0
        except (json.JSONDecodeError, TypeError, ValueError):
            amount = 0.0

    verification = verify_request(method, path, body, headers, registries, nonces)
    decision = policy.evaluate(verification, action, amount)

    # monitor mode: never block, but record what enforcement would have done
    enforced = decision["decision"] if policy.mode == "enforce" else "allow"

    verdict = {
        "decision": enforced,
        "policy_decision": decision["decision"],
        "mode": policy.mode,
        "tier": decision["tier"],
        "action": action,
        "amount_usd": amount,
        "agent": {
            "id": verification["agent_id"],
            "operator": verification["operator"],
        },
        "verification": {
            "signature": verification["signature"],
            "registries": verification["registries"],
        },
        "policy": {"checks": decision["checks"]},
        "reasons": decision["reasons"],
    }
    verdict["evidence_id"] = evidence.append(verdict)

    if enforced == "allow":
        policy.record_spend(verification["agent_id"], amount)
    elif ALERT_WEBHOOK:
        background.add_task(_post_alert, verdict)

    with _stats_lock:
        _stats[f"decision:{enforced}"] += 1
        _stats[f"policy_decision:{decision['decision']}"] += 1
        _stats[f"signature:{verification['signature']}"] += 1
        _stats[f"tier:{decision['tier']}"] += 1

    return verdict


async def decide_direct(request: Request, action: str, background: BackgroundTasks) -> dict:
    """Verify the request as received (demo endpoints)."""
    body = await request.body()
    return decide(request.method, request.url.path, body, request.headers, action, None, background)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "version": __version__, "mode": policy.mode}


@app.get("/stats")
async def stats() -> dict:
    with _stats_lock:
        return {"since_startup": dict(_stats)}


@app.post("/v1/decisions")
async def decisions(request: Request, background: BackgroundTasks) -> dict:
    """Envelope endpoint used by the SDK: the caller forwards the original
    request's method, path, signature headers, and body."""
    try:
        envelope = json.loads(await request.body())
        method = envelope["method"]
        path = envelope["path"]
    except (json.JSONDecodeError, KeyError, TypeError):
        return JSONResponse(
            status_code=400,
            content={"error": "envelope must include method, path; optional headers, body_b64, action, amount_usd"},
        )
    body = base64.b64decode(envelope.get("body_b64", "")) if envelope.get("body_b64") else b""
    headers = {str(k).lower(): str(v) for k, v in (envelope.get("headers") or {}).items()}
    action = envelope.get("action", "verify")
    amount = envelope.get("amount_usd")
    amount = float(amount) if amount is not None else None
    return decide(method, path, body, headers, action, amount, background)


@app.post("/verify")
async def verify(request: Request, background: BackgroundTasks) -> dict:
    return await decide_direct(request, "verify", background)


@app.post("/api/orders")
async def create_order(request: Request, background: BackgroundTasks) -> JSONResponse:
    verdict = await decide_direct(request, "create_order", background)
    status = 201 if verdict["decision"] == "allow" else 403
    return JSONResponse(status_code=status, content=verdict)


@app.get("/api/catalog")
async def read_catalog(request: Request, background: BackgroundTasks) -> JSONResponse:
    verdict = await decide_direct(request, "read_catalog", background)
    status = 200 if verdict["decision"] == "allow" else 403
    return JSONResponse(status_code=status, content=verdict)
