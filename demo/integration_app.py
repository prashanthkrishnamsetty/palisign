"""What a CUSTOMER's app looks like with Palisign: three lines of integration.

    1. from palisign import guard
    2. @guard(action="create_order")
    3. (optionally) agent: VerifiedAgent in your handler

Run the Palisign server first (uvicorn palisign.server:app --port 8400),
then this app (uvicorn demo.integration_app:app --port 9000). Signed
agents hitting /checkout get verified + policy-checked transparently.
"""

from fastapi import FastAPI, Request

from palisign import VerifiedAgent, guard

app = FastAPI(title="Acme Store (Palisign demo customer)")


@app.post("/checkout")
@guard(action="create_order")
async def checkout(request: Request, agent: VerifiedAgent):
    # Only verified, in-policy agents ever reach this line.
    return {
        "status": "order placed",
        "sold_to_agent": agent.id,
        "operated_by": agent.operator,
        "trust_tier": agent.tier,
    }


@app.get("/products")
@guard(action="read_catalog")
async def products(request: Request):
    return {"products": [{"sku": "demo-item", "price_usd": 120}]}
