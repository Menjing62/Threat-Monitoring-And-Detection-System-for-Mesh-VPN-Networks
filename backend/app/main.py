"""Entry point of the backend.

Run from the backend/ directory with:
    uvicorn app.main:app --host 0.0.0.0 --port 8000
"""
from fastapi import FastAPI

from .database import Base, engine
from .routers import alerts, auth_events, dashboard, nodes, simulations, telemetry

# Create the tables on first start (does nothing if they already exist).
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Mesh VPN Threat Monitoring API",
    description="FYP prototype - for an isolated laboratory testbed only.",
    version="0.7.0",
)

app.include_router(nodes.router)
app.include_router(telemetry.router)
app.include_router(alerts.router)
app.include_router(dashboard.router)
app.include_router(simulations.router)
app.include_router(auth_events.router)


@app.get("/api/health", tags=["system"])
def health():
    return {"status": "ok"}
