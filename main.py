"""
main.py — MyTRE FastAPI Backend Entry Point

Run with:
  Windows:  start.bat
  Linux:    ./start.sh
  Direct:   uvicorn main:app --reload --host 0.0.0.0 --port 8000
"""

import logging
import sys
import os

# Repo root is already the cwd when start.bat/start.sh runs; ensure it's on sys.path
# so technique modules under core/, routers/, models/ resolve correctly.
MYTRE_ROOT = os.getenv("MYTRE_ROOT", str(__import__("pathlib").Path(__file__).parent))
if MYTRE_ROOT not in sys.path:
    sys.path.insert(0, MYTRE_ROOT)

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import TECHNIQUES, RULE_MAP, PHASE_COLORS
from config import ALERTS_API_BASE
from core.alert_poller import health_check, _resolve_base
from core.campaign_runner import get_active_campaign
from models.schemas import HealthResponse
from routers import campaigns, detections, reports

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("mytre")

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="MyTRE API",
    description="Adversary Emulation Framework — ATT&CK-mapped campaign runner with Wazuh SIEM integration",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# ── CORS — allow React dev server and production build ────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",   # Vite dev server
        "http://localhost:3000",   # alt dev port
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(campaigns.router, prefix="/api")
app.include_router(detections.router, prefix="/api")
app.include_router(reports.router,    prefix="/api")


# ── Core endpoints ────────────────────────────────────────────────────────────

@app.get("/api/health", response_model=HealthResponse, tags=["health"])
async def health():
    """Backend + Wazuh API health check."""
    wazuh_ok  = await health_check()
    active    = get_active_campaign()
    resolved  = await _resolve_base() if wazuh_ok else None
    return HealthResponse(
        status="ok",
        wazuh_api="ok" if wazuh_ok else "unreachable",
        wazuh_url=resolved or ALERTS_API_BASE,
        active_campaign=active.id if active else None,
    )


@app.get("/api/techniques", tags=["meta"])
async def list_techniques():
    """All technique definitions — used by frontend constants."""
    return {"techniques": TECHNIQUES}


@app.get("/api/rules", tags=["meta"])
async def list_rules():
    """Wazuh rule registry — maps rule_id to technique metadata."""
    return {"rules": RULE_MAP}


@app.get("/api/phases", tags=["meta"])
async def list_phases():
    """Phase colour map for the frontend."""
    return {"phases": PHASE_COLORS}


# ── Dev runner ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    from config import HOST, PORT
    log.info(f"Starting MyTRE backend on {HOST}:{PORT}")
    uvicorn.run("main:app", host=HOST, port=PORT, reload=True)
