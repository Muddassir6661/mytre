"""
routers/detections.py — Wazuh alert proxy endpoints

All calls to the homelab API go through here so:
- The API key never touches the frontend
- Alerts are enriched with rule metadata before being returned
"""

from __future__ import annotations

import logging
from typing import List, Optional

from fastapi import APIRouter, Query

from core.alert_poller import fetch_alerts, health_check
from core.campaign_runner import get_active_campaign
from models.schemas import AlertsResponse, LiveDetectionsResponse, WazuhAlert

log    = logging.getLogger("mytre.router.detections")
router = APIRouter(prefix="/detections", tags=["detections"])


@router.get("/live", response_model=LiveDetectionsResponse)
async def live_detections(
    minutes: int = Query(15,  ge=1,  le=1440),
    limit:   int = Query(200, ge=1,  le=500),
):
    """
    Live alert feed — frontend polls this every 5 seconds.
    Returns enriched alerts + summary counts.
    """
    alerts = await fetch_alerts(minutes=minutes, limit=limit)

    rules_fired    = list({a.rule_id for a in alerts})
    critical_count = sum(1 for a in alerts if a.severity == "critical")
    medium_count   = sum(1 for a in alerts if a.severity == "medium")
    low_count      = sum(1 for a in alerts if a.severity == "low")

    active = get_active_campaign()

    return LiveDetectionsResponse(
        campaign_id=active.id if active else None,
        alerts=alerts,
        rules_fired=rules_fired,
        critical_count=critical_count,
        medium_count=medium_count,
        low_count=low_count,
    )


@router.get("", response_model=AlertsResponse)
async def get_alerts(
    minutes:   int            = Query(60,  ge=1,   le=1440),
    min_level: int            = Query(0,   ge=0,   le=15),
    rule_id:   Optional[str]  = Query(None),
    limit:     int            = Query(100, ge=1,   le=200),
):
    """
    Full alert query — used by Reports view for per-campaign alert lookup.
    Passes params directly to homelab API.
    """
    alerts = await fetch_alerts(
        minutes=minutes,
        min_level=min_level,
        rule_id=rule_id,
        limit=limit,
    )
    return AlertsResponse(total=len(alerts), returned=len(alerts), alerts=alerts)


@router.get("/wazuh-health")
async def wazuh_health():
    """Check if the homelab Wazuh alerts API is reachable."""
    ok = await health_check()
    return {"status": "ok" if ok else "unreachable"}
