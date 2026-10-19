"""
routers/campaigns.py — Campaign lifecycle endpoints
"""

from __future__ import annotations

import asyncio
import logging
from typing import List

from fastapi import APIRouter, BackgroundTasks, HTTPException

from core.campaign_runner import (
    get_active_campaign,
    get_campaign,
    list_campaigns,
    run_campaign,
    stop_campaign,
)
from models.schemas import (
    CampaignDetail,
    CampaignStartRequest,
    CampaignSummary,
    StageResult,
)

log    = logging.getLogger("mytre.router.campaigns")
router = APIRouter(prefix="/campaigns", tags=["campaigns"])


def _to_summary(c: CampaignDetail) -> CampaignSummary:
    return CampaignSummary(
        id=c.id,
        name=c.name,
        target_ip=c.target_ip,
        status=c.status,
        started_at=c.started_at,
        finished_at=c.finished_at,
        duration_s=c.duration_s,
        total_stages=c.total_stages,
        completed=c.completed,
        failed=c.failed,
        detected=c.detected,
        missed=c.missed,
        alerts_fired=c.alerts_fired,
    )


@router.get("", response_model=List[CampaignSummary])
async def list_all_campaigns():
    """List all campaigns, newest first."""
    return [_to_summary(c) for c in list_campaigns()]


@router.get("/active", response_model=CampaignDetail | None)
async def get_active():
    """Returns the currently running campaign or null."""
    return get_active_campaign()


@router.post("", response_model=CampaignSummary, status_code=202)
async def start_campaign(
    request: CampaignStartRequest,
    background_tasks: BackgroundTasks,
):
    """
    Start a new campaign. Returns immediately with campaign ID.
    Campaign runs in the background — poll GET /campaigns/{id} for progress.
    """
    if get_active_campaign():
        raise HTTPException(409, "A campaign is already running. Stop it first.")

    if not request.stages:
        raise HTTPException(400, "stages list cannot be empty")

    # Kick off in background so the response returns immediately
    campaign = await _create_and_schedule(request, background_tasks)
    return _to_summary(campaign)


async def _create_and_schedule(
    request: CampaignStartRequest,
    background_tasks: BackgroundTasks,
) -> CampaignDetail:
    """Creates the campaign record then schedules runner in background."""
    from core.campaign_runner import _campaigns, _build_stage_list
    import uuid
    from datetime import datetime, timezone
    from models.schemas import CampaignStatus

    campaign_id = str(uuid.uuid4())[:8]
    from models.schemas import CampaignDetail
    stages = _build_stage_list(request)
    campaign = CampaignDetail(
        id=campaign_id,
        name=request.name,
        target_ip=request.target_ip,
        status=CampaignStatus.running,
        started_at=datetime.now(timezone.utc).isoformat(),
        total_stages=len(stages),
        completed=0, failed=0, detected=0, missed=0, alerts_fired=0,
        stages=stages,
        log=[],
    )
    _campaigns[campaign_id] = campaign

    # Run the actual campaign engine in background
    background_tasks.add_task(run_campaign, request)
    return campaign


@router.get("/{campaign_id}", response_model=CampaignDetail)
async def get_campaign_detail(campaign_id: str):
    """Full campaign detail including all stage statuses and log."""
    campaign = get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(404, f"Campaign '{campaign_id}' not found")
    return campaign


@router.post("/{campaign_id}/stop")
async def stop(campaign_id: str):
    """Signal a running campaign to stop after the current stage."""
    ok = stop_campaign(campaign_id)
    if not ok:
        raise HTTPException(404, "Campaign not found or not running")
    return {"status": "stop_requested", "campaign_id": campaign_id}


@router.get("/{campaign_id}/stages", response_model=List[StageResult])
async def get_stages(campaign_id: str):
    """Stage-by-stage status list for a campaign."""
    campaign = get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(404, f"Campaign '{campaign_id}' not found")
    return campaign.stages


@router.get("/{campaign_id}/log")
async def get_log(campaign_id: str):
    """Raw log lines for a campaign."""
    campaign = get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(404, f"Campaign '{campaign_id}' not found")
    return {"campaign_id": campaign_id, "log": campaign.log}
