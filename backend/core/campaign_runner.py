"""
campaign_runner.py — Orchestrates a MyTRE campaign via the existing engine.

Wraps the existing core/campaign.py without modifying it.
Runs stages sequentially, polls Wazuh after each stage, keeps
live state that the API routers can read.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from config import (
    MYTRE_ROOT,
    REPORTS_DIR,
    TECHNIQUE_BY_ID,
)
from core.alert_poller import poll_for_stage, fetch_alerts
from models.schemas import (
    CampaignDetail,
    CampaignStartRequest,
    CampaignStatus,
    DetectionStatus,
    StageResult,
    StageStatus,
)

log = logging.getLogger("mytre.runner")

# ── In-memory store ───────────────────────────────────────────────────────────
# campaigns: id -> CampaignDetail
_campaigns: Dict[str, CampaignDetail] = {}
_active_campaign_id: Optional[str] = None


def get_campaign(campaign_id: str) -> Optional[CampaignDetail]:
    return _campaigns.get(campaign_id)


def list_campaigns() -> List[CampaignDetail]:
    return list(reversed(list(_campaigns.values())))


def get_active_campaign() -> Optional[CampaignDetail]:
    if _active_campaign_id:
        return _campaigns.get(_active_campaign_id)
    return None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _elapsed(started: str, finished: str) -> float:
    fmt = "%Y-%m-%dT%H:%M:%S.%f%z"
    try:
        s = datetime.fromisoformat(started)
        f = datetime.fromisoformat(finished)
        return round((f - s).total_seconds(), 2)
    except Exception:
        return 0.0


def _save_report(campaign: CampaignDetail) -> None:
    path = os.path.join(REPORTS_DIR, f"{campaign.id}.json")
    try:
        with open(path, "w") as fh:
            json.dump(campaign.model_dump(), fh, indent=2, default=str)
        log.info(f"Report saved: {path}")
    except Exception as e:
        log.error(f"Failed to save report: {e}")


def _build_stage_list(request: CampaignStartRequest) -> List[StageResult]:
    stages = []
    for i, tech_id in enumerate(request.stages):
        tech = TECHNIQUE_BY_ID.get(tech_id)
        if not tech:
            log.warning(f"Unknown technique id: {tech_id}, skipping")
            continue
        stages.append(StageResult(
            index=i,
            technique_id=tech["id"],
            technique_name=tech["name"],
            attck_id=tech["attck_id"],
            phase=tech["phase"],
            status=StageStatus.queued,
            detection=DetectionStatus.pending,
            expected_rules=tech["expected_rules"],
        ))
    return stages


async def _run_technique(
    tech: dict,
    target_ip: str,
    ssh_port: int,
    recv_port: int,
    campaign: CampaignDetail,
) -> tuple[StageStatus, str, str]:
    """
    Runs one technique module via the existing MyTRE engine.
    Returns (status, evidence, error).
    Adds sys.path entry so existing core/ modules resolve.
    """
    if MYTRE_ROOT not in sys.path:
        sys.path.insert(0, MYTRE_ROOT)

    try:
        # Dynamically import the technique module
        module_path, class_name = tech["module"].rsplit(":", 1)
        mod = __import__(
            f"techniques.{module_path}",
            fromlist=[class_name],
        )
        TechClass = getattr(mod, class_name)

        # Build a minimal Context compatible with existing engine
        from core.context import Context
        ctx = Context(
            target=target_ip,
            ssh_port=ssh_port,
            receiver_port=recv_port,
        )

        instance = TechClass()

        # Run in executor to avoid blocking the event loop
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(
            None,
            lambda: instance.run(ctx),
        )

        evidence = str(result.evidence) if result and result.evidence else ""
        if result and result.success:
            return StageStatus.success, evidence, ""
        else:
            error = str(result.error) if result and result.error else "Stage returned failure"
            return StageStatus.failed, evidence, error

    except Exception as e:
        log.exception(f"Technique {tech['id']} raised exception")
        return StageStatus.failed, "", str(e)


async def run_campaign(request: CampaignStartRequest) -> CampaignDetail:
    global _active_campaign_id

    campaign_id = str(uuid.uuid4())[:8]
    started_at  = _now_iso()
    stages      = _build_stage_list(request)

    campaign = CampaignDetail(
        id=campaign_id,
        name=request.name,
        target_ip=request.target_ip,
        status=CampaignStatus.running,
        started_at=started_at,
        total_stages=len(stages),
        completed=0,
        failed=0,
        detected=0,
        missed=0,
        alerts_fired=0,
        stages=stages,
        log=[f"[{_now_iso()}] Campaign '{request.name}' started — {len(stages)} stages"],
    )

    _campaigns[campaign_id] = campaign
    _active_campaign_id = campaign_id

    log.info(f"Campaign {campaign_id} started: {request.name} → {request.target_ip}")

    try:
        for stage in campaign.stages:
            if campaign.status == CampaignStatus.stopped:
                stage.status = StageStatus.skipped
                continue

            tech = TECHNIQUE_BY_ID[stage.technique_id]

            # Mark running
            stage.status     = StageStatus.running
            stage.started_at = _now_iso()
            stage_start_dt   = datetime.now(timezone.utc)

            campaign.log.append(
                f"[{stage.started_at}] Stage {stage.index + 1}/{len(campaign.stages)} "
                f"— {stage.technique_name} ({stage.attck_id}) starting"
            )

            # Execute
            status, evidence, error = await _run_technique(
                tech, request.target_ip, request.ssh_port, request.recv_port, campaign
            )

            stage.finished_at = _now_iso()
            stage.duration_s  = _elapsed(stage.started_at, stage.finished_at)
            stage.status      = status
            stage.evidence    = evidence
            stage.error       = error

            result_word = "SUCCESS" if status == StageStatus.success else "FAILED"
            campaign.log.append(
                f"[{stage.finished_at}] {result_word} — {stage.technique_name} "
                f"({stage.duration_s}s)"
            )

            if status == StageStatus.success:
                campaign.completed += 1
            else:
                campaign.failed += 1

            # Poll Wazuh for detection
            if stage.expected_rules:
                campaign.log.append(
                    f"[{_now_iso()}] Polling Wazuh for rules {stage.expected_rules}…"
                )
                detection, fired_rules = await poll_for_stage(
                    stage.expected_rules, stage_start_dt
                )
                stage.detection  = detection
                stage.fired_rules = fired_rules

                if detection == DetectionStatus.detected:
                    campaign.detected    += 1
                    campaign.alerts_fired += len(fired_rules)
                    campaign.log.append(
                        f"[{_now_iso()}] DETECTED — rules fired: {fired_rules}"
                    )
                elif detection == DetectionStatus.partial:
                    campaign.detected    += 1
                    campaign.alerts_fired += len(fired_rules)
                    campaign.log.append(
                        f"[{_now_iso()}] PARTIAL — rules fired: {fired_rules}"
                    )
                else:
                    campaign.missed += 1
                    campaign.log.append(
                        f"[{_now_iso()}] MISSED — no rules fired for {stage.expected_rules}"
                    )
            else:
                # No Wazuh rule expected — mark pending (shown as N/A in UI)
                stage.detection = DetectionStatus.pending

        # Finalize
        campaign.finished_at = _now_iso()
        campaign.duration_s  = _elapsed(campaign.started_at, campaign.finished_at)
        campaign.status      = CampaignStatus.completed
        campaign.log.append(
            f"[{campaign.finished_at}] Campaign complete — "
            f"{campaign.completed}/{campaign.total_stages} succeeded, "
            f"{campaign.detected} detected by Wazuh"
        )

    except Exception as e:
        campaign.status      = CampaignStatus.failed
        campaign.finished_at = _now_iso()
        campaign.log.append(f"[{_now_iso()}] FATAL: {e}")
        log.exception("Campaign runner fatal error")

    finally:
        _active_campaign_id = None
        _save_report(campaign)

    return campaign


def stop_campaign(campaign_id: str) -> bool:
    campaign = _campaigns.get(campaign_id)
    if campaign and campaign.status == CampaignStatus.running:
        campaign.status = CampaignStatus.stopped
        campaign.log.append(f"[{_now_iso()}] Campaign stopped by user")
        return True
    return False
