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


def _make_context(target_ip: str, ssh_port: int, recv_port: int):
    """
    Build a Context object compatible with the existing MyTRE engine.

    Context.__init__(self, primary_target: str | None = None)
    SSH port and receiver port are stored on the Host object via add_host().
    """
    if MYTRE_ROOT not in sys.path:
        sys.path.insert(0, MYTRE_ROOT)

    from core.context import Context

    ctx = Context(primary_target=target_ip)

    # Register the target host with its SSH port so technique modules
    # can find it via ctx.get_host(target_ip) or ctx.primary_target
    host = ctx.add_host(target_ip)
    host.open_ports = [ssh_port]

    # Store recv_port in extras so exfil modules can find it
    ctx.extra = getattr(ctx, "extra", {})
    if isinstance(ctx.extra, dict):
        ctx.extra["receiver_port"] = recv_port
        ctx.extra["ssh_port"]      = ssh_port

    return ctx


def _build_params(tech: dict, target_ip: str, ssh_port: int, recv_port: int) -> dict:
    """
    Build constructor params for a technique class, mirroring what the
    YAML campaign engine does via StageSpec.params.
    Each technique takes different args — map them here by technique id.
    """
    dvwa_url = f"http://{target_ip}:8080"
    recv_url = f"http://{target_ip}:{recv_port}"

    param_map = {
        "port_scan":                {"target": target_ip, "port_range": "20-1024", "timeout": 0.5},
        "service_fingerprint":      {"target": target_ip},
        "vuln_scan":                {"target": target_ip},
        "http_default_creds":       {"target_url": dvwa_url},
        "command_injection":        {"target_url": dvwa_url},
        "ssh_brute_force":          {"target": target_ip, "port": ssh_port,
                                     "username": "fareed",
                                     "wordlist": "wordlists/passwords.txt"},
        "creds_in_files":           {"target": target_ip, "port": ssh_port},
        "account_discovery":        {"target": target_ip, "port": ssh_port},
        "process_discovery":        {"target": target_ip, "port": ssh_port},
        "network_config_discovery": {"target": target_ip, "port": ssh_port},
        "file_directory_discovery": {"target": target_ip, "port": ssh_port},
        "ssh_pivot":                {"target": target_ip, "port": ssh_port,
                                     "probe_command": "id && hostname && uname -a"},
        "lateral_tool_transfer":    {"target": target_ip, "port": ssh_port,
                                     "local_file": "testdata/stage4-test.txt",
                                     "remote_path": "/tmp/mytre-transfer.txt"},
        "ssh_authorized_key":       {"target": target_ip, "port": ssh_port},
        "local_file_stage":         {"paths": ["/etc/hostname"]},
        "http_exfil":               {"receiver_url": recv_url},
    }
    return param_map.get(tech["id"], {})


async def _run_technique(
    tech: dict,
    target_ip: str,
    ssh_port: int,
    recv_port: int,
    campaign: CampaignDetail,
    ctx=None,                           # shared Context across all stages
) -> tuple[StageStatus, str, str]:
    """
    Runs one technique module via the existing MyTRE engine.
    Instantiates with constructor params (like YAML engine does),
    calls execute() which wraps run() into a TechniqueResult.
    Returns (status, evidence, error).
    """
    if MYTRE_ROOT not in sys.path:
        sys.path.insert(0, MYTRE_ROOT)

    try:
        module_path, class_name = tech["module"].rsplit(":", 1)
        mod = __import__(
            f"techniques.{module_path}",
            fromlist=[class_name],
        )
        TechClass = getattr(mod, class_name)

        # Build params the same way campaign.py does from YAML
        params = _build_params(tech, target_ip, ssh_port, recv_port)
        instance = TechClass(**params)

        # Use the shared campaign context (credentials persist across stages)
        if ctx is None:
            ctx = _make_context(target_ip, ssh_port, recv_port)

        loop = asyncio.get_event_loop()

        # Use execute() which wraps run() into TechniqueResult
        if hasattr(instance, "execute"):
            raw_result = await loop.run_in_executor(
                None, lambda: instance.execute(ctx)
            )
            success  = bool(raw_result.success)
            evidence = str(raw_result.summary) if raw_result.summary else ""
            error    = "" if success else (str(raw_result.summary) or "Stage failed")
        else:
            # Fallback: call run() directly — returns (bool, str, dict)
            raw_result = await loop.run_in_executor(
                None, lambda: instance.run(ctx)
            )
            success  = bool(raw_result[0])
            evidence = str(raw_result[1]) if len(raw_result) > 1 else ""
            error    = "" if success else evidence

        if success:
            return StageStatus.success, evidence, ""
        else:
            return StageStatus.failed, evidence, error or "Stage returned failure"

    except Exception as e:
        log.exception(f"Technique {tech['id']} raised exception")
        return StageStatus.failed, "", str(e)


async def run_campaign(
    request: CampaignStartRequest,
    campaign: CampaignDetail,          # ← existing record, not a new one
) -> CampaignDetail:
    global _active_campaign_id

    # Use the campaign record created by the router — no new ID
    _campaigns[campaign.id] = campaign
    _active_campaign_id = campaign.id

    campaign.status = CampaignStatus.running
    log.info(f"Campaign {campaign.id} started: {campaign.name} → {campaign.target_ip}")
    campaign.log.append(f"[{_now_iso()}] Campaign '{campaign.name}' started — {len(campaign.stages)} stages")

    # One shared Context for the whole campaign so credentials/host data flow between stages
    ctx = _make_context(request.target_ip, request.ssh_port, request.recv_port)

    try:
        for stage in campaign.stages:
            if campaign.status == CampaignStatus.stopped:
                stage.status = StageStatus.skipped
                continue

            tech = TECHNIQUE_BY_ID[stage.technique_id]

            stage.status     = StageStatus.running
            stage.started_at = _now_iso()
            stage_start_dt   = datetime.now(timezone.utc)

            campaign.log.append(
                f"[{stage.started_at}] Stage {stage.index + 1}/{len(campaign.stages)} "
                f"— {stage.technique_name} ({stage.attck_id}) starting"
            )

            status, evidence, error = await _run_technique(
                tech, request.target_ip, request.ssh_port, request.recv_port, campaign, ctx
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

            if stage.expected_rules:
                campaign.log.append(
                    f"[{_now_iso()}] Polling Wazuh for rules {stage.expected_rules}…"
                )
                detection, fired_rules = await poll_for_stage(
                    stage.expected_rules, stage_start_dt
                )
                stage.detection   = detection
                stage.fired_rules = fired_rules

                if detection in (DetectionStatus.detected, DetectionStatus.partial):
                    campaign.detected     += 1
                    campaign.alerts_fired += len(fired_rules)
                    campaign.log.append(
                        f"[{_now_iso()}] {'DETECTED' if detection == DetectionStatus.detected else 'PARTIAL'} "
                        f"— rules fired: {fired_rules}"
                    )
                else:
                    campaign.missed += 1
                    campaign.log.append(
                        f"[{_now_iso()}] MISSED — no rules fired for {stage.expected_rules}"
                    )
            else:
                stage.detection = DetectionStatus.pending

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
