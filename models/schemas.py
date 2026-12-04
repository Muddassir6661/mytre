"""
schemas.py — Pydantic models for MyTRE API request/response bodies
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from enum import Enum


# ── Enums ─────────────────────────────────────────────────────────────────────

class StageStatus(str, Enum):
    queued  = "queued"
    running = "running"
    success = "success"
    failed  = "failed"
    skipped = "skipped"

class DetectionStatus(str, Enum):
    detected = "detected"
    missed   = "missed"
    partial  = "partial"
    pending  = "pending"   # polling not yet complete

class CampaignStatus(str, Enum):
    running   = "running"
    completed = "completed"
    stopped   = "stopped"
    failed    = "failed"

class Severity(str, Enum):
    critical = "critical"
    high     = "high"
    medium   = "medium"
    low      = "low"
    info     = "info"


# ── Campaign ──────────────────────────────────────────────────────────────────

class CampaignStartRequest(BaseModel):
    name:        str            = Field(..., example="homelab_full_chain")
    target_ip:   str            = Field(..., example="192.168.1.105")
    ssh_port:    int            = Field(22,  example=22)
    recv_port:   int            = Field(8081,example=8081)
    stages:      List[str]      = Field(..., description="List of technique IDs from config.TECHNIQUES")
    yaml_preset: Optional[str]  = Field(None,example="homelab_integrated.yaml")

class StageResult(BaseModel):
    index:           int
    technique_id:    str
    technique_name:  str
    attck_id:        str
    phase:           str
    status:          StageStatus
    detection:       DetectionStatus = DetectionStatus.pending
    expected_rules:  List[str]       = []
    fired_rules:     List[str]       = []
    started_at:      Optional[str]   = None
    finished_at:     Optional[str]   = None
    duration_s:      Optional[float] = None
    evidence:        Optional[str]   = None
    error:           Optional[str]   = None
    log_lines:       List[str]       = []

class CampaignSummary(BaseModel):
    id:             str
    name:           str
    target_ip:      str
    status:         CampaignStatus
    started_at:     str
    finished_at:    Optional[str]   = None
    duration_s:     Optional[float] = None
    total_stages:   int
    completed:      int
    failed:         int
    detected:       int
    missed:         int
    alerts_fired:   int

class CampaignDetail(CampaignSummary):
    stages:         List[StageResult] = []
    log:            List[str]         = []


# ── Alerts / Detections ───────────────────────────────────────────────────────

class MitreInfo(BaseModel):
    technique:  Optional[str] = None
    tactic:     Optional[str] = None

class WazuhAlert(BaseModel):
    timestamp:   str
    rule_id:     str
    level:       int
    description: str
    groups:      List[str]        = []
    mitre:       Optional[MitreInfo] = None
    agent:       Optional[str]    = None
    srcip:       Optional[str]    = None
    dstuser:     Optional[str]    = None
    full_log:    Optional[str]    = None
    # enriched by backend
    severity:    Optional[str]    = None
    technique:   Optional[str]    = None
    phase:       Optional[str]    = None

class AlertsResponse(BaseModel):
    total:    int
    returned: int
    alerts:   List[WazuhAlert]

class LiveDetectionsResponse(BaseModel):
    campaign_id:    Optional[str]  = None
    alerts:         List[WazuhAlert]
    rules_fired:    List[str]
    critical_count: int
    medium_count:   int
    low_count:      int


# ── Reports ───────────────────────────────────────────────────────────────────

class ReportSummary(BaseModel):
    id:           str
    campaign_name:str
    target_ip:    str
    started_at:   str
    finished_at:  Optional[str]  = None
    duration_s:   Optional[float]= None
    total_stages: int
    detected:     int
    missed:       int
    alerts_fired: int
    status:       CampaignStatus
    phases:       List[str]      = []

class ReportDetail(ReportSummary):
    stages:       List[StageResult] = []
    log:          List[str]         = []


# ── Health ────────────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status:       str
    wazuh_api:    str
    wazuh_url:    Optional[str]    = None
    active_campaign: Optional[str] = None
