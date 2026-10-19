"""
routers/reports.py — Saved campaign reports
"""

from __future__ import annotations

import json
import logging
import os
from typing import List

from fastapi import APIRouter, HTTPException

from config import REPORTS_DIR
from models.schemas import ReportDetail, ReportSummary

log    = logging.getLogger("mytre.router.reports")
router = APIRouter(prefix="/reports", tags=["reports"])


def _load_report(report_id: str) -> dict:
    path = os.path.join(REPORTS_DIR, f"{report_id}.json")
    if not os.path.exists(path):
        raise HTTPException(404, f"Report '{report_id}' not found")
    with open(path) as fh:
        return json.load(fh)


def _to_summary(data: dict) -> ReportSummary:
    # Collect unique phases from stages
    phases = list({s.get("phase", "") for s in data.get("stages", []) if s.get("phase")})
    return ReportSummary(
        id=data["id"],
        campaign_name=data["name"],
        target_ip=data["target_ip"],
        started_at=data["started_at"],
        finished_at=data.get("finished_at"),
        duration_s=data.get("duration_s"),
        total_stages=data["total_stages"],
        detected=data.get("detected", 0),
        missed=data.get("missed", 0),
        alerts_fired=data.get("alerts_fired", 0),
        status=data["status"],
        phases=phases,
    )


@router.get("", response_model=List[ReportSummary])
async def list_reports():
    """List all saved campaign reports, newest first."""
    reports = []
    try:
        files = sorted(
            [f for f in os.listdir(REPORTS_DIR) if f.endswith(".json")],
            key=lambda f: os.path.getmtime(os.path.join(REPORTS_DIR, f)),
            reverse=True,
        )
        for fname in files:
            report_id = fname.replace(".json", "")
            try:
                data = _load_report(report_id)
                reports.append(_to_summary(data))
            except Exception as e:
                log.warning(f"Skipping malformed report {fname}: {e}")
    except Exception as e:
        log.error(f"Failed to list reports: {e}")
    return reports


@router.get("/{report_id}", response_model=ReportDetail)
async def get_report(report_id: str):
    """Full report detail including all stage results."""
    data = _load_report(report_id)
    phases = list({s.get("phase", "") for s in data.get("stages", []) if s.get("phase")})
    return ReportDetail(
        id=data["id"],
        campaign_name=data["name"],
        target_ip=data["target_ip"],
        started_at=data["started_at"],
        finished_at=data.get("finished_at"),
        duration_s=data.get("duration_s"),
        total_stages=data["total_stages"],
        detected=data.get("detected", 0),
        missed=data.get("missed", 0),
        alerts_fired=data.get("alerts_fired", 0),
        status=data["status"],
        phases=phases,
        stages=data.get("stages", []),
        log=data.get("log", []),
    )
