"""
alert_poller.py — Queries the homelab Wazuh alerts API.

After each stage:
  1. Waits ALERT_POLL_INITIAL_DELAY seconds (alerts take 10-30s to appear)
  2. Polls /alerts every ALERT_POLL_INTERVAL seconds
  3. Matches returned rule_ids against stage.expected_rules
  4. Returns detected / partial / missed after ALERT_POLL_MAX_WAIT seconds
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import List, Optional

import httpx

from config import (
    ALERTS_API_BASE,
    ALERTS_API_KEY,
    ALERT_POLL_INITIAL_DELAY,
    ALERT_POLL_INTERVAL,
    ALERT_POLL_MAX_WAIT,
    ALERT_LOOKBACK_MINUTES,
    RULE_MAP,
    TECHNIQUE_BY_ATTCK,
)
from models.schemas import DetectionStatus, WazuhAlert, MitreInfo

log = logging.getLogger("mytre.poller")


def _headers() -> dict:
    return {"Authorization": f"Bearer {ALERTS_API_KEY}"}


def _enrich(alert: dict) -> WazuhAlert:
    """
    Enrich alert with backend metadata from RULE_MAP.
    For custom rules that don't carry MITRE data upstream,
    fall back to RULE_MAP technique mapping.
    """
    rule_id = str(alert.get("rule_id", ""))
    meta    = RULE_MAP.get(rule_id, {})

    # Build MITRE info — prefer upstream data, fall back to RULE_MAP
    mitre_raw = alert.get("mitre") or {}

    # upstream mitre field can be a list (e.g. ["T1190"]) or a dict
    upstream_technique = None
    if isinstance(mitre_raw, list) and mitre_raw:
        upstream_technique = mitre_raw[0]
    elif isinstance(mitre_raw, dict):
        upstream_technique = mitre_raw.get("technique") or mitre_raw.get("id")

    # Fall back to RULE_MAP if upstream has nothing
    fallback_technique = meta.get("technique")
    final_technique    = upstream_technique or fallback_technique

    mitre = MitreInfo(
        technique=final_technique,
        tactic=meta.get("phase"),   # use phase as tactic label
    ) if final_technique else None

    return WazuhAlert(
        timestamp=alert.get("timestamp", ""),
        rule_id=rule_id,
        level=int(alert.get("level", 0)),
        description=alert.get("description", ""),
        groups=alert.get("groups") or [],
        mitre=mitre,
        agent=alert.get("agent"),
        srcip=alert.get("srcip"),
        dstuser=alert.get("dstuser"),
        full_log=alert.get("full_log"),
        severity=meta.get("severity"),
        technique=final_technique,
        phase=meta.get("phase"),
    )


async def health_check() -> bool:
    """Returns True if homelab alerts API is reachable."""
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.get(f"{ALERTS_API_BASE}/health")
            return r.status_code == 200
    except Exception as e:
        log.warning(f"Wazuh API health check failed: {e}")
        return False


async def fetch_alerts(
    minutes: int = ALERT_LOOKBACK_MINUTES,
    min_level: int = 0,
    rule_id: Optional[str] = None,
    limit: int = 50,
) -> List[WazuhAlert]:
    """Fetch and enrich alerts from the homelab API."""
    params: dict = {"minutes": minutes, "min_level": min_level, "limit": limit}
    if rule_id:
        params["rule_id"] = rule_id

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(
                f"{ALERTS_API_BASE}/alerts",
                headers=_headers(),
                params=params,
            )
        if r.status_code == 401:
            log.error("Wazuh API: 401 Unauthorized — check MYTRE_ALERTS_KEY")
            return []
        if r.status_code == 502:
            log.error("Wazuh API: 502 — indexer unreachable")
            return []
        r.raise_for_status()
        data = r.json()
        return [_enrich(a) for a in data.get("alerts", [])]
    except Exception as e:
        log.error(f"fetch_alerts error: {type(e).__name__}: {repr(e)}")
        return []


async def poll_for_stage(
    expected_rules: List[str],
    stage_started_at: datetime,
) -> tuple[DetectionStatus, List[str]]:
    """
    Poll until expected_rules fire or timeout.
    Returns (DetectionStatus, list_of_fired_rule_ids).
    """
    if not expected_rules:
        return DetectionStatus.pending, []

    NOISE_RULES = {"5501", "5502", "554", "553"}
    expected_set = set(str(r) for r in expected_rules)
    fired: set[str] = set()

    log.info(f"Polling for rules {expected_rules} (initial delay {ALERT_POLL_INITIAL_DELAY}s)")
    await asyncio.sleep(ALERT_POLL_INITIAL_DELAY)

    elapsed = ALERT_POLL_INITIAL_DELAY
    while elapsed < ALERT_POLL_MAX_WAIT:
        alerts = await fetch_alerts(minutes=ALERT_LOOKBACK_MINUTES)

        for alert in alerts:
            rule_id = str(alert.rule_id)

            if rule_id in NOISE_RULES:
                try:
                    alert_ts = datetime.fromisoformat(
                        alert.timestamp.replace("Z", "+00:00")
                    )
                    if alert_ts < stage_started_at.replace(tzinfo=timezone.utc):
                        continue
                except Exception:
                    pass

            if rule_id in expected_set:
                fired.add(rule_id)

        if fired:
            if fired >= expected_set:
                log.info(f"All rules fired: {fired}")
                return DetectionStatus.detected, list(fired)
            else:
                log.info(f"Partial: fired={fired}, expected={expected_set}")

        await asyncio.sleep(ALERT_POLL_INTERVAL)
        elapsed += ALERT_POLL_INTERVAL

    if fired:
        log.info(f"Timeout with partial detection: {fired}")
        return DetectionStatus.partial, list(fired)

    log.info(f"Timeout — no rules fired for {expected_rules}")
    return DetectionStatus.missed, []
