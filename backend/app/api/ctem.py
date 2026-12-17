"""CTEM contínuo: tendência de exposição, 'o que mudou' e re-scan agendado."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import require_engagement_access
from app.ctem import diff_counts
from app.db import get_session
from app.models import Engagement, ExposureSnapshot

router = APIRouter(tags=["ctem"])


@router.get("/engagements/{engagement_id}/trend")
async def trend(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Série de fotos de exposição no tempo, o que mudou desde o último ciclo e
    a configuração de monitoramento contínuo."""
    rows = list(await session.scalars(
        select(ExposureSnapshot)
        .where(ExposureSnapshot.engagement_id == eng.id)
        .order_by(ExposureSnapshot.created_at.asc())))
    snaps = [{"at": s.created_at.isoformat() if s.created_at else None,
              "counts": s.counts or {}} for s in rows]
    changed = None
    if len(rows) >= 1:
        prev = rows[-2].counts if len(rows) >= 2 else None
        changed = diff_counts(prev, rows[-1].counts or {})
    return {
        "snapshots": snaps, "changed": changed,
        "monitor": {
            "enabled": bool(getattr(eng, "monitor_enabled", False)),
            "interval_hours": int(getattr(eng, "monitor_interval_hours", 168) or 168),
            "last_run": eng.monitor_last_run.isoformat() if getattr(eng, "monitor_last_run", None) else None,
        },
    }


class MonitorBody(BaseModel):
    enabled: bool = False
    interval_hours: int = 168


@router.put("/engagements/{engagement_id}/monitor")
async def set_monitor(
    body: MonitorBody,
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Liga ou desliga o re-scan agendado e define o intervalo. O worker reexecuta
    o último scan do engagement quando o intervalo vence."""
    eng.monitor_enabled = bool(body.enabled)
    eng.monitor_interval_hours = max(1, int(body.interval_hours or 168))
    await session.commit()
    return {"enabled": eng.monitor_enabled, "interval_hours": eng.monitor_interval_hours}
