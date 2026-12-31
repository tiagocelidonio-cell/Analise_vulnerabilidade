"""Endpoint de risco: matriz 5x5 + rankings para o dashboard executivo."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import require_engagement_access
from app.db import get_session
from app.models import AssetValue, Engagement, Finding, PlatformConfig
from app.risk import build_matrix
from app.sla import (
    acceptance_expiring_soon,
    counts_as_acceptance_review,
    due_for,
    sla_state,
)

router = APIRouter(tags=["risk"])


@router.get("/engagements/{engagement_id}/risk")
async def engagement_risk(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    rows = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == eng.id)
    ))
    # Valor de negócio por ATIVO (manual). Pondera o impacto; pendente = neutro.
    value_map = {
        av.target: av.value
        for av in await session.scalars(
            select(AssetValue).where(AssetValue.engagement_id == eng.id))
    }
    findings = [
        {
            "id": f.id, "title": f.title, "target": f.target,
            "service": f.service, "severity": f.severity.value,
            "cvss": f.cvss, "epss": f.epss, "in_kev": f.in_kev,
            "cve_ids": f.cve_ids, "status": f.status, "assignee": f.assignee,
            "asset_value": value_map.get(f.target),
        }
        for f in rows
    ]
    data = build_matrix(findings)

    # --- Métricas de PROGRAMA (benchmark de mercado: status, dono, MTTR) ---
    _OPEN = ("open", "confirmed", "in_progress")
    status_dist: dict[str, int] = {}
    unassigned = 0
    open_count = 0
    durations: list[float] = []
    for f in rows:
        st = f.status or "open"
        status_dist[st] = status_dist.get(st, 0) + 1
        if st in _OPEN:
            open_count += 1
            if not (f.assignee or "").strip():
                unassigned += 1
        if st == "fixed" and f.fixed_at and f.created_at:
            durations.append((f.fixed_at - f.created_at).total_seconds() / 86400.0)
    data["status_dist"] = status_dist
    data["open_count"] = open_count
    data["unassigned"] = unassigned
    data["fixed_count"] = status_dist.get("fixed", 0)
    data["mttr_days"] = round(sum(durations) / len(durations), 1) if durations else None

    # --- SLA + aceite de risco com expiração (Onda C / fluxo Gartner) ---
    cfg = await session.get(PlatformConfig, "main")
    policy = getattr(cfg, "sla_days", None) if cfg else None
    sla_overdue = 0
    sla_soon = 0
    accept_expired = 0
    accept_soon = 0
    for f in rows:
        st = f.status or "open"
        # Prazo pela regra única (REQ-01: conta da reabertura quando houver).
        due = due_for(f, policy)
        state = sla_state(due, st)
        if state == "overdue":
            sla_overdue += 1
        elif state == "soon":
            sla_soon += 1
        # REQ-06: "a revisar" inclui o que o job ja reabriu por aceite vencido,
        # senao o aviso sumiria quando o job reabre em ate uma hora.
        if counts_as_acceptance_review(f):
            accept_expired += 1
        elif acceptance_expiring_soon(f.accepted_until, st):
            accept_soon += 1  # REQ-06: aviso 7 dias antes do vencimento
    data["sla_overdue"] = sla_overdue
    data["sla_soon"] = sla_soon
    data["accept_expired"] = accept_expired
    data["accept_soon"] = accept_soon

    # Prazo de SLA por ITEM da fila (top_risks), pela MESMA regra (sla.py) —
    # o painel só formata; a decisão de prazo/estado continua no backend.
    by_id = {f.id: f for f in rows}
    for r in data.get("top_risks", []):
        f = by_id.get(r.get("id"))
        if f is None:
            r["due"] = None
            r["sla_state"] = None
            continue
        # Prazo pela regra única (conta da reabertura quando houver).
        due = due_for(f, policy)
        # due COMPLETO (com hora) para o painel contar os dias igual à aba
        # Remediação (que usa data+hora); cortar com .date() desalinhava.
        r["due"] = due.isoformat() if due else None
        r["sla_state"] = sla_state(due, f.status or "open")

    data["engagement"] = {
        "id": eng.id, "name": eng.name, "client_name": eng.client_name,
        "business_value": getattr(eng, "business_value", "medium"),
    }
    return data
