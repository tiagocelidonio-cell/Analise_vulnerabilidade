"""Agente ORQUESTRADOR (operador-no-loop).

Expõe o PLANO do agente: lê o estado do engagement (achados) e devolve as ações
recomendadas e priorizadas, cada uma mapeada para capacidades que já existem.
O agente NÃO executa nada — quem executa é o operador, aprovando a ação (que
então vira um scan normal pelo endpoint de scans). Ações de exploração vêm
marcadas `gated` e o painel só as libera com autorização de exploração.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.orchestrator import build_plan, narrate_plan
from app.auth import require_engagement_access
from app.db import get_session
from app.models import Engagement, Finding

router = APIRouter(tags=["agent"])


@router.get("/engagements/{engagement_id}/agent/plan")
async def agent_plan(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Plano do agente: próximas ações recomendadas (determinístico) + narrativa
    estratégica da IA quando houver chave. O operador aprova cada ação."""
    findings = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == eng.id)))
    plan = build_plan(eng, findings)
    narrative = await narrate_plan(eng, plan)
    if narrative:
        plan["narrative"] = narrative
    return plan
