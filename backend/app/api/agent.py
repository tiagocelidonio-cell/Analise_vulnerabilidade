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

from app.ai.orchestrator import (
    ai_plan,
    attack_chain,
    build_plan,
    narrate_chain,
    narrate_plan,
)
from app.auth import require_engagement_access
from app.db import get_session
from app.models import Engagement, Finding

router = APIRouter(tags=["agent"])


@router.get("/engagements/{engagement_id}/agent/plan")
async def agent_plan(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Plano do agente. Com chave de IA, a IA AVALIA os achados e PROPÕE as ações
    (ai_plan). Sem chave/erro, cai nas regras determinísticas (build_plan) + a
    narrativa da IA quando possível. O operador aprova cada execução."""
    findings = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == eng.id)))
    plan = await ai_plan(eng, findings)
    if plan is not None:
        return plan
    plan = build_plan(eng, findings)
    plan["engine"] = "regras"
    narrative = await narrate_plan(eng, plan)
    if narrative:
        plan["narrative"] = narrative
    return plan


@router.get("/engagements/{engagement_id}/agent/attack-chain")
async def agent_attack_chain(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Cadeia de ataque PROVADA do engagement: só as etapas confirmadas com
    evidência, em ordem de escalonamento, com narrativa da IA quando há chave.
    Somente leitura — não executa nada."""
    findings = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == eng.id)))
    chain = attack_chain(eng, findings)
    narrative = await narrate_chain(eng, chain)
    if narrative:
        chain["narrative"] = narrative
    return chain
