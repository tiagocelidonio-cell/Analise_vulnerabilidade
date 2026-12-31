"""CTEM contínuo: tendência de exposição, 'o que mudou' e re-scan agendado."""
from __future__ import annotations


from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import require_engagement_access
from app.collectors import (
    MONITOR_ALLOWED_COLLECTORS,
    MONITOR_FORBIDDEN_COLLECTORS,
    STAGE_LABELS,
    sanitize_monitor_collectors,
)
from app.ctem import diff_counts
from app.db import get_session
from app.models import Engagement, ExposureSnapshot

router = APIRouter(tags=["ctem"])


def _monitor_options() -> list[dict]:
    """Conteúdo que o monitoramento pode rodar (REQ-05), com rótulo funcional —
    a UI nunca vê o nome do binário. Exploração/senha/validação ficam de fora."""
    return [{"id": c, "label": STAGE_LABELS.get(c, c)}
            for c in sorted(MONITOR_ALLOWED_COLLECTORS)]


def _monitor_dict(eng: Engagement) -> dict:
    cols = list(getattr(eng, "monitor_collectors", None) or [])
    # "Sem valor inicial" (REQ-05): a frequência é NULA até ser escolhida (a
    # coluna não tem mais default 168). Num monitoramento pausado na atualização
    # (autopaused, sem conteúdo), o valor guardado é só REFERÊNCIA da frequência
    # anterior — o painel mostra, mas religar exige escolher conteúdo de novo.
    return {
        "enabled": bool(getattr(eng, "monitor_enabled", False)),
        "interval_hours": eng.monitor_interval_hours,
        "prev_interval_hours": getattr(eng, "monitor_prev_interval_hours", None),
        "collectors": cols,
        "autopaused": bool(getattr(eng, "monitor_autopaused", False)),
        # REQ-46: pausa automática por escopo acima do teto (retoma sozinha).
        "scope_paused": bool(getattr(eng, "monitor_scope_paused", False)),
        "scope_reason": getattr(eng, "monitor_scope_reason", None),
        "options": _monitor_options(),
        "last_run": eng.monitor_last_run.isoformat() if getattr(eng, "monitor_last_run", None) else None,
    }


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
        "monitor": _monitor_dict(eng),
    }


class MonitorBody(BaseModel):
    enabled: bool = False
    interval_hours: int | None = None
    collectors: list[str] | None = None


@router.put("/engagements/{engagement_id}/monitor")
async def set_monitor(
    body: MonitorBody,
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Liga/desliga e configura o monitoramento contínuo (REQ-05).

    Para LIGAR exige conteúdo E frequência escolhidos — não há valor inicial. O
    conteúdo nunca inclui exploração, teste de senhas ou validação (intrusiva ou
    não): se vier algum, a requisição é recusada. Desligar só pausa e preserva a
    configuração."""
    # 1) Persiste o CONTEÚDO escolhido (mesmo com o monitoramento desligado — o
    #    fluxo é escolher conteúdo e frequência e só então ligar). Rejeita, sem
    #    silenciar, qualquer coletor de exploração/senha/validação.
    if body.collectors is not None:
        forbidden = sorted({c for c in body.collectors if c in MONITOR_FORBIDDEN_COLLECTORS})
        if forbidden:
            raise HTTPException(
                status_code=400,
                detail=("Conteúdo não permitido no monitoramento: " + ", ".join(forbidden)
                        + ". Exploração, teste de senhas e validação nunca entram."))
        eng.monitor_collectors = sanitize_monitor_collectors(body.collectors)

    # 2) Persiste a FREQUÊNCIA se veio (e for válida).
    if body.interval_hours is not None:
        if int(body.interval_hours) < 1:
            raise HTTPException(status_code=400, detail="Frequência inválida.")
        eng.monitor_interval_hours = int(body.interval_hours)

    # O aviso de "pausado na atualização" só sai quando o cliente RECONFIGURA de
    # fato: escolheu conteúdo E frequência (pronto para ligar), ou ligou.
    # Escolher só o conteúdo NÃO tira o aviso (senão ele sumiria cedo demais).
    if eng.monitor_collectors and eng.monitor_interval_hours:
        eng.monitor_autopaused = False

    # 3) LIGAR exige conteúdo E frequência JÁ GUARDADOS (enviados agora ou antes)
    #    — sem valor inicial, nada liga por default.
    if body.enabled:
        freq = eng.monitor_interval_hours
        if not eng.monitor_collectors or freq is None or int(freq) < 1:
            raise HTTPException(
                status_code=400,
                detail="Para ligar o monitoramento, escolha o conteúdo e a frequência.")
        eng.monitor_enabled = True
        eng.monitor_autopaused = False
    else:
        eng.monitor_enabled = False

    await session.commit()
    return _monitor_dict(eng)
