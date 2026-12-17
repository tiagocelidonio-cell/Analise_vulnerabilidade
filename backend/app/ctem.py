"""CTEM contínuo: tendência de exposição no tempo e 'o que mudou'.

Ao fim de cada scan grava-se uma foto da exposição do engagement. A série dessas
fotos vira a tendência, e a diferença entre as duas últimas responde o que mudou
desde o último ciclo. É o que transforma o projeto pontual em serviço contínuo.
"""
from __future__ import annotations

_LEVELS = ["confirmado", "exposto", "mitigado", "inferido", "informativo"]
_SEVS = ["critical", "high", "medium", "low", "info"]


def compute_counts(findings: list) -> dict:
    """Conta os achados por nível de exposição e por severidade."""
    lv = {k: 0 for k in _LEVELS}
    sv = {k: 0 for k in _SEVS}
    confirmed = 0
    for f in findings:
        d = f.data or {}
        lvl = (d.get("exposure") or {}).get("level")
        if lvl in lv:
            lv[lvl] += 1
        s = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        if s in sv:
            sv[s] += 1
        if d.get("validated"):
            confirmed += 1
    return {"exposure": lv, "severity": sv, "total": len(findings), "confirmado": confirmed}


async def record_snapshot(engagement_id: str) -> None:
    """Grava uma foto da exposição atual do engagement. Transação própria."""
    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import ExposureSnapshot, Finding
    try:
        async with SessionLocal() as session:
            findings = list(await session.scalars(
                select(Finding).where(Finding.engagement_id == engagement_id)))
            counts = compute_counts(findings)
            session.add(ExposureSnapshot(engagement_id=engagement_id, counts=counts))
            await session.commit()
    except Exception:  # noqa: BLE001  nunca derruba o scan por causa do snapshot
        pass


def diff_counts(prev: dict | None, cur: dict) -> dict:
    """O que mudou entre duas fotos. Positivo = aumentou."""
    if not prev:
        return {"first": True}
    pe, ce = prev.get("exposure", {}), cur.get("exposure", {})
    ps, cs = prev.get("severity", {}), cur.get("severity", {})
    por_nivel = {k: ce.get(k, 0) - pe.get(k, 0) for k in _LEVELS}
    return {
        "first": False,
        "total": cur.get("total", 0) - prev.get("total", 0),
        "confirmado": cur.get("confirmado", 0) - prev.get("confirmado", 0),
        "criticos": cs.get("critical", 0) - ps.get("critical", 0),
        "altos": cs.get("high", 0) - ps.get("high", 0),
        "por_nivel": por_nivel,
        "expostos_criticos": (ce.get("confirmado", 0) + ce.get("exposto", 0))
                             - (pe.get("confirmado", 0) + pe.get("exposto", 0)),
    }
