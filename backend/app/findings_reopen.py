"""Rotina ÚNICA de reabertura de achado (REQ-01 regressão e REQ-06 aceite
vencido usam a mesma). Centraliza a regra para o status, as datas, o contador,
o histórico e a auditoria ficarem sempre iguais, qualquer que seja o gatilho.

Critério (REQ-01): achado CORRIGIDO que reaparece volta a 'aberto', limpa a data
de correção, conta a reabertura e entra na auditoria; o prazo passa a contar da
reabertura (reopened_at) e a data original (created_at) fica no histórico.
Falso-positivo, mitigado e aceite vigente NÃO reabrem.
"""
from __future__ import annotations

from datetime import datetime, timezone

# Só estes status reabrem quando o achado é visto de novo num scan (regressão).
# Deliberadamente NÃO inclui false_positive, mitigated nem accepted (REQ-01).
REOPEN_ON_REGRESSION = {"fixed"}


def should_reopen_on_regression(status: str | None) -> bool:
    """True se um achado com este status deve reabrir ao reaparecer num scan."""
    return (status or "open") in REOPEN_ON_REGRESSION


async def reopen_finding(session, finding, *, reason: str, when: datetime | None = None) -> str:
    """Reabre um achado, de forma idempotente quanto às regras. Devolve o status
    anterior. `reason` entra na auditoria e no histórico ('regressao',
    'aceite_vencido', ...). `when` é o instante da reabertura (default: agora)."""
    when = when or datetime.now(timezone.utc)
    prev = finding.status
    finding.status = "open"
    finding.fixed_at = None            # limpa a data de correção
    finding.reopened_at = when         # o prazo de SLA passa a contar daqui
    finding.reopen_count = (finding.reopen_count or 0) + 1
    # Histórico: a data original (created_at) permanece intacta; registramos o
    # evento de reabertura em finding.data para a trilha do achado.
    hist = list((finding.data or {}).get("reopen_history") or [])
    hist.append({"at": when.isoformat(), "from": prev, "reason": reason})
    finding.data = {**(finding.data or {}), "reopen_history": hist}
    # Auditoria (não derruba o fluxo se falhar).
    try:
        from app.api.audit import record_event
        await record_event(session, None, "finding.reopen", {
            "finding_id": finding.id,
            "from": prev,
            "reason": reason,
            "reopen_count": finding.reopen_count,
            "target": finding.target,
            "title": finding.title,
        })
    except Exception:  # noqa: BLE001
        pass
    return prev
