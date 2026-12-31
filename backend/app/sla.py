"""Política de SLA por severidade e cálculo de prazo/estado.

SLA = quantos dias há para corrigir um achado, conforme a severidade. O prazo
(due) nasce de created_at + SLA(severidade). O estado do prazo só vale para
achados em aberto (open/confirmed/in_progress); corrigido/aceito/falso-positivo
saem do SLA. Fecha o fluxo de decisão da Gartner junto com o aceite de risco
com data de revisão (accepted_until).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

# Dias para corrigir por severidade (padrão de mercado; info sem prazo).
DEFAULT_SLA: dict[str, int] = {
    "critical": 7, "high": 15, "medium": 30, "low": 60, "info": 0,
}
OPEN_STATES = ("open", "confirmed", "in_progress")
SOON_DAYS = 3  # dentro de N dias do vencimento => "vencendo"


def sla_days(policy: dict | None, severity: str) -> int:
    """Dias de SLA para a severidade, caindo no padrão quando não configurado."""
    pol = policy or {}
    v = pol.get(severity)
    if v is None:
        v = DEFAULT_SLA.get(severity, 0)
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return DEFAULT_SLA.get(severity, 0)


def normalize_policy(policy: dict | None) -> dict[str, int]:
    """Garante as 5 chaves de severidade com inteiros >= 0."""
    return {k: sla_days(policy, k) for k in DEFAULT_SLA}


def due_at(created_at: datetime | None, severity: str, policy: dict | None) -> datetime | None:
    """Prazo de correção, ou None quando a severidade não tem SLA."""
    d = sla_days(policy, severity)
    if not created_at or d <= 0:
        return None
    return created_at + timedelta(days=d)


def due_for(finding, policy: dict | None) -> datetime | None:
    """Prazo de correção de um Finding, pela MESMA regra em todo lugar.

    REQ-01: quando o achado foi reaberto, o prazo conta da REABERTURA
    (reopened_at); senão, da criação (created_at). Usado por risk.py (painel do
    cliente) e overview.py (visão geral), para os dois nunca divergirem.
    """
    # O prazo conta do evento mais RECENTE: reabertura (REQ-01) ou subida de
    # severidade (REQ-36), senão da criação. Assim o achado nunca "nasce vencido".
    candidates = [getattr(finding, "reopened_at", None),
                  getattr(finding, "severity_raised_at", None),
                  getattr(finding, "created_at", None)]
    base = max((d for d in candidates if d is not None), default=None)
    sev = getattr(finding, "severity", None)
    sev = sev.value if hasattr(sev, "value") else sev
    return due_at(base, sev, policy)


def sla_state(due: datetime | None, status: str, now: datetime | None = None) -> str:
    """ok | soon | overdue | none. Só conta para achados em aberto."""
    if status not in OPEN_STATES or due is None:
        return "none"
    now = now or datetime.now(timezone.utc)
    if now > due:
        return "overdue"
    if (due - now).days <= SOON_DAYS:
        return "soon"
    return "ok"


def acceptance_expired(accepted_until: datetime | None, status: str,
                       now: datetime | None = None) -> bool:
    """Aceite de risco que já passou da data de revisão (precisa reavaliar)."""
    if status != "accepted" or accepted_until is None:
        return False
    return (now or datetime.now(timezone.utc)) > accepted_until


ACCEPT_SOON_DAYS = 7  # REQ-06: o painel avisa este tanto de dias antes


def acceptance_expiring_soon(accepted_until: datetime | None, status: str,
                             now: datetime | None = None,
                             days: int = ACCEPT_SOON_DAYS) -> bool:
    """Aceite de risco que VENCE em ate `days` dias (ainda nao venceu). REQ-06:
    o painel avisa antes do vencimento para o aceite ser reavaliado a tempo."""
    if status != "accepted" or accepted_until is None:
        return False
    now = now or datetime.now(timezone.utc)
    if now > accepted_until:
        return False  # ja venceu -> e acceptance_expired, nao "em breve"
    # Comparar o timedelta inteiro (nao .days, que trunca: 7,5 dias daria <= 7).
    return (accepted_until - now) <= timedelta(days=days)


def _last_reopen_reason(finding) -> str | None:
    """Motivo da ÚLTIMA reabertura (de finding.data['reopen_history'])."""
    data = getattr(finding, "data", None) or {}
    hist = data.get("reopen_history") or []
    return hist[-1].get("reason") if hist else None


def counts_as_acceptance_review(finding, now: datetime | None = None) -> bool:
    """REQ-06: achado que precisa de atenção por ACEITE VENCIDO. Conta tanto o
    aceite ainda vencido (status 'accepted', data passada) quanto o que o job já
    reabriu — status 'open' cuja ÚLTIMA reabertura foi por aceite_vencido —, para
    o aviso não sumir quando o job reabre em até uma hora. Ao mudar o status
    (reavaliar/corrigir/re-aceitar), sai da conta."""
    st = getattr(finding, "status", None) or "open"
    if acceptance_expired(getattr(finding, "accepted_until", None), st, now):
        return True
    return st in OPEN_STATES and _last_reopen_reason(finding) == "aceite_vencido"
