"""Severidade a partir do CVE (REQ-36).

Regra de ouro (DEF-11): um CVE casado por versão dá ao achado, NO MÍNIMO, a faixa
do CVSS — com ou sem IA, inclusive quando a chamada à IA falha. KEV é sempre
crítica. A severidade nunca nasce abaixo da faixa do CVE por esquecer o CVSS.
"""
from __future__ import annotations

SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def _rank(sev: str | None) -> int:
    try:
        return SEV_ORDER.index(sev or "info")
    except ValueError:
        return 0


def cvss_band(cvss: float | None) -> str | None:
    """Faixa de severidade do CVSS (v3): >=9 crítica, >=7 alta, >=4 média, >0 baixa."""
    if cvss is None:
        return None
    try:
        c = float(cvss)
    except (TypeError, ValueError):
        return None
    if c >= 9.0:
        return "critical"
    if c >= 7.0:
        return "high"
    if c >= 4.0:
        return "medium"
    if c > 0.0:
        return "low"
    return None


def cvss_floor_severity(cvss: float | None, in_kev: bool = False) -> str | None:
    """Piso de severidade do CVE: KEV -> crítica; senão a faixa do CVSS (ou None
    quando não há CVSS/KEV)."""
    if in_kev:
        return "critical"
    return cvss_band(cvss)


def apply_cvss_floor(severity: str, cvss: float | None,
                     in_kev: bool = False) -> tuple[str, bool]:
    """Garante no mínimo a faixa do CVE. Retorna (severidade_final, subiu_pelo_piso).

    Só SOBE; nunca abaixa uma severidade já maior. Sem CVE/KEV, mantém como está.
    """
    floor = cvss_floor_severity(cvss, in_kev)
    if floor is None:
        return severity, False
    if _rank(severity) < _rank(floor):
        return floor, True
    return severity, False
