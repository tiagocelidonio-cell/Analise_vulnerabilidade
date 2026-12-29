"""Modelo de risco: probabilidade x impacto -> matriz 5x5.

Probabilidade (likelihood): quao provavel e a exploracao.
  deriva de KEV (exploracao ativa), EPSS (probabilidade estatistica) e
  exposicao do servico.
Impacto: quao grave se explorado.
  deriva de CVSS, severidade e sensibilidade do servico/achado.

Cada achado vira uma celula (prob, impacto) 1..5. Score = prob * impacto (1..25).
"""
from __future__ import annotations

_SEV_IMPACT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

# servicos cujo comprometimento tende a alto impacto
_SENSITIVE_SERVICES = {
    "mssql": 5, "mysql": 5, "postgres": 5, "mongodb": 5, "redis": 5,
    "rdp": 4, "ssh": 4, "smb": 4, "ftp": 3, "telnet": 4, "elasticsearch": 4,
}

RISK_LEVELS = [
    (1, 4, "baixo"),
    (5, 9, "moderado"),
    (10, 14, "elevado"),
    (15, 19, "alto"),
    (20, 25, "critico"),
]


# AEV: a probabilidade real deriva da EXPOSIÇÃO VALIDADA, não só do metadado.
# confirmado = provado aqui; exposto = alcançável sem proteção; mitigado = atrás
# de WAF/auth (explorabilidade real baixa); inferido = só por metadado.
_EXP_PROB = {"confirmado": 5, "exposto": 4, "mitigado": 2, "inferido": 2,
             "informativo": 1}


def _legacy_probability(finding: dict) -> int:
    """Estimativa antiga (quando não há nível de exposição no achado)."""
    if finding.get("in_kev"):
        return 5
    epss = finding.get("epss") or 0.0
    if epss >= 0.5:
        return 5
    if epss >= 0.1:
        return 4
    if epss > 0:
        return 3
    sev = finding.get("severity", "info")
    if sev in ("critical", "high"):
        return 3
    if sev == "medium":
        return 2
    return 1


def probability(finding: dict) -> int:
    """1..5 — probabilidade de exploração, ponderada pela VALIDAÇÃO DE EXPOSIÇÃO.

    AEV: o que foi PROVADO explorável sobe; atrás de WAF/autenticação desce,
    mesmo com CVE/KEV. KEV/EPSS entram como FILTRO que eleva — nunca como veredito.
    """
    exp = finding.get("exposure") or {}
    level = exp.get("level")

    if level == "confirmado":
        return 5

    base = _EXP_PROB.get(level)
    if base is None:
        base = _legacy_probability(finding)   # sem AEV -> comportamento antigo

    # Filtro KEV/EPSS: eleva a probabilidade (sinal de que é explorável no mundo).
    kev = bool(finding.get("in_kev"))
    epss = finding.get("epss") or 0.0
    if kev:
        base = max(base, 5)
    elif epss >= 0.5:
        base = max(base, 5)
    elif epss >= 0.1:
        base = max(base, 4)
    elif epss > 0:
        base = max(base, 3)

    # Atrás de WAF/autenticação: explorabilidade real reduzida -> teto baixo,
    # ainda que haja CVE/KEV (é o diferencial do AEV: contexto do ambiente).
    if level == "mitigado":
        base = min(base, 2)

    # Mitigado no ciclo de vida (controle compensatório aplicado): risco residual
    # reduzido, mesmo sem corrigir a falha (Gartner: mitigar != remediar).
    if (finding.get("status") or "") == "mitigated":
        base = min(base, 2)

    return max(1, min(5, base))


# Valor de negócio do ATIVO (manual) desloca o impacto. Pendente/None = neutro.
_VALUE_BUMP = {"critical": 2, "high": 1, "medium": 0, "low": -1}


def impact(finding: dict) -> int:
    """1..5 — impacto se explorado, deslocado pelo valor de negócio do ativo."""
    cvss = finding.get("cvss")
    base = 0
    if cvss is not None:
        if cvss >= 9:
            base = 5
        elif cvss >= 7:
            base = 4
        elif cvss >= 4:
            base = 3
        elif cvss > 0:
            base = 2
    sev_base = _SEV_IMPACT.get(finding.get("severity", "info"), 1)
    svc = (finding.get("service") or "").lower()
    svc_base = _SENSITIVE_SERVICES.get(svc, 0)
    imp = max(base, sev_base, svc_base, 1)
    imp += _VALUE_BUMP.get(finding.get("asset_value"), 0)   # ativo valioso sobe
    return max(1, min(5, imp))


def level_for(score: int) -> str:
    for lo, hi, name in RISK_LEVELS:
        if lo <= score <= hi:
            return name
    return "critico"


def score_finding(finding: dict) -> dict:
    p = probability(finding)
    i = impact(finding)
    s = p * i
    return {
        "id": finding.get("id"),
        "title": finding.get("title"),
        "target": finding.get("target"),
        "severity": finding.get("severity"),
        "cvss": finding.get("cvss"),
        "epss": finding.get("epss"),
        "in_kev": bool(finding.get("in_kev")),
        "status": finding.get("status"),
        "assignee": finding.get("assignee"),
        "cve_ids": finding.get("cve_ids", []),
        "probability": p,
        "impact": i,
        "score": s,
        "level": level_for(s),
        "exposure": (finding.get("exposure") or {}).get("level"),
    }


def build_matrix(findings: list[dict]) -> dict:
    """Agrega os achados numa matriz 5x5 + rankings para o dashboard."""
    scored = [score_finding(f) for f in findings]

    # matriz[prob][impacto] = contagem  (prob e impacto de 1..5)
    matrix = [[0 for _ in range(5)] for _ in range(5)]
    for s in scored:
        matrix[s["probability"] - 1][s["impact"] - 1] += 1

    by_level: dict[str, int] = {}
    for s in scored:
        by_level[s["level"]] = by_level.get(s["level"], 0) + 1

    top = sorted(scored, key=lambda x: x["score"], reverse=True)[:10]
    total = len(scored)
    avg = round(sum(s["score"] for s in scored) / total, 1) if total else 0.0

    return {
        "matrix": matrix,            # linha = probabilidade (1..5), coluna = impacto (1..5)
        "scored": scored,
        "top_risks": top,
        "by_level": by_level,
        "total": total,
        "avg_score": avg,
        "kev_count": sum(1 for f in findings if f.get("in_kev")),
    }
