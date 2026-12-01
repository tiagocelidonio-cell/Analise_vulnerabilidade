"""AEV — Validação de Exposição (Adversarial Exposure Validation).

A ideia (tendência nº1 do mercado): CVSS/EPSS/KEV são FILTROS, não veredito. O que
prioriza é se a falha está **realmente exposta/explorável NESTE ambiente**. Aqui
classificamos cada achado num NÍVEL de exposição, do mais ao menos acionável:

- confirmado : exploração provada (prova não-destrutiva) — máxima prioridade.
- exposto    : alcançável e SEM proteção na frente (serviço responde, sem WAF/auth).
- mitigado   : atrás de WAF/CDN ou exige autenticação — risco reduzido.
- inferido   : detectado por metadado (CVE por versão/regra), NÃO validado.
- informativo: observação sem exposição direta.

KEV (exploração ativa conhecida) eleva a atenção de um item "exposto".
`rank` menor = maior prioridade. `validated` = foi provado ativamente.
"""
from __future__ import annotations

_LEVEL_PT = {
    "confirmado": "CONFIRMADO",
    "exposto": "EXPOSTO",
    "mitigado": "MITIGADO",
    "inferido": "INFERIDO",
    "informativo": "INFORMATIVO",
}
_LEVEL_COLOR = {
    "confirmado": "#7f1d1d",   # provado -> crítico visual
    "exposto": "#b91c1c",
    "mitigado": "#a16207",
    "inferido": "#475569",
    "informativo": "#334155",
}


def impact_dims(data: dict | None) -> list[str]:
    """Dimensões de impacto (C/I/D + Privacidade) pelo tipo de achado — usado na
    cadeia de ataque (o que um atacante compromete)."""
    d = data or {}
    v = d.get("vuln")
    cat = d.get("category")
    if v == "sqli":
        return ["Confidencialidade", "Integridade"]
    if v == "xss":
        return ["Confidencialidade"]
    if v == "weak_credentials":
        return ["Confidencialidade", "Integridade"]
    if v in ("idor", "broken_auth"):
        return ["Confidencialidade", "Privacidade"]
    if cat in ("arquivo_sensivel", "diretorio_listado"):
        return ["Confidencialidade"]
    return ["Confidencialidade"]


def compute_exposure(data: dict | None, cve_ids=None, in_kev: bool = False,
                     host_protected: bool = False) -> dict:
    """Classifica a exposição de UM achado a partir de sinais que já temos.

    data pode conter: validated (exploração), status (HTTP), port_open (serviço),
    cve_rule (CVE por regra/sem versão), category/kind/source (tipo de achado).
    host_protected: há WAF/CDN no host (contexto cruzado, calculado à parte)."""
    d = data or {}
    cve_ids = cve_ids or d.get("cve_ids") or []
    validated = bool(d.get("validated"))
    status = d.get("status")
    status = status if isinstance(status, int) else None
    port_open = bool(d.get("port_open"))
    cve_rule = bool(d.get("cve_rule"))

    protected = bool(host_protected) or status in (401, 403)
    reachable = port_open or (status is not None and 200 <= status < 400)

    def _mk(level, reason, rank, reach):
        return {"level": level, "level_pt": _LEVEL_PT[level],
                "color": _LEVEL_COLOR[level], "validated": level == "confirmado",
                "reachable": reach, "reason": reason, "rank": rank}

    if validated:
        return _mk("confirmado",
                   "Exploração confirmada com prova não-destrutiva neste ambiente.",
                   0, True)
    if protected:
        why = ("atrás de WAF/CDN" if host_protected else
               f"exige autenticação (HTTP {status})" if status in (401, 403) else
               "protegido")
        return _mk("mitigado",
                   f"Recurso {why} — explorabilidade reduzida (ainda assim, válido observar).",
                   3, reachable)
    if reachable:
        if in_kev:
            return _mk("exposto",
                       "Alcançável sem proteção na frente E com exploração ativa conhecida (KEV).",
                       1, True)
        return _mk("exposto",
                   "Serviço/recurso alcançável diretamente, sem proteção na frente.",
                   2, True)
    if cve_ids:
        return _mk("inferido",
                   ("CVE associado por regra (versão não confirmada); não validado ativamente."
                    if cve_rule else
                    "CVE detectado por versão; não validado ativamente neste ambiente."),
                   4, False)
    return _mk("informativo", "Observação/cobertura — sem exposição direta.", 5, reachable)
