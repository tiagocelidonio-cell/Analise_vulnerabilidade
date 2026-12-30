"""Causa-raiz (etapa Improve do ciclo Gartner: "eliminar a causa subjacente").

Agrupa os achados pela MESMA origem -> corrigir uma vez resolve varios. Chave:
CVE primario quando houver (aplicar o patch limpa todos os hosts), senao a
categoria do achado (ex.: header ausente, TLS invalido, porta exposta).
"""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.benchmark import categorize
from app.db import get_session
from app.models import CveRemediation, Engagement, Finding
from app.auth import require_engagement_access
from app.sla import OPEN_STATES

router = APIRouter(tags=["rootcause"])

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

# Remediacao generica por categoria (quando nao ha CVE com solucao na base).
_CAT_HINT = {
    "Cabeçalhos de segurança": "Configurar os cabeçalhos de segurança no servidor/proxy (uma vez por host).",
    "Security header": "Configurar os cabeçalhos de segurança no servidor/proxy (uma vez por host).",
    "Certificado TLS": "Renovar/instalar um certificado válido e desabilitar protocolos TLS antigos.",
    "Directory listing": "Desligar a listagem de diretórios na configuração do servidor web.",
    "Arquivo/segredo": "Remover o arquivo do acesso público e rotacionar qualquer segredo exposto.",
    "SQL injection": "Usar consultas parametrizadas e validar a entrada na aplicação.",
    "Cross-site scripting": "Escapar a saída e aplicar uma política de CSP.",
    "Open redirect": "Validar/allowlist dos destinos de redirecionamento.",
    "Path traversal": "Normalizar e validar caminhos; negar acesso fora do diretório raiz.",
    "Serviço vulnerável": "Atualizar o serviço para uma versão sem a vulnerabilidade.",
    "Serviço/porta exposto": "Restringir a exposição (firewall/VPN) e desabilitar o serviço se não for necessário.",
    "Zone transfer": "Restringir a transferência de zona (AXFR) aos secundários autorizados.",
    "Subdomínio exposto": "Revisar e desativar/segurar os subdomínios não necessários.",
}


def _cat_hint(label: str) -> str:
    for k, v in _CAT_HINT.items():
        if label.startswith(k):
            return v
    return "Tratar a origem comum destes achados na configuração/base afetada."


@router.get("/engagements/{engagement_id}/root-causes")
async def root_causes(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    rows = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == eng.id)))

    groups: dict[tuple, dict] = {}
    for f in rows:
        cves = f.cve_ids or []
        hdr_comp = None
        if cves:
            key = ("cve", cves[0])
            label = cves[0]
            kind = "cve"
        else:
            cat = categorize(f.title, f.service, cves)
            # Todos os "Security header ausente (X)" têm a MESMA remediação (configurar
            # os cabeçalhos no servidor, uma vez por host). Consolida numa única causa-raiz
            # e lista os headers como componentes — reforça "corrigir uma vez resolve vários".
            hdr_m = re.match(r"Security header ausente \(([^)]+)\)", cat)
            if hdr_m:
                hdr_comp = hdr_m.group(1).upper()
                cat = "Cabeçalhos de segurança ausentes"
            key = ("cat", cat)
            label = cat
            kind = "cat"
        g = groups.setdefault(key, {
            "key": f"{key[0]}:{key[1]}", "label": label, "kind": kind,
            "findings": 0, "open": 0, "targets": set(), "worst_rank": 0,
            "sev_mix": {}, "cve": cves[0] if cves else None, "components": set()})
        if hdr_comp:
            g["components"].add(hdr_comp)
        g["findings"] += 1
        if (f.status or "open") in OPEN_STATES:
            g["open"] += 1
        if (f.target or "").strip():
            g["targets"].add(f.target.strip())
        sev = f.severity.value
        g["sev_mix"][sev] = g["sev_mix"].get(sev, 0) + 1
        g["worst_rank"] = max(g["worst_rank"], _SEV_RANK.get(sev, 1))

    # Dica de remediacao: solucao da base local para os CVEs; generica p/ categorias.
    cve_ids = [g["cve"] for g in groups.values() if g["cve"]]
    sol: dict[str, str] = {}
    if cve_ids:
        for r in await session.scalars(
                select(CveRemediation).where(CveRemediation.cve_id.in_(cve_ids))):
            if r.solution:
                sol[r.cve_id] = r.solution

    _rank_name = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
    out = []
    for g in groups.values():
        worst = _rank_name.get(g["worst_rank"], "info")
        if g["kind"] == "cve":
            hint = sol.get(g["cve"]) or "Aplicar o patch/atualização do componente afetado — resolve todos os hosts."
        else:
            hint = _cat_hint(g["label"])
        comps = sorted(g["components"])
        label = f"{g['label']} ({', '.join(comps)})" if comps else g["label"]
        out.append({
            "key": g["key"], "label": label, "kind": g["kind"],
            "findings": g["findings"], "open": g["open"],
            "assets": len(g["targets"]),
            "targets": sorted(g["targets"])[:40],
            "components": comps,
            "worst_severity": worst, "sev_mix": g["sev_mix"], "hint": hint,
        })
    # Prioriza o que mais rende: muitos abertos, muitos ativos, pior severidade.
    out.sort(key=lambda x: (x["open"], x["assets"], _SEV_RANK.get(x["worst_severity"], 1),
                            x["findings"]), reverse=True)
    return {"total_findings": len(rows), "total_groups": len(out), "groups": out}
