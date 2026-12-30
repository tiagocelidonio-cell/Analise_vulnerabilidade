"""Topologia do ambiente: grafo de nós (domínios, subdomínios, IPs, serviços)
colorido por risco. Alimenta a visualização (Cytoscape) e o relatório."""
from __future__ import annotations

import ipaddress

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import require_engagement_access
from app.db import get_session
from app.models import Engagement, Finding

router = APIRouter(tags=["topology"])

_MAX_IMG = 6 * 1024 * 1024  # ~6 MB de data URI


class TopologyImage(BaseModel):
    image: str | None = None  # data URI PNG; None/"" limpa


@router.put("/engagements/{engagement_id}/topology-image")
async def save_topology_image(
    body: TopologyImage,
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Salva (ou limpa) a imagem da topologia capturada no painel, para embutir
    no relatório. Aceita apenas data URI PNG."""
    img = (body.image or "").strip()
    if img:
        if not img.startswith("data:image/png;base64,"):
            raise HTTPException(400, "Imagem deve ser um data URI PNG.")
        if len(img) > _MAX_IMG:
            raise HTTPException(413, "Imagem muito grande (máx. ~6 MB).")
        eng.topology_png = img
    else:
        eng.topology_png = None
    await session.commit()
    return {"saved": bool(img), "bytes": len(img)}

_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_MAX_NODES = 600


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


from app.enrichment.exposure import impact_dims as _impact_dims  # noqa: E402

_CAT_NOTE = {
    "pagina_login": "Página/painel de autenticação exposto — alvo para ataque de credenciais.",
    "arquivo_sensivel": "Arquivo sensível acessível ao público — pode vazar dados, segredos ou código-fonte.",
    "endpoint_api": "Endpoint de API exposto — avaliar autenticação/autorização (BOLA/IDOR).",
    "diretorio_listado": "Listagem de diretório habilitada — arquivos expostos ao público.",
    "protegido": "Recurso existe, porém protegido (exige autenticação).",
}
_VULN_NOTE = {
    "sqli": "Injeção de SQL — permite ler/alterar o banco de dados. Corrigir com consultas parametrizadas.",
    "xss": "Cross-Site Scripting — execução de script no navegador da vítima. Escapar/sanitizar saídas.",
    "idor": "IDOR — acesso a objetos de outros usuários trocando o identificador. Validar autorização por objeto.",
    "broken_auth": "Autorização quebrada — endpoint acessível sem autenticação. Exigir sessão/token.",
    "weak_credentials": "Credencial fraca/padrão aceita — acesso não autorizado. Trocar senha, exigir senha forte + MFA.",
    "open_redirect": "Redirecionamento aberto — uso em phishing. Validar destinos permitidos.",
    "ssrf": "SSRF — o servidor faz requisições a destinos controlados pelo atacante. Restringir saídas.",
    "lfi": "Inclusão de arquivo local — leitura de arquivos do servidor. Validar caminhos.",
}


def _item_comment(f, d: dict) -> str:
    """Comentário curto (1 linha) sobre o achado — o QUE é e por que importa.

    Prioriza a explicação específica (categoria/vulnerabilidade/serviço); o motivo
    genérico de exposição (alcançabilidade) é só o último recurso, pois sozinho
    não diz nada sobre o achado."""
    cat = d.get("category")
    if cat in _CAT_NOTE:
        return _CAT_NOTE[cat]
    if d.get("vuln"):
        vt = _VULN_NOTE.get(str(d["vuln"]).lower())
        return vt or f"Vulnerabilidade de {str(d['vuln']).upper()} — validar e corrigir."
    title = (f.title or "").lower()
    if f.port and "aberta" in title:
        return (f"Serviço {f.service or 'desconhecido'} exposto na porta {f.port} "
                "— restringir acesso e manter atualizado.")
    if d.get("cve_rule"):
        return "CVE atribuído por regra (versão não detectada) — confirmar a versão real."
    exp = d.get("exposure") or {}
    return str(exp.get("reason") or "")[:220]


@router.get("/engagements/{engagement_id}/topology")
async def topology(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    findings = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == eng.id)))

    nodes: dict[str, dict] = {}
    edges: set[tuple] = set()
    # "Serviços" que são ARTEFATOS de coletor/exploração, não protocolos de rede:
    # não devem virar o rótulo do nó de porta (ex.: screenshot é a captura de tela;
    # tech é o fingerprint de tecnologias; diag é diagnóstico). Prefira sempre um
    # protocolo real (http/https/tls/dns/ot + o que o nmap descobrir: redis, ssh…).
    non_protocol = {
        "screenshot", "vuln", "subdomain", "tech", "diag", "osint", "leaks",
        "host", "protection", "exploit", "content", "ai_exploit",
    }
    proto_labeled: set[str] = set()

    def node(nid: str, ntype: str, sev: str | None = None):
        if not nid:
            return None
        n = nodes.get(nid)
        if n is None:
            if len(nodes) >= _MAX_NODES:
                return None
            n = {"id": nid, "label": nid, "type": ntype, "risk": "info", "findings": 0}
            nodes[nid] = n
        if sev and _RANK.get(sev, 1) > _RANK.get(n["risk"], 1):
            n["risk"] = sev
        return n

    # Escopo entra como nó base.
    for s in eng.scope or []:
        node(s, "ip" if _is_ip(s) else "domain")

    def add_item(n, f, sev, d):
        if n is None:
            return
        items = n.setdefault("items", [])
        if len(items) < 60:
            items.append({
                "title": f.title, "severity": sev,
                "cve_ids": (f.cve_ids or [])[:8], "cvss": f.cvss,
                "port": f.port, "service": f.service,
                "exposure": (d.get("exposure") or {}).get("level_pt"),
                "comment": _item_comment(f, d)})
        techs = n.setdefault("techs", [])
        for t in d.get("technologies", []) or []:
            if t not in techs and len(techs) < 40:
                techs.append(t)

    for f in findings:
        d = f.data or {}
        sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        tgt = f.target or ""
        ttype = "ip" if _is_ip(tgt) else ("subdomain" if (d.get("parent")) else "host")
        n = node(tgt, ttype, sev)
        if n:
            n["findings"] += 1
            add_item(n, f, sev, d)

        # Camadas de proteção identificadas (DNS/WAF/e-mail) viram nós próprios,
        # ligados ao ativo, destacados como defesa (mérito da equipe).
        if d.get("kind") == "protection" and d.get("layers"):
            for k, v in (d["layers"] or {}).items():
                pid = f"🛡 {k}: {v}"[:70]
                pn = node(pid, "protection")
                if pn is not None:
                    pn["label"] = f"{k}: {v}"
                    pn["protection"] = True
                    pn["comment"] = (f"Camada de proteção ({k}: {v}) — mérito da "
                                     "equipe de segurança; ajuda a direcionar o teste.")
                    edges.add((tgt, pid))

        parent = (d.get("parent") or "").lower()
        if parent:
            node(parent, "domain")
            edges.add((parent, tgt))
        for ip in d.get("ips", []) or []:
            node(ip, "ip")
            edges.add((tgt, ip))
        if f.port:
            sid = f"{tgt}:{f.port}"
            sn = node(sid, "service", sev)
            if sn:
                svc = (f.service or "").strip()
                if svc and svc.lower() not in non_protocol:
                    sn["label"] = f"{f.port}/{svc}"      # protocolo real vence
                    proto_labeled.add(sid)
                elif sid not in proto_labeled:
                    sn["label"] = f"{f.port}/tcp"         # neutro até achar protocolo
                sn["findings"] = sn.get("findings", 0) + 1
                add_item(sn, f, sev, d)
                edges.add((tgt, sid))

    # AEV — CADEIA DE ATAQUE: para cada achado CONFIRMADO/EXPOSTO, o caminho
    # ativo → serviço → vulnerabilidade → impacto. Marca os nós de ENTRADA.
    attack_paths = []
    _sr = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in findings:
        d = f.data or {}
        exp = d.get("exposure") or {}
        lvl = exp.get("level")
        if lvl not in ("confirmado", "exposto"):
            continue
        tgt = f.target or ""
        sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        service = (f"{f.port}/{f.service or 'tcp'}" if f.port else (f.service or "web"))
        attack_paths.append({
            "asset": tgt, "service": service, "finding": f.title,
            "level": exp.get("level_pt") or lvl.upper(), "level_raw": lvl,
            "severity": sev, "impact": _impact_dims(d)})
        for nid in (tgt, (f"{tgt}:{f.port}" if f.port else None)):
            if nid and nid in nodes:
                nn = nodes[nid]
                if lvl == "confirmado" or nn.get("entry_level") != "confirmado":
                    nn["entry"] = True
                    nn["entry_level"] = lvl
    attack_paths.sort(key=lambda p: (0 if p["level_raw"] == "confirmado" else 1,
                                     _sr.get(p["severity"], 5)))

    node_ids = set(nodes.keys())
    # s != t: descarta laço (origem = destino), que polui o grafo com uma "volta".
    edge_list = [{"source": s, "target": t} for (s, t) in edges
                 if s != t and s in node_ids and t in node_ids]
    return {"nodes": list(nodes.values()), "edges": edge_list,
            "attack_paths": attack_paths}
