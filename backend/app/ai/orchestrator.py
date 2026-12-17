"""Agente ORQUESTRADOR (operador-no-loop).

A IA PLANEJA o próximo passo do engagement a partir dos fatos já provados; o
OPERADOR aprova cada ação antes de executar. Nada roda sozinho, nada fora do
escopo, nada destrutivo.

O planejador é DETERMINÍSTICO (regras sobre o estado atual) — confiável e seguro.
A IA (Claude), quando há chave, escreve a NARRATIVA estratégica por cima do mesmo
plano (sem inventar ações). Cada ação aponta para capacidades que já existem
(coletores), com alvos e justificativa; ações de exploração ficam marcadas como
`gated` (exigem autorização de exploração no engagement).
"""
from __future__ import annotations

import ipaddress

_WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000, 9000, 8081, 8888, 5000}


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address((v or "").split("/")[0])
        return True
    except ValueError:
        return False


def _host(t: str) -> str:
    return (t or "").split("://")[-1].split("/")[0].split(":")[0].strip().lower()


def _path(u: str) -> str:
    """Caminho da URL (para listar as páginas de login de forma legível)."""
    rest = (u or "").split("://")[-1]
    i = rest.find("/")
    return rest[i:] if i >= 0 else "/"


# AGENTES ESPECIALISTAS: cada um tem um objetivo e um critério de parada. O
# orquestrador divide o trabalho entre eles e o operador aprova cada passo.
_AGENTS = [
    {"id": "recon", "nome": "Reconhecimento", "kind": "recon",
     "objetivo": "Mapear a superfície exposta: ativos, portas, rede e proteções.",
     "parada": "A superfície está mapeada e os serviços web identificados."},
    {"id": "web", "nome": "Varredura Web", "kind": "web",
     "objetivo": "Mapear conteúdo, tecnologias e vulnerabilidades dos serviços web.",
     "parada": "O conteúdo web e as vulnerabilidades foram varridos."},
    {"id": "credenciais", "nome": "Credenciais", "kind": "exploit",
     "objetivo": "Testar credenciais fracas e padrão nas superfícies de login.",
     "parada": "Cada superfície de login foi testada."},
    {"id": "api", "nome": "API", "kind": "exploit",
     "objetivo": "Avaliar os controles de autorização das APIs expostas.",
     "parada": "As APIs expostas foram avaliadas."},
    {"id": "exploracao", "nome": "Exploração Web", "kind": "exploit",
     "objetivo": "Confirmar XSS e SQL injection nos pontos de injeção.",
     "parada": "Os pontos de injeção foram testados."},
    {"id": "validacao", "nome": "Validação", "kind": "validate",
     "objetivo": "Confirmar ou descartar os achados expostos ainda sem prova.",
     "parada": "Os achados inferidos foram validados."},
]
# Qual agente é dono de cada ação do plano.
_ACTION_AGENT = {
    "subenum": "recon", "netrecon": "recon", "ports": "recon",
    "web": "web", "shot": "web",
    "creds": "credenciais", "api": "api", "webexp": "exploracao",
    "validate": "validacao",
}


def build_plan(eng, findings: list) -> dict:
    """Retorna {summary, actions:[...], authorized_exploitation}. Cada ação:
    {id, capability, collectors, profile, kind, targets, reason, priority, gated}.
    priority: 1 (faça primeiro) .. 5."""
    scope = list(eng.scope or [])
    allow_expl = bool(getattr(eng, "allow_exploitation", False)
                      or getattr(eng, "allow_intrusive", False))

    domains = [s for s in scope if not _is_ip(s) and "." in s]
    host_targets = [s for s in scope if s]

    data = [(f, f.data or {}) for f in findings]

    def any_where(pred):
        return any(pred(f, d) for f, d in data)

    has_ports = any_where(lambda f, d: f.port and "aberta" in (f.title or "").lower())
    has_subdomain = any_where(lambda f, d: f.service == "subdomain")
    has_protection = any_where(lambda f, d: d.get("kind") in ("protection", "protection_absent"))
    has_web_content = any_where(lambda f, d: d.get("source") in ("web_content", "content_discovery") or d.get("path"))
    has_tech = any_where(lambda f, d: d.get("technologies"))
    has_screenshot = any_where(lambda f, d: f.service == "screenshot")

    web_hosts = sorted({f.target for f, d in data
                        if (f.service in ("http", "https") or (f.port in _WEB_PORTS))
                        and f.target})
    # Páginas de login: hosts (alvo do scan) + URLs específicas (para testar cada uma).
    login_hosts = sorted({f.target for f, d in data
                          if d.get("category") == "pagina_login" and f.target})
    login_urls = sorted({d.get("url") for f, d in data
                         if d.get("category") == "pagina_login" and d.get("url")})
    api_hosts = sorted({f.target for f, d in data
                        if (d.get("kind") == "api_surface" or d.get("category") == "endpoint_api")
                        and f.target})
    confirmed = [f for f, d in data if d.get("validated")]
    inferred = [f for f, d in data
                if (d.get("exposure") or {}).get("level") in ("inferido", "exposto")
                and not d.get("validated")]

    actions = []

    def add(aid, cap, collectors, kind, targets, reason, priority, gated=False,
            profile="full", params=None):
        if not targets:
            return
        actions.append({
            "id": aid, "capability": cap, "collectors": collectors, "kind": kind,
            "targets": sorted(set(targets)), "reason": reason, "priority": priority,
            "gated": gated, "profile": profile, "params": params or {}})

    # ---- RECONHECIMENTO (base) ----
    if domains and not has_subdomain:
        add("subenum", "Enumeração de Ativos", ["subdomain_enum"], "recon",
            domains, "Há domínio no escopo e nenhum subdomínio mapeado. "
            "Descobrir a superfície antes de aprofundar.", 1)
    if domains and not has_protection:
        add("netrecon", "Rede e Proteções", ["net_recon"], "recon",
            domains, "Mapear DNS, hospedagem e as camadas de proteção como WAF, "
            "gateway de e-mail e DMARC. Orienta todo o resto do teste.", 1)
    if host_targets and not has_ports:
        add("ports", "Descoberta de Portas", ["port_scan"], "recon",
            host_targets, "Nenhuma porta ou serviço descoberto ainda. É a base para "
            "achar vulnerabilidades pela versão.", 1)

    # ---- WEB ----
    web_for_scan = web_hosts or [h for h in host_targets if not _is_ip(h)] or host_targets
    if web_for_scan and not has_web_content:
        add("web", "Varredura Web", ["http_probe", "web_content", "content_discovery",
                                      "tech_detect", "web_vuln"], "web",
            web_for_scan, "Serviço web identificado sem varredura de conteúdo. "
            "Mapear login, API e arquivos e checar vulnerabilidades.", 2)
    if web_hosts and not has_screenshot:
        add("shot", "Captura de Tela", ["screenshot"], "web", web_hosts,
            "Registrar a evidência visual dos serviços web.", 3)

    # ---- EXPLORAÇÃO (gated) ----
    if login_hosts:
        n = len(login_urls) or len(login_hosts)
        alvos = (", ".join(p for p in sorted({_path(u) for u in login_urls})[:6])
                 if login_urls else "/")
        add("creds", "Ataque de Credenciais", ["cred_attack"], "exploit",
            login_hosts,
            f"{n} página de login exposta em {alvos}. Testar credenciais fracas e "
            "padrão em todas elas, com anti-bloqueio e parada no primeiro acerto. "
            "Requer autorização de exploração.",
            2, gated=True,
            params={"cred_login_urls": login_urls} if login_urls else None)
    if api_hosts:
        add("api", "Exploração de API", ["api_exploit"], "exploit",
            api_hosts, "Endpoint de API exposto. Avaliar os controles de autorização "
            "BOLA e IDOR, somente com requisições de leitura. Requer autorização.",
            2, gated=True)
    if web_hosts:
        add("webexp", "Exploração Web", ["web_exploit"], "exploit",
            web_hosts, "Confirmar XSS e SQL injection nos pontos de injeção, de forma "
            "não-destrutiva. Requer autorização de exploração.", 3, gated=True)

    # ---- VALIDAÇÃO (gated) ----
    if inferred:
        tgs = sorted({f.target for f in inferred if f.target})
        add("validate", "Validação avançada", ["validate_intrusive"], "validate",
            tgs, f"{len(inferred)} achado exposto ou inferido sem prova. Validar "
            "para confirmar ou descartar a exposição real. Requer autorização.",
            3, gated=True)

    # Ordena por prioridade; não-gated primeiro dentro da mesma prioridade.
    actions.sort(key=lambda a: (a["priority"], a["gated"]))

    # Agrupa as ações por AGENTE ESPECIALISTA e calcula o estado de cada um.
    for a in actions:
        a["agent"] = _ACTION_AGENT.get(a["id"], "recon")
    agents = []
    for spec in _AGENTS:
        acts = [a for a in actions if a.get("agent") == spec["id"]]
        if acts:
            status = ("pronto" if any(not a["gated"] for a in acts)
                      else ("pronto" if allow_expl else "requer_autorizacao"))
        else:
            status = "em_dia"
        agents.append({**spec, "status": status, "pendentes": len(acts),
                       "action_ids": [a["id"] for a in acts]})

    # Resumo determinístico (a IA pode reescrever por cima).
    if not actions:
        summary = ("Nada a recomendar no momento. Rode uma varredura inicial de "
                   "portas e rede para o agente ter o que planejar.")
    else:
        nxt = actions[0]
        summary = (f"Estado atual: {len(findings)} achados, {len(web_hosts)} hosts "
                   f"web e {len(confirmed)} explorações confirmadas. "
                   f"Próximo passo recomendado: {nxt['capability']}. "
                   + ("Exploração autorizada — posso sugerir passos ofensivos."
                      if allow_expl else
                      "Exploração não autorizada — passos ofensivos ficam bloqueados "
                      "até o opt-in no engagement."))

    return {"summary": summary, "actions": actions, "agents": agents,
            "authorized_exploitation": allow_expl,
            "confirmed_count": len(confirmed)}


async def narrate_plan(eng, plan: dict) -> str | None:
    """IA reescreve o resumo do plano (estratégia), sem inventar ações. None se
    não houver chave/erro → usa o resumo determinístico."""
    from app.ai.agent import analyst
    client = analyst._get_client()
    if client is None:
        return None
    import json as _json

    from app.config import settings
    sys = (
        "Você é um pentester líder coordenando AGENTES ESPECIALISTAS (recon, web, "
        "credenciais, API, exploração, validação) para um operador autorizado. "
        "Recebe o ESTADO, os AGENTES e o PLANO de ações já decididas por regras. "
        "Escreva 2-4 frases de estratégia: qual agente atua primeiro e por quê, o "
        "que esperar, e o lembrete de que cada passo exige aprovação do operador e "
        "respeita o escopo, sem DoS nem exploração destrutiva. NÃO invente ações "
        "novas; baseie-se só no plano.")
    ctx = {"cliente": eng.client_name, "escopo": eng.scope,
           "exploracao_autorizada": plan["authorized_exploitation"],
           "agentes": [{"nome": a["nome"], "objetivo": a["objetivo"],
                        "estado": a["status"], "pendentes": a["pendentes"]}
                       for a in plan.get("agents", [])],
           "acoes": [{"capacidade": a["capability"], "agente": a.get("agent"),
                      "motivo": a["reason"], "gated": a["gated"]} for a in plan["actions"]]}
    try:
        msg = await client.messages.create(
            model=settings.ai_model, max_tokens=400, system=sys,
            messages=[{"role": "user", "content": _json.dumps(ctx, ensure_ascii=False)}])
        txt = "".join(b.text for b in msg.content if b.type == "text").strip()
        return txt or None
    except Exception:  # noqa: BLE001
        return None
