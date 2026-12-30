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


def _attach_agents(actions: list, allow_expl: bool) -> list:
    """Marca o agente dono de cada ação e devolve o estado de cada agente.
    Compartilhado pelo planejador por regras e pelo planejador por IA."""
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
    return agents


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
    agents = _attach_agents(actions, allow_expl)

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


# ===========================================================================
# PLANEJADOR POR IA — a IA AVALIA os achados e PROPÕE as ações (não só narra).
# Escolhe de um CATÁLOGO FIXO de capacidades; o servidor re-monta cada ação a
# partir do catálogo (coletores e `gated` nunca vêm da IA) e valida os alvos.
# O operador continua aprovando cada execução. Sem chave de IA → None (cai nas
# regras determinísticas de build_plan).
# ===========================================================================
_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

# Capacidades que a IA pode propor. `pool` = de onde vêm os alvos válidos.
_CAPS = {
    "subenum": {"capability": "Enumeração de Ativos", "collectors": ["subdomain_enum"], "kind": "recon", "gated": False, "pool": "domains", "desc": "Descobrir subdomínios e superfície a partir dos domínios do escopo."},
    "netrecon": {"capability": "Rede e Proteções", "collectors": ["net_recon"], "kind": "recon", "gated": False, "pool": "domains", "desc": "Mapear DNS, hospedagem e proteções (WAF, gateway de e-mail, DMARC)."},
    "ports": {"capability": "Descoberta de Portas", "collectors": ["port_scan"], "kind": "recon", "gated": False, "pool": "hosts", "desc": "Descobrir portas, serviços e versões — base para achar CVE."},
    "web": {"capability": "Varredura Web", "collectors": ["http_probe", "web_content", "content_discovery", "tech_detect", "web_vuln"], "kind": "web", "gated": False, "pool": "web_scan", "desc": "Mapear conteúdo web (login, API, arquivos), tecnologias e vulnerabilidades."},
    "shot": {"capability": "Captura de Tela", "collectors": ["screenshot"], "kind": "web", "gated": False, "pool": "web_hosts", "desc": "Registrar evidência visual dos serviços web."},
    "creds": {"capability": "Ataque de Credenciais", "collectors": ["cred_attack"], "kind": "exploit", "gated": True, "pool": "login_hosts", "desc": "Testar credenciais fracas e padrão nas páginas de login (anti-bloqueio, para no 1º acerto)."},
    "api": {"capability": "Exploração de API", "collectors": ["api_exploit"], "kind": "exploit", "gated": True, "pool": "api_hosts", "desc": "Avaliar controles de autorização BOLA/IDOR, só com requisições de leitura."},
    "webexp": {"capability": "Exploração Web", "collectors": ["web_exploit"], "kind": "exploit", "gated": True, "pool": "web_hosts", "desc": "Confirmar XSS e SQL injection nos pontos de injeção, de forma não-destrutiva."},
    "validate": {"capability": "Validação avançada", "collectors": ["validate_intrusive"], "kind": "validate", "gated": True, "pool": "inferred", "desc": "Confirmar ou descartar achados expostos/inferidos ainda sem prova."},
}


def _pools(eng, findings: list) -> dict:
    """Conjuntos de alvos válidos por tipo de capacidade (mesma lógica das regras)."""
    scope = list(eng.scope or [])
    domains = [s for s in scope if not _is_ip(s) and "." in s]
    host_targets = [s for s in scope if s]
    data = [(f, f.data or {}) for f in findings]
    web_hosts = sorted({f.target for f, d in data
                        if (f.service in ("http", "https") or (f.port in _WEB_PORTS)) and f.target})
    web_scan = web_hosts or [h for h in host_targets if not _is_ip(h)] or host_targets
    login_hosts = sorted({f.target for f, d in data if d.get("category") == "pagina_login" and f.target})
    login_urls = sorted({d.get("url") for f, d in data if d.get("category") == "pagina_login" and d.get("url")})
    api_hosts = sorted({f.target for f, d in data
                        if (d.get("kind") == "api_surface" or d.get("category") == "endpoint_api") and f.target})
    inferred = sorted({f.target for f, d in data
                       if (d.get("exposure") or {}).get("level") in ("inferido", "exposto")
                       and not d.get("validated") and f.target})
    return {"domains": domains, "hosts": host_targets, "web_scan": web_scan,
            "web_hosts": web_hosts, "login_hosts": login_hosts,
            "login_urls": login_urls, "api_hosts": api_hosts, "inferred": inferred}


def _summarize_findings(findings: list, cap: int = 70) -> list:
    """Achados em forma compacta para a IA avaliar (os mais graves primeiro)."""
    rows = []
    for f in findings:
        d = f.data or {}
        sev = f.severity.value if getattr(f, "severity", None) else "info"
        rows.append({
            "titulo": f.title, "alvo": f.target, "servico": f.service, "porta": f.port,
            "severidade": sev, "cve": (f.cve_ids or [])[:3],
            "validado": bool(d.get("validated")),
            "exposicao": (d.get("exposure") or {}).get("level"),
            "categoria": d.get("category"),
            "tecnologias": (d.get("technologies") or [])[:5],
        })
    rows.sort(key=lambda r: (_SEV_RANK.get(r["severidade"], 1), r["validado"]), reverse=True)
    return rows[:cap]


async def ai_plan(eng, findings: list) -> dict | None:
    """A IA avalia os achados e propõe as ações (ordenadas, com justificativa).
    Retorna None sem chave de IA, erro, ou resposta inválida → cai nas regras."""
    from app.ai.agent import analyst
    from app.config import settings
    import json as _json

    client = analyst._get_client()
    if client is None:
        return None

    allow_expl = bool(getattr(eng, "allow_exploitation", False)
                      or getattr(eng, "allow_intrusive", False))
    pools = _pools(eng, findings)

    menu = []
    for cid, c in _CAPS.items():
        tgts = pools.get(c["pool"]) or []
        if not tgts:
            continue
        menu.append({"id": cid, "capacidade": c["capability"], "tipo": c["kind"],
                     "ofensivo": c["gated"], "o_que_faz": c["desc"],
                     "alvos_disponiveis": tgts[:40]})
    if not menu:
        return None

    sys = (
        "Você é um pentester líder avaliando o estado de um teste AUTORIZADO e "
        "decidindo os próximos passos. Recebe os ACHADOS já coletados e um MENU de "
        "capacidades disponíveis (cada uma com os alvos válidos). Tarefa:\n"
        "1) Avalie a situação em 2-4 frases: o que já se sabe, o que é mais "
        "promissor ou arriscado, onde focar.\n"
        "2) Proponha uma lista ORDENADA de ações (o que fazer primeiro). Escolha "
        "SOMENTE ids presentes no menu e alvos presentes em 'alvos_disponiveis' "
        "daquele id. Para cada ação dê um 'motivo' curto e ESPECÍFICO, ligado aos "
        "achados reais — cite o alvo, serviço ou CVE que a justifica, nunca genérico.\n"
        "Regras: não invente capacidades nem alvos. Passos ofensivos (ofensivo=true) "
        "só serão EXECUTADOS após o operador aprovar — você apenas propõe. Priorize "
        "recon/mapeamento quando a superfície ainda é incerta; priorize exploração "
        "quando há alvo concreto e a exploração está autorizada. Não repita a mesma "
        "ação. Responda SOMENTE um JSON, sem texto fora dele: "
        '{"avaliacao": "...", "acoes": [{"id": "...", "alvos": ["..."], "motivo": "...", "prioridade": 1}]}'
    )
    ctx = {"cliente": eng.client_name, "escopo": list(eng.scope or []),
           "exploracao_autorizada": allow_expl, "total_achados": len(findings),
           "achados": _summarize_findings(findings),
           "capacidades_disponiveis": menu}
    try:
        msg = await client.messages.create(
            model=settings.ai_model, max_tokens=1500, system=sys,
            messages=[{"role": "user", "content": _json.dumps(ctx, ensure_ascii=False)}])
        text = "".join(b.text for b in msg.content if b.type == "text").strip()
        if text.startswith("```"):
            text = text.strip("`")
            text = text[text.find("{"): text.rfind("}") + 1]
        data = _json.loads(text)
    except Exception:  # noqa: BLE001
        return None

    raw = data.get("acoes")
    if not isinstance(raw, list) or not raw:
        return None

    actions = []
    seen = set()
    for a in raw:
        if not isinstance(a, dict):
            continue
        cid = a.get("id")
        c = _CAPS.get(cid)
        if not c or cid in seen:
            continue
        pool = pools.get(c["pool"]) or []
        poolset = set(pool)
        # SÓ alvos válidos; se a IA não especificar, usa todo o pool da capacidade.
        tgts = [t for t in (a.get("alvos") or []) if t in poolset] or list(pool)
        if not tgts:
            continue
        seen.add(cid)
        params = {}
        if cid == "creds" and pools.get("login_urls"):
            params = {"cred_login_urls": pools["login_urls"]}
        try:
            prio = int(a.get("prioridade") or (len(actions) + 1))
        except (TypeError, ValueError):
            prio = len(actions) + 1
        actions.append({
            "id": cid, "capability": c["capability"], "collectors": c["collectors"],
            "kind": c["kind"], "targets": sorted(set(tgts)),
            "reason": (a.get("motivo") or c["desc"]).strip(),
            "priority": prio, "gated": c["gated"], "profile": "full", "params": params})

    if not actions:
        return None
    actions.sort(key=lambda x: (x["priority"], x["gated"]))
    agents = _attach_agents(actions, allow_expl)

    nxt = actions[0]
    summary = (f"Estado atual: {len(findings)} achados. "
               f"Próximo passo recomendado: {nxt['capability']}. "
               + ("Exploração autorizada." if allow_expl
                  else "Exploração não autorizada — passos ofensivos ficam bloqueados."))
    avaliacao = (data.get("avaliacao") or "").strip()
    return {"summary": summary, "narrative": avaliacao or None,
            "actions": actions, "agents": agents,
            "authorized_exploitation": allow_expl, "engine": "ia"}


# ===========================================================================
# NARRATIVA DA CADEIA DE ATAQUE — sempre o caminho PROVADO.
# Monta a sequência de etapas CONFIRMADAS (com evidência) e, quando há chave de
# IA, escreve a narrativa por cima — sem inventar passos, acessos ou impactos
# não provados. Puramente de leitura: não executa nada, não altera gates.
# ===========================================================================
# Fase da cadeia (ordem de escalonamento) -> rótulo funcional (sem nome de tool).
_CHAIN_PHASES = {
    "vuln_cve":          (1, "Vulnerabilidade confirmada (CVE)"),
    "injecao_web":       (2, "Injeção web confirmada (XSS/SQLi)"),
    "autorizacao_api":   (3, "Falha de autorização de API (BOLA/IDOR)"),
    "ia":                (3, "Falha em aplicação de IA (injeção de prompt)"),
    "mcp":               (3, "Exposição de servidor MCP"),
    "acesso_credencial": (4, "Acesso por credencial fraca ou padrão"),
    "exposicao":         (5, "Exposição sensível confirmada"),
}


def _chain_phase(f, d: dict) -> str:
    """Classifica um achado PROVADO na fase da cadeia, por sinais reais
    (probe da exploração, categoria, CVE), nunca por suposição."""
    probe = (d.get("probe") or "").lower()
    cat = (d.get("category") or "").lower()
    title = (f.title or "").lower()
    if probe.startswith("sqli") or probe == "reflected_xss" \
            or "sql injection" in title or "sqli" in title or "xss" in title:
        return "injecao_web"
    if probe in ("api_noauth", "api_idor") or cat == "endpoint_api" \
            or "idor" in title or "bola" in title:
        return "autorizacao_api"
    if d.get("username") or d.get("password") or probe == "cred" \
            or "credencial" in title or "senha" in title:
        return "acesso_credencial"
    if probe == "ai_prompt" or "prompt" in title:
        return "ia"
    if probe == "mcp" or "mcp" in title:
        return "mcp"
    if f.cve_ids or []:
        return "vuln_cve"
    return "exposicao"


def attack_chain(eng, findings: list) -> dict:
    """Cadeia de ataque PROVADA: só etapas confirmadas (data.validated ou
    ai_assessment.validated). Devolve {steps, proven_count, hosts, summary}.
    Cada etapa: {step, phase, phase_label, phase_order, target, service, port,
    title, severity, cve_ids, probe}."""
    rows = [(f, f.data or {}, getattr(f, "ai_assessment", None) or {})
            for f in findings]
    proven = [(f, d) for f, d, ai in rows
              if d.get("validated") or ai.get("validated")]

    steps = []
    for f, d in proven:
        ph = _chain_phase(f, d)
        order, label = _CHAIN_PHASES[ph]
        sev = f.severity.value if getattr(f, "severity", None) else "info"
        steps.append({
            "phase": ph, "phase_label": label, "phase_order": order,
            "target": f.target, "service": f.service, "port": f.port,
            "title": f.title, "severity": sev,
            "cve_ids": (f.cve_ids or [])[:5], "probe": d.get("probe"),
        })
    steps.sort(key=lambda s: (s["phase_order"], -_SEV_RANK.get(s["severity"], 1)))
    for i, s in enumerate(steps, 1):
        s["step"] = i

    hosts = sorted({s["target"] for s in steps if s["target"]})
    if not steps:
        summary = ("Nenhuma etapa provada ainda. A cadeia de ataque mostra apenas o "
                   "que foi CONFIRMADO com evidência — rode a validação ou a "
                   "exploração autorizada para transformar achados inferidos em prova.")
    else:
        phases_seen = []
        for s in steps:
            if s["phase_label"] not in phases_seen:
                phases_seen.append(s["phase_label"])
        summary = (f"Cadeia provada: {len(steps)} etapa(s) confirmada(s) em "
                   f"{len(hosts)} alvo(s). Caminho: " + " → ".join(phases_seen) + ".")
    return {"steps": steps, "proven_count": len(steps), "hosts": hosts,
            "summary": summary}


async def narrate_chain(eng, chain: dict) -> str | None:
    """IA escreve a narrativa da cadeia PROVADA (só as etapas dadas). None sem
    chave/erro/sem etapas → o painel usa o resumo determinístico."""
    if not chain.get("steps"):
        return None
    from app.ai.agent import analyst
    client = analyst._get_client()
    if client is None:
        return None
    import json as _json

    from app.config import settings
    sys = (
        "Você é um pentester escrevendo a NARRATIVA da cadeia de ataque para um "
        "relatório. Recebe as ETAPAS JÁ PROVADAS (confirmadas com evidência), em "
        "ordem de escalonamento. Escreva um parágrafo coeso de 3-6 frases ligando-as "
        "como um caminho de ataque: ponto de entrada, o que cada etapa permitiu e o "
        "impacto demonstrado. Use SOMENTE as etapas dadas — NÃO invente passos, "
        "acessos, pivôs ou impactos que não estejam na lista. Seja concreto: cite o "
        "alvo, o serviço e o CVE quando houver. Sem sensacionalismo.")
    ctx = {"cliente": eng.client_name,
           "etapas": [{"ordem": s["step"], "fase": s["phase_label"],
                       "alvo": s["target"], "servico": s["service"],
                       "porta": s["port"], "titulo": s["title"],
                       "severidade": s["severity"], "cve": s["cve_ids"]}
                      for s in chain["steps"]]}
    try:
        msg = await client.messages.create(
            model=settings.ai_model, max_tokens=500, system=sys,
            messages=[{"role": "user", "content": _json.dumps(ctx, ensure_ascii=False)}])
        txt = "".join(b.text for b in msg.content if b.type == "text").strip()
        return txt or None
    except Exception:  # noqa: BLE001
        return None
