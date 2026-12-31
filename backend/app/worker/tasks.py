"""Pipeline de scan rodando em background (ARQ).

Fluxo: coletar fatos -> virar Finding+Evidence -> enriquecer -> IA avalia.
A IA entra por ultimo e so raciocina sobre o que foi provado.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict
from datetime import datetime, timezone

from arq.connections import RedisSettings
from sqlalchemy import select

from app.ai.agent import analyst
from app.collectors import (
    COLLECTORS,
    DEFAULT_COLLECTORS,
    EXPLOIT_COLLECTORS,
    HOST_COLLECTORS,
    STAGE_LABELS,
    STAGE_ORDER,
    WEB_PORTS,
    WEB_STAGES,
    sanitize_monitor_collectors,
)
from app.findings_reopen import (
    reopen_finding,
    should_reopen_on_regression,
)
from app.monitoring import (
    monitor_over_cap, monitor_over_cap_reason, monitor_scan_plan,
    monitor_scope_transition,
)
from app.severity import SEV_ORDER, apply_cvss_floor
from app.collectors.steps import collector_enabled_steps
from app.config import settings
from app.db import SessionLocal, init_db
from app.enrichment.cve_match import correlate
from app.enrichment.exploits import exploits_for_cve
from app.enrichment.remediation import get_remediation
from app.enrichment.sources import enrich_cves
from app.models import Evidence, Finding, ScanJob, ScanStatus, Severity
from app.scope import validate_targets
from app.targets import expand_targets


async def persist_facts(session, eng, scan, facts, exploit_cache, halted,
                        base_count: int = 0) -> tuple[int, bool]:
    """Enriquece, deduplica e GRAVA os fatos como Findings+Evidence.

    Chamada ao fim de CADA etapa -> os achados sobem para o banco
    incrementalmente (nao mais so no fim do scan). Retorna (criados, parou)."""
    created = 0
    # REQ-35 (DEF-10): estado da base local de CVE, 1x por chamada. Se vazia/sem
    # CPE, o achado marca "nao consultado" em vez de sair info silencioso.
    try:
        from app.enrichment.cve_import import base_status as _cve_base_status
        _bs = await _cve_base_status(session)
    except Exception:  # noqa: BLE001
        _bs = {"ready_for_match": False, "count": 0, "with_cpe": 0,
               "last_updated": None}
    _base_ready = bool(_bs.get("ready_for_match"))
    for n, fact in enumerate(facts):
        if n % 20 == 0 and await halted():
            return created, True
        fact_dict = asdict(fact)
        now = datetime.now(timezone.utc)
        fdata = {k: v for k, v in (fact.data or {}).items()
                 if k != "screenshot_b64"}
        signature = f"{fact.target}|{fact.port}|{fact.title}".lower()

        # 1) CVEs: nuclei/nmap ja trazem; senao, BASE LOCAL por produto+versao
        #    (offline, usa a base que voce baixou); por ultimo, correlacao NVD.
        # Achados de EXPOSIÇÃO/conteúdo/recon NÃO recebem CVE de produto: um
        # caminho "[200] /info.php" não é "serviço PHP versão X". Associar CVE
        # aqui gerava falsos CRÍTICOS. Só serviços com fingerprint real (porta/
        # versão/banner) entram na correlação de CVE.
        _src = fact.data.get("source")
        _kind = fact.data.get("kind")
        is_exposure = (
            fact.data.get("path") is not None
            or fact.service in ("content", "dns", "protection", "diag", "ot")
            or _kind in ("coverage", "api_surface", "protection",
                         "protection_absent", "dns_info", "content")
            or _src in ("content_discovery", "net_recon", "web_content",
                        "api_exploit_surface", "ot_scan")
        )
        if fact.data.get("cve_ids"):
            cve_ids = fact.data["cve_ids"]
            correlation = {"cve_ids": cve_ids, "max_cvss": fact.data.get("cvss")}
        elif is_exposure:
            # Sem CVE: a severidade vem da dica do coletor (categoria), não de CVE.
            cve_ids = []
            correlation = {"cve_ids": [], "max_cvss": None}
        else:
            from app.enrichment.local_cve import (
                cves_for_product, cves_for_service, extract_pv)
            local = []
            prod, ver = extract_pv(fact.data, fact.title or "")
            if prod and ver:
                try:
                    local = await cves_for_service(session, prod, ver)
                except Exception:  # noqa: BLE001  nunca derruba o scan
                    local = []
            if local:
                cve_ids = [c["cve_id"] for c in local]
                cvsses = [c["cvss"] for c in local if c["cvss"] is not None]
                correlation = {"cve_ids": cve_ids,
                               "max_cvss": max(cvsses, default=None),
                               "source": "base_local"}
                fdata["cve_source"] = "base local (versão)"
            else:
                correlation = await correlate(fact.data.get("banner", "") or fact.raw)
                cve_ids = correlation["cve_ids"]
                if correlation.get("lookup_error") and correlation.get("product"):
                    fdata["cve_lookup_error"] = correlation.get("product")
                # Produto conhecido SEM versao detectada. REGRA conservadora:
                # associa o CVE de MENOR severidade como linha de base (para que
                # o achado nao fique sem CVE), e lista os demais como
                # POSSIBILIDADES, sempre informando o motivo.
                if not cve_ids and prod and not ver:
                    try:
                        pot = await cves_for_product(session, prod)
                    except Exception:  # noqa: BLE001
                        pot = []
                    if pot:
                        with_cvss = [c for c in pot if c.get("cvss") is not None]
                        rule_cve = (min(with_cvss, key=lambda c: c["cvss"])
                                    if with_cvss else pot[0])
                        cve_ids = [rule_cve["cve_id"]]
                        _cv = rule_cve.get("cvss")
                        correlation = {
                            "cve_ids": cve_ids,
                            "max_cvss": _cv,
                            "source": "regra_sem_versao"}
                        # Severidade conservadora = a do CVE de MENOR risco (nunca
                        # fica INFO quando há CVE conhecido). Injeta na avaliação.
                        _band = ("critical" if _cv and _cv >= 9 else
                                 "high" if _cv and _cv >= 7 else
                                 "medium" if _cv and _cv >= 4 else "low")
                        fdata["severity_hint"] = _band
                        fact_dict["data"]["severity_hint"] = _band
                        fdata["cve_source"] = "regra: menor severidade (versão não detectada)"
                        fdata["cve_rule"] = rule_cve["cve_id"]
                        fdata["cve_rule_reason"] = (
                            "A versão do serviço não foi identificada. Pela regra "
                            "conservadora, associamos o CVE de MENOR severidade "
                            "conhecido do produto como linha de base; os demais CVEs "
                            "do produto ficam como POSSIBILIDADES e só se confirmam "
                            "com a versão exata do serviço.")
                        others = [c for c in pot
                                  if c["cve_id"] != rule_cve["cve_id"]]
                        if others:
                            fdata["potential_cves"] = others
        fact_dict["correlation"] = correlation

        # REQ-35 (DEF-10): grava o ESTADO da consulta de CVE (encontrado /
        # consultado-sem-cve / versao-nao-identificada / NAO-consultado), para o
        # painel/relatorio nunca confundir "zero CVE" com "nao consegui consultar".
        if not is_exposure:
            from app.enrichment.local_cve import classify_cve_status, extract_pv
            _prod, _ver = extract_pv(fact.data, fact.title or "")
            _cve_status, _cve_reason = classify_cve_status(
                has_cve=bool(cve_ids), product=_prod, version=_ver,
                base_ready=_base_ready,
                lookup_error=bool(fdata.get("cve_lookup_error")))
            fdata["cve_status"] = _cve_status
            if _cve_reason:
                fdata["cve_status_reason"] = _cve_reason
            fdata["cve_base_ready"] = _base_ready

        # 2) Enriquece com EPSS (probabilidade) e KEV (exploracao ativa).
        #    REQ-38: passa a sessao para servir o KEV persistido offline e marcar
        #    "nao consultado" quando a fonte esta fora do ar.
        enrichment = await enrich_cves(cve_ids, session) if cve_ids else {
            "epss": {}, "kev": {}, "max_epss": 0.0, "any_kev": False,
            "epss_available": True, "kev_available": True, "kev_as_of": None,
            "kev_stale": False, "kev_source_down": False}
        # REQ-38: guarda no achado o status das fontes (nunca "nao explorado" em
        # silencio quando o KEV/EPSS nao foi consultado).
        fdata["enrichment_status"] = {
            "kev_available": enrichment.get("kev_available", True),
            "kev_as_of": enrichment.get("kev_as_of"),
            "kev_stale": enrichment.get("kev_stale", False),
            "kev_source_down": enrichment.get("kev_source_down", False),
            "epss_available": enrichment.get("epss_available", True),
        }

        # 3) IA raciocina sobre os fatos ja provados.
        assessment = await analyst.assess(fact_dict, enrichment)
        assess_dict = assessment.to_dict()

        # REQ-36: a severidade NUNCA fica abaixo da faixa do CVE (com ou sem IA,
        # inclusive se a IA falhou e caiu no stub). KEV e sempre critica. Se a
        # IA sugeriu abaixo do piso, o piso prevalece e a diferenca e auditada.
        _raw_sev = assessment.severity
        final_sev, _floor_up = apply_cvss_floor(
            _raw_sev, correlation.get("max_cvss"), enrichment.get("any_kev", False))
        if _floor_up:
            assess_dict["severity"] = final_sev
            assess_dict["severity_floor"] = {
                "raw": _raw_sev, "applied": final_sev,
                "cvss": correlation.get("max_cvss"),
                "in_kev": bool(enrichment.get("any_kev", False)),
                "motivo": "piso minimo da faixa do CVE (CVSS/KEV)"}
            # A IA so "reduz" com registro: se a avaliacao da IA ficou abaixo do
            # piso do CVE, auditamos a correcao (o stub nao precisa, e esperado).
            if assessment.model not in ("stub", "coverage", "", None):
                try:
                    from app.api.audit import record_event
                    await record_event(session, None, "finding.severity_floor", {
                        "target": fact.target, "title": fact.title,
                        "raw": _raw_sev, "applied": final_sev,
                        "cvss": correlation.get("max_cvss"),
                        "summary": (f"severidade elevada ao piso do CVE "
                                    f"({_raw_sev} -> {final_sev})")})
                except Exception:  # noqa: BLE001
                    pass

        # 3a) AEV — nível de EXPOSIÇÃO (validado/exposto/mitigado/inferido). Base,
        #     sem contexto de WAF do host (esse refinamento é no revalidate).
        from app.enrichment.exposure import compute_exposure
        _exp_data = dict(fdata)
        if fact.port and "aberta" in (fact.title or "").lower():
            _exp_data["port_open"] = True
        fdata["exposure"] = compute_exposure(
            _exp_data, cve_ids=cve_ids, in_kev=enrichment.get("any_kev", False))

        # 3b) Remediacao (NVD, cacheada) para o CVE principal.
        if cve_ids:
            try:
                rem = await get_remediation(session, cve_ids[0])
            except Exception:  # noqa: BLE001  nunca derruba o scan
                rem = None
            if rem:
                assess_dict["remediation"] = rem.get("solution")
                assess_dict["references"] = rem.get("references") or []
                if rem.get("description"):
                    assess_dict["cve_description"] = rem["description"]

        # 3c) Exploit publico conhecido (Exploit-DB) para o CVE principal.
        if cve_ids:
            cid = cve_ids[0]
            if cid not in exploit_cache:
                try:
                    exploit_cache[cid] = await exploits_for_cve(cid)
                except Exception:  # noqa: BLE001
                    exploit_cache[cid] = []
            if exploit_cache[cid]:
                fdata["exploits"] = exploit_cache[cid]
                assess_dict["exploit_available"] = True

        # Dedup: ja existe esse achado neste cliente? Entao so atualiza.
        existing = await session.scalar(
            select(Finding).where(
                Finding.engagement_id == eng.id,
                Finding.signature == signature,
            )
        )
        if existing is not None:
            existing.times_seen += 1
            existing.last_seen = now
            existing.scan_id = scan.id
            # REQ-36: achado ANTIGO que SOBE de severidade conta o prazo a partir
            # da mudanca (severity_raised_at), para nao "nascer vencido".
            if SEV_ORDER.index(final_sev) > SEV_ORDER.index(existing.severity.value):
                existing.severity_raised_at = now
            existing.severity = Severity(final_sev)
            # BUG CORRIGIDO: o re-scan agora ATUALIZA os CVEs do achado existente.
            # Antes nao gravava cve_ids -> re-escanear nunca associava CVE.
            if cve_ids:
                existing.cve_ids = cve_ids
            existing.cvss = correlation.get("max_cvss") or existing.cvss
            existing.epss = enrichment.get("max_epss") or existing.epss
            existing.in_kev = enrichment.get("any_kev", False) or existing.in_kev
            existing.ai_assessment = {**(existing.ai_assessment or {}), **assess_dict}
            if fdata:
                existing.data = {**(existing.data or {}), **fdata}
            # Screenshot: no re-scan, SUBSTITUI a evidência visual (a imagem é
            # nova a cada captura). Antes só o achado NOVO ganhava screenshot ->
            # re-escanear nunca atualizava a captura.
            shot = fact.data.get("screenshot_b64")
            if shot:
                from sqlalchemy import delete as _delete
                await session.execute(
                    _delete(Evidence).where(Evidence.finding_id == existing.id,
                                            Evidence.kind == "screenshot"))
                session.add(Evidence(
                    finding_id=existing.id, kind="screenshot",
                    content="data:image/png;base64," + shot))
            # REQ-01: regressão. Achado CORRIGIDO que reaparece volta a 'aberto'
            # (limpa fixed_at, conta a reabertura, auditoria, prazo recomeça).
            # Falso-positivo, mitigado e aceite vigente NÃO reabrem.
            if should_reopen_on_regression(existing.status):
                await reopen_finding(session, existing, reason="regressao", when=now)
        else:
            finding = Finding(
                engagement_id=eng.id, scan_id=scan.id,
                target=fact.target, port=fact.port, service=fact.service,
                title=fact.title, description=assessment.risk_summary,
                severity=Severity(final_sev),
                cvss=correlation.get("max_cvss"),
                epss=enrichment.get("max_epss") or None,
                in_kev=enrichment.get("any_kev", False),
                cve_ids=cve_ids, data=fdata, ai_assessment=assess_dict,
                confidence=assessment.confidence, signature=signature,
                times_seen=1, last_seen=now,
            )
            session.add(finding)
            await session.flush()  # garante finding.id
            session.add(Evidence(
                finding_id=finding.id, kind="raw",
                content=fact.raw[:4000] if fact.raw else fact.title))
            shot = fact.data.get("screenshot_b64")
            if shot:
                session.add(Evidence(
                    finding_id=finding.id, kind="screenshot",
                    content="data:image/png;base64," + shot))
            created += 1
        if n % 5 == 0:
            scan.findings_count = base_count + created
            scan.heartbeat = datetime.now(timezone.utc)
            await session.commit()
    scan.findings_count = base_count + created
    await session.commit()
    return created, False


async def run_scan(ctx: dict, scan_id: str) -> dict:
    async with SessionLocal() as session:
        # Chaves de API do painel (Google CSE, HIBP, Claude) antes de coletar.
        from app.api.integrations import apply_db_keys
        await apply_db_keys(session)
        scan = await session.get(ScanJob, scan_id)
        if scan is None:
            return {"error": "scan nao encontrado"}

        from app.models import Engagement
        eng = await session.get(Engagement, scan.engagement_id)

        # Saída autorizada: injeta o proxy do engagement nos params, para os
        # coletores rotearem o tráfego por ele (evita bloqueio de IP único).
        if eng is not None and getattr(eng, "egress_proxy", None):
            scan.params = {**(scan.params or {}), "egress_proxy": eng.egress_proxy}

        # Defesa em profundidade: revalida escopo no worker.
        if eng is None or not eng.authorized:
            scan.status = ScanStatus.failed
            scan.error = "engagement nao autorizado"
            await session.commit()
            return {"error": scan.error}

        out = validate_targets(scan.targets, eng.scope)
        if out:
            scan.status = ScanStatus.failed
            scan.error = f"alvos fora do escopo: {out}"
            await session.commit()
            return {"error": scan.error}

        scan.status = ScanStatus.running
        scan.phase = "iniciando"
        scan.progress = 2
        scan.heartbeat = datetime.now(timezone.utc)
        await session.commit()

        import time as _time
        _beat_state = {"t": 0.0}
        # Última vez que a etapa deu SINAL DE VIDA (log/tick/checagem). A etapa só
        # é considerada travada se ficar MUITO tempo sem atividade — um scan lento
        # mas progredindo (ex.: brute-force de horas) nunca é abortado por tempo.
        _activity = {"t": _time.monotonic()}

        def _touch() -> None:
            _activity["t"] = _time.monotonic()

        # ---- Log de execução ao vivo (terminal) ----
        _logbuf: list[dict] = []

        def _log(msg: str, level: str = "info") -> None:
            """Acrescenta uma linha ao log (em memória; NÃO comita -> seguro de
            chamar de qualquer lugar, inclusive corrotinas concorrentes)."""
            _touch()
            _logbuf.append({
                "ts": datetime.now(timezone.utc).isoformat(),
                "level": level, "msg": str(msg)[:600]})

        async def _flush_log() -> None:
            """Grava o buffer no banco (mantém as últimas 500 linhas)."""
            if not _logbuf:
                return
            try:
                scan.log = ((scan.log or []) + _logbuf)[-500:]
                _logbuf.clear()
                scan.heartbeat = datetime.now(timezone.utc)
                await session.commit()
            except Exception:  # noqa: BLE001  log nunca derruba o scan
                _logbuf.clear()

        async def _beat(phase: str | None = None) -> None:
            """Batimento: marca que o scan esta VIVO (mesmo em processo longo).
            Throttle de 4s para nao martelar o banco."""
            _touch()
            nowm = _time.monotonic()
            if phase is None and (nowm - _beat_state["t"]) < 4:
                return
            _beat_state["t"] = nowm
            try:
                scan.heartbeat = datetime.now(timezone.utc)
                if phase:
                    scan.phase = phase
                await session.commit()
            except Exception:  # noqa: BLE001  batimento nunca derruba o scan
                pass

        async def _control() -> str | None:
            """Le as flags frescas do banco: 'cancel', 'pause' ou None."""
            _touch()  # coletor consultando cancelamento = sinal de vida
            row = (await session.execute(
                select(ScanJob.cancel_requested, ScanJob.pause_requested)
                .where(ScanJob.id == scan.id)
            )).first()
            if row is None:
                return None
            if row[0]:
                return "cancel"
            if row[1]:
                return "pause"
            return None

        async def _finish_cancelled():
            scan.status = ScanStatus.cancelled
            scan.phase = "cancelado"
            scan.finished_at = datetime.now(timezone.utc)
            await session.commit()

        async def _finish_paused():
            # Preserva progresso e achados ja gravados; nao marca finished_at.
            scan.status = ScanStatus.paused
            scan.phase = "pausado"
            await session.commit()

        async def _halted() -> bool:
            """Checkpoint: trata cancel/pause. Retorna True se deve parar."""
            ctrl = await _control()
            if ctrl == "cancel":
                await _finish_cancelled()
                return True
            if ctrl == "pause":
                await _finish_paused()
                return True
            return False

        async def _abort_check() -> bool:
            # Passado aos coletores (nmap/nuclei) p/ MATAR o processo no meio.
            return (await _control()) is not None

        prof = scan.profile or "full"

        try:
            selected = scan.collectors or DEFAULT_COLLECTORS

            # --- Scan de VALIDACAO (SAFE / avancada) roda em background aqui ---
            if selected and selected[0] in ("validate", "validate_intrusive"):
                from app.exploitation.engine import run_validation
                intrusive = selected[0] == "validate_intrusive"
                scan.phase = "validando"
                scan.progress = 10
                scan.heartbeat = datetime.now(timezone.utc)
                await session.commit()

                async def _vprog(frac: float, phase: str) -> None:
                    scan.progress = 10 + int(80 * frac)
                    scan.phase = phase
                    scan.heartbeat = datetime.now(timezone.utc)
                    try:
                        await session.commit()
                    except Exception:  # noqa: BLE001
                        pass

                res = await run_validation(
                    session, eng.id, intrusive=intrusive,
                    targets=scan.targets or None,
                    on_progress=_vprog, cancel=_abort_check,
                )
                if await _halted():
                    return {"halted": True}
                conf = res.get("confirmed", 0)
                tgts = res.get("tested_targets", 0)
                scan.summary = f"{conf} confirmada(s) em {tgts} alvo(s)"
                scan.findings_count = conf
                scan.status = ScanStatus.completed
                scan.phase = "concluido"
                scan.progress = 100
                scan.heartbeat = datetime.now(timezone.utc)
                scan.finished_at = datetime.now(timezone.utc)
                await session.commit()
                return res
            # Coletores de host recebem os IPs expandidos do range; os de
            # recon (dominio) recebem os alvos originais.
            host_targets = expand_targets(scan.targets)
            # É um RANGE (ex.: /24) quando a expansão gera mais IPs que alvos.
            is_range = len(host_targets) > len(scan.targets)

            # ===== PIPELINE POR ETAPAS =====
            # Monta o plano na ordem canônica a partir dos coletores escolhidos.
            # Cada etapa usa o resultado da anterior (hosts vivos -> portas ->
            # web) e GRAVA no banco ao terminar (achados sobem incrementalmente).
            # Falha de uma etapa é registrada e NÃO derruba o scan.
            chosen = list(selected)
            has_host_stage = any(c in HOST_COLLECTORS for c in chosen)
            if is_range and has_host_stage and "host_discovery" not in chosen:
                chosen = ["host_discovery"] + chosen  # etapa 1: poda IPs mortos
            stage_keys = [k for k in STAGE_ORDER if k in chosen]
            for k in chosen:  # selecionados fora da ordem canônica
                if k not in stage_keys and k in COLLECTORS:
                    stage_keys.append(k)
            nstages = max(len(stage_keys), 1)

            _log(f"Iniciando scan — perfil {prof}, {nstages} etapa(s): "
                 f"{', '.join(STAGE_LABELS.get(k, k) for k in stage_keys)}")
            _log(f"Alvos: {', '.join(scan.targets)} "
                 f"({len(host_targets)} host(s) após expansão)")
            # Orçamento de tempo: etapa e scan inteiro têm teto -> nada trava
            # indefinidamente; estouro vira ERRO visível (não hang silencioso).
            # Sem teto de tempo fixo: o scan só é abortado se PARAR de dar sinal
            # de vida (inatividade). Assim, scans lentos mas funcionais (ex.:
            # brute-force de horas) rodam até o fim.
            _stall_limit = max(120, int(getattr(settings, "scan_stall_seconds", 900)))

            async def _run_stage(coro):
                """Roda a etapa e só aborta se ficar _stall_limit s SEM atividade
                (nenhum log/tick/checagem). Retorna o resultado ou levanta erro."""
                task = asyncio.ensure_future(coro)
                _touch()
                while True:
                    done, _pending = await asyncio.wait({task}, timeout=20)
                    if done:
                        return task.result()
                    if (_time.monotonic() - _activity["t"]) > _stall_limit:
                        task.cancel()
                        try:
                            await task
                        except BaseException:  # noqa: BLE001
                            pass
                        raise TimeoutError(
                            f"sem sinal de vida por {_stall_limit}s — etapa travada")
            _log("Monitor de atividade ativo: etapa só é abortada se ficar "
                 f"{_stall_limit}s sem progresso (sem teto de tempo fixo).")
            await _flush_log()

            # Sub-passos selecionados (checkbox na UI). Vazio = roda tudo.
            sel_steps = set(scan.substeps or []) or None

            stage_log: list[dict] = []      # status por etapa -> scan.stages
            live_hosts: set | None = None   # setado pela descoberta de hosts
            web_hosts: set | None = None    # setado pelo port_scan (hosts c/ web)
            created_total = 0
            _exploit_cache: dict[str, list] = {}
            counters = {"subdomain": 0, "ports": 0, "web": 0, "ot": 0, "hosts": 0}

            def _stage_targets(nm: str) -> list[str]:
                if nm not in HOST_COLLECTORS:
                    return scan.targets                       # recon de domínio
                if nm in WEB_STAGES:
                    if web_hosts is not None:
                        return sorted(web_hosts)              # só hosts com web
                    if live_hosts is not None:
                        return sorted(live_hosts)
                    return host_targets
                if nm == "port_scan" and live_hosts is not None:
                    return sorted(live_hosts)                 # só hosts vivos
                if nm == "cred_attack":                       # web + ftp/ssh
                    if web_hosts is not None or live_hosts is not None:
                        return sorted((web_hosts or set()) | (live_hosts or set()))
                    return host_targets
                return host_targets

            for i, name in enumerate(stage_keys):
                if await _halted():
                    return {"halted": True}
                label = STAGE_LABELS.get(name, name)
                entry = {"key": name, "label": label, "status": "running",
                         "found": 0, "created": 0, "error": None}
                stage_log.append(entry)
                base = 5 + int(85 * i / nstages)
                span = 85 / nstages
                scan.phase = f"Etapa {i + 1}/{nstages}: {label}"
                scan.progress = base
                scan.stages = list(stage_log)
                scan.heartbeat = datetime.now(timezone.utc)
                await session.commit()

                async def _on_progress(frac, _b=base, _s=span):
                    """Avança a % da BARRA dentro da etapa (sub-progresso)."""
                    try:
                        scan.progress = min(99, _b + int(_s * max(0.0, min(1.0, frac))))
                        scan.heartbeat = datetime.now(timezone.utc)
                        await session.commit()
                    except Exception:  # noqa: BLE001
                        pass

                collector = COLLECTORS.get(name)
                tlist = _stage_targets(name)
                if collector is None:
                    entry["status"] = "skipped"
                    entry["error"] = "coletor indisponível"
                    _log(f"⊘ Etapa {i + 1}/{nstages} pulada: {label} — coletor indisponível", "warn")
                    scan.stages = list(stage_log)
                    await _flush_log()
                    continue
                # GATE de exploração: só com autorização explícita no engagement.
                if name in EXPLOIT_COLLECTORS and not (
                        getattr(eng, "allow_exploitation", False)
                        or getattr(eng, "allow_intrusive", False)):
                    entry["status"] = "skipped"
                    entry["error"] = "requer autorização de exploração no engagement"
                    _log(f"⊘ Etapa {i + 1}/{nstages} pulada: {label} — requer autorização de exploração", "warn")
                    scan.stages = list(stage_log)
                    await _flush_log()
                    continue
                if not tlist:
                    entry["status"] = "skipped"
                    entry["error"] = "sem alvos (etapa anterior não achou hosts)"
                    _log(f"⊘ Etapa {i + 1}/{nstages} pulada: {label} — sem alvos (etapa anterior não achou hosts)", "warn")
                    scan.stages = list(stage_log)
                    await _flush_log()
                    continue

                _log(f"▶ Etapa {i + 1}/{nstages}: {label} — {len(tlist)} alvo(s)")
                await _flush_log()

                # Host collectors em LOTES (cancelar/heartbeat/matar processo no
                # meio). Falha de UMA etapa é registrada e o scan segue.
                steps = collector_enabled_steps(name, sel_steps)
                facts: list = []
                try:
                    if name in HOST_COLLECTORS and len(tlist) > 16:
                        for j in range(0, len(tlist), 16):
                            if await _halted():
                                return {"halted": True}
                            batch = tlist[j:j + 16]
                            _log(f"  lote {j // 16 + 1}: {len(batch)} alvo(s) "
                                 f"({j + len(batch)}/{len(tlist)})")
                            facts.extend(await _run_stage(collector.run(
                                batch, ports=scan.ports or None, profile=prof,
                                cancel_check=_abort_check, on_tick=_beat,
                                steps=steps, on_log=_log, on_progress=_on_progress,
                                params=scan.params or {})))
                            frac = (j + len(batch)) / len(tlist)
                            scan.phase = (f"Etapa {i + 1}/{nstages}: {label} "
                                          f"({int(frac * 100)}%)")
                            await _flush_log()
                    else:
                        facts = await _run_stage(collector.run(
                            tlist, ports=scan.ports or None, profile=prof,
                            cancel_check=_abort_check, on_tick=_beat, steps=steps,
                            on_log=_log, on_progress=_on_progress,
                            params=scan.params or {}))
                except TimeoutError as exc:
                    entry["status"] = "failed"
                    entry["error"] = str(exc)[:300]
                    _log(f"⏱ Etapa travada (sem atividade): {label} — {exc}. "
                         "Scan segue para a próxima.", "error")
                    scan.stages = list(stage_log)
                    await _flush_log()
                    if not facts:
                        continue
                except Exception as exc:  # noqa: BLE001  etapa falha, scan segue
                    entry["status"] = "failed"
                    entry["error"] = str(exc)[:300]
                    _log(f"✕ Etapa falhou: {label} — {exc}", "error")
                    scan.stages = list(stage_log)
                    await _flush_log()
                    continue
                _log(f"  coletou {len(facts)} fato(s) em {label}")

                # Feed-forward: resultado desta etapa alimenta as próximas.
                if name == "host_discovery":
                    live_hosts = {f.target for f in facts if f.service == "host"}
                    counters["hosts"] += len(live_hosts)
                if name == "port_scan":
                    web_hosts = {f.target for f in facts
                                 if f.port in WEB_PORTS
                                 and "aberta" in (f.title or "").lower()}
                counters["subdomain"] += sum(1 for f in facts if f.service == "subdomain")
                counters["ports"] += sum(1 for f in facts if "aberta" in (f.title or "").lower())
                counters["web"] += sum(1 for f in facts if f.service in ("http", "https"))
                counters["ot"] += sum(1 for f in facts if (f.data or {}).get("ot"))

                # GRAVA os achados desta etapa AGORA (sobem para o banco).
                if facts:
                    scan.phase = (f"Etapa {i + 1}/{nstages}: {label} — "
                                  f"gravando {len(facts)} achado(s)")
                    await session.commit()
                delta, was_halted = await persist_facts(
                    session, eng, scan, facts, _exploit_cache, _halted,
                    base_count=created_total)
                if was_halted:
                    return {"halted": True}
                created_total += delta
                entry["found"] = len(facts)
                entry["created"] = delta
                entry["status"] = "ok"
                _log(f"✓ {label}: {len(facts)} coletado(s), {delta} novo(s) gravado(s)")
                scan.stages = list(stage_log)
                scan.progress = 5 + int(85 * (i + 1) / nstages)
                scan.findings_count = created_total
                scan.heartbeat = datetime.now(timezone.utc)
                await _flush_log()

            created = created_total
            _log(f"★ Scan concluído: {created} achado(s) no total.")
            await _flush_log()
            if await _halted():
                return {"halted": True}

            # Resumo amigável do que foi encontrado + falhas por etapa.
            parts = []
            if counters["subdomain"]:
                parts.append(f"{counters['subdomain']} subdomínios")
            if counters["hosts"]:
                parts.append(f"{counters['hosts']} hosts ativos")
            if counters["ports"]:
                parts.append(f"{counters['ports']} portas abertas")
            if counters["web"]:
                parts.append(f"{counters['web']} serviços web")
            if counters["ot"]:
                parts.append(f"{counters['ot']} OT/IoT")
            failed = [e["label"] for e in stage_log if e["status"] == "failed"]
            scan.summary = ", ".join(parts) or f"{created} achados"
            if failed:
                scan.summary += f" · falhas: {', '.join(failed)}"

            scan.status = ScanStatus.completed
            scan.phase = ("concluído com falhas em " + ", ".join(failed)
                          if failed else "concluído")
            scan.progress = 100
            scan.findings_count = created
            scan.finished_at = datetime.now(timezone.utc)
            await session.commit()

            # CTEM: grava a foto da exposição do engagement para a tendência.
            try:
                from app.ctem import record_snapshot
                await record_snapshot(scan.engagement_id)
            except Exception:  # noqa: BLE001  nunca derruba o scan
                pass

            # Recon recursivo (nivel 1): so em scan SEMENTE (auto_level 0) com
            # auto_recon ligado. Enfileira UMA varredura dos subdominios vivos
            # descobertos (no escopo, ainda nao escaneados). Sem recursao alem.
            if getattr(eng, "auto_recon", False) and (scan.auto_level or 0) == 0:
                try:
                    await _auto_recon(ctx, session, eng, scan)
                except Exception:  # noqa: BLE001  nunca derruba o scan
                    pass
            return {"findings": created}

        except Exception as exc:  # noqa: BLE001
            try:
                _log(f"✕ ERRO FATAL: {exc}", "error")
                scan.log = ((scan.log or []) + _logbuf)[-500:]
            except Exception:  # noqa: BLE001
                pass
            scan.status = ScanStatus.failed
            scan.error = str(exc)
            await session.commit()
            return {"error": str(exc)}


async def _auto_recon(ctx, session, eng, scan) -> None:
    """Nivel 1: varre automaticamente os subdominios vivos descobertos (no
    escopo), que ainda nao foram alvo de uma varredura de portas. Teto de 200.
    So subdominios (nunca IPs resolvidos). Nao recorre alem do nivel 1."""
    from app.scope import is_in_scope

    scope = eng.scope or []
    # Subdominios vivos no escopo.
    subs: set[str] = set()
    rows = await session.scalars(
        select(Finding).where(
            Finding.engagement_id == eng.id, Finding.service == "subdomain"))
    for f in rows:
        d = f.data or {}
        host = (f.target or "").lower()
        if host and d.get("alive") and is_in_scope(host, scope):
            subs.add(host)
    if not subs:
        return
    # Dedup: remove os que ja foram alvo de alguma varredura de portas.
    scanned: set[str] = set()
    srows = await session.scalars(
        select(ScanJob).where(ScanJob.engagement_id == eng.id))
    for s in srows:
        if "port_scan" in (s.collectors or []):
            for t in s.targets or []:
                scanned.add((t or "").lower())
    todo = sorted(subs - scanned)[:200]
    if not todo:
        return
    new = ScanJob(
        engagement_id=eng.id, targets=todo,
        collectors=["port_scan", "http_probe", "tech_detect"],
        profile="full", status=ScanStatus.queued, auto_level=1,
    )
    session.add(new)
    await session.commit()
    await session.refresh(new)
    try:
        await ctx["redis"].enqueue_job("run_scan", new.id)
    except Exception:  # noqa: BLE001  se nao conseguir enfileirar, fica na fila
        pass


async def _reenqueue_cve(ctx: dict) -> None:
    """Re-enfileira a continuação do download completo (lote resumível)."""
    try:
        redis = ctx.get("redis")
        if redis is None:
            from arq import create_pool
            redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        await redis.enqueue_job("update_cve_base", True, True)  # full, resume
    except Exception:  # noqa: BLE001  o watchdog retoma se isto falhar
        pass


async def update_cve_base(ctx: dict, full: bool = False, resume: bool = False,
                          incremental: bool = False) -> dict:
    """Atualiza a base local de CVE.
    full=True: baixa a base completa pela NVD, em LOTES resumíveis.
    resume=True: retoma de onde parou.
    incremental=True: baixa só os CVEs modificados desde a última atualização."""
    from app.api.integrations import apply_db_keys
    from app.enrichment.cve_import import (
        import_full_nvd, import_incremental_nvd, refresh_seen)
    async with SessionLocal() as session:
        await apply_db_keys(session)  # pega NVD_API_KEY salva no painel
        if incremental:
            return await import_incremental_nvd(session)
        if full:
            res = await import_full_nvd(session, resume=resume)
            if res.get("incomplete"):
                await _reenqueue_cve(ctx)  # continua no próximo lote
            return res
        return await refresh_seen(session)


async def scheduled_cve_update(ctx: dict) -> None:
    """Cron: le a config (DB) e roda a atualizacao quando vencer o intervalo.

    Como le do banco a cada ciclo, ligar/desligar e mudar o intervalo pelo
    painel tem efeito SEM reiniciar o worker.
    """
    from datetime import datetime, timezone

    from app.enrichment.cve_import import (
        get_schedule, import_full_nvd, refresh_seen,
    )
    async with SessionLocal() as session:
        cfg = await get_schedule(session)
        if not cfg.enabled:
            return
        now = datetime.now(timezone.utc)
        if cfg.last_run is not None:
            age_h = (now - cfg.last_run).total_seconds() / 3600
            if age_h < max(1, cfg.interval_hours):
                return
        # Venceu: roda conforme o modo escolhido.
        incomplete = False
        try:
            if cfg.full:
                res = await import_full_nvd(session)
                incomplete = bool(res.get("incomplete"))
                cfg.last_result = (f"completa: {res.get('imported', 0)} CVEs"
                                   + (" (continuando…)" if incomplete else ""))
            else:
                res = await refresh_seen(session)
                cfg.last_result = f"vistos: {res.get('updated', 0)} atualizados"
        except Exception as exc:  # noqa: BLE001
            cfg.last_result = f"erro: {exc}"
        cfg.last_run = datetime.now(timezone.utc)
        await session.commit()
    if incomplete:
        await _reenqueue_cve(ctx)  # continua em lotes até concluir


async def scheduled_kev_update(ctx: dict) -> None:
    """REQ-38: atualiza o catalogo CISA KEV uma vez por dia e persiste a copia.

    Se a fonte estiver fora do ar, refresh_kev NAO apaga a copia anterior: o scan
    segue usando a ultima boa (marcada como desatualizada) e re-tenta no proximo
    ciclo. Roda tambem no boot para aquecer a copia em memoria."""
    from app.enrichment.sources import refresh_kev
    async with SessionLocal() as session:
        try:
            await refresh_kev(session)  # falha preserva a copia anterior
        except Exception:  # noqa: BLE001  nunca derruba o worker
            pass


async def cve_watchdog(ctx: dict) -> None:
    """Rede de segurança: se o download de CVE está 'baixando/conectando' mas
    SEM avanço há > 90s (updated_at é atualizado a cada página, então isso só
    acontece se travou/worker morreu), re-enfileira a continuação. Garante que
    o download SEMPRE retoma, mesmo se a cadeia de re-enfileiramento quebrar."""
    from datetime import datetime, timezone

    from app.enrichment.cve_import import get_import_status
    async with SessionLocal() as session:
        st = await get_import_status(session)
        if st.state not in ("connecting", "downloading") or st.cancel_requested:
            return
        upd = st.updated_at
        if upd is None:
            return
        if upd.tzinfo is None:
            upd = upd.replace(tzinfo=timezone.utc)
        if (datetime.now(timezone.utc) - upd).total_seconds() < 90:
            return  # avançando normalmente
        st.phase = "retomando (watchdog)…"
        st.updated_at = datetime.now(timezone.utc)
        await session.commit()
    await _reenqueue_cve(ctx)


async def _ensure_nuclei_templates() -> None:
    """Garante templates do nuclei. O scan roda com -disable-update-check, entao
    o nuclei NAO baixa templates sozinho em runtime; se a imagem/volume veio sem
    eles, o web_vuln falha com 'no templates provided'. Aqui, no boot, se faltarem,
    baixa por GIT CLONE.

    NAO usar `nuclei -update-templates`: esse updater usa a API do GitHub e, sem
    token, bate em rate-limit e falha em SILENCIO (grava o marcador de versao mas
    nao baixa os .yaml). O git clone e o metodo confiavel. Roda em segundo plano:
    nao bloqueia a subida do worker nem trava se faltar internet.
    """
    import os
    import shutil

    home = os.path.expanduser("~")
    dest = os.path.join(home, "nuclei-templates")
    for d in (dest, os.path.join(home, ".local", "nuclei-templates")):
        try:
            if os.path.isdir(d) and next(os.scandir(d), None) is not None:
                return  # ja tem templates
        except OSError:
            pass
    if not shutil.which("git"):
        return
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "git", "clone", "--depth", "1",
            "https://github.com/projectdiscovery/nuclei-templates", dest,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await asyncio.wait_for(proc.communicate(), timeout=600)
    except Exception:  # noqa: BLE001  sem internet / timeout — segue sem travar
        if proc is not None:
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass


async def _startup(ctx: dict) -> None:
    await init_db()
    # Se a imagem veio sem templates do nuclei, baixa em segundo plano (o scan
    # usa -disable-update-check e nao baixaria sozinho). Nao bloqueia o boot.
    asyncio.create_task(_ensure_nuclei_templates())
    # Scans que ficaram "running" sao orfaos de um worker anterior: encerra.
    async with SessionLocal() as session:
        orphans = await session.scalars(
            select(ScanJob).where(ScanJob.status == ScanStatus.running))
        for s in orphans:
            s.status = ScanStatus.cancelled
            s.phase = "interrompido (worker reiniciado)"
        await session.commit()

    # Download de CVE orfao: o worker caiu/reiniciou no meio (ex.: um
    # `docker compose up -d --build`). O status fica preso em "baixando" sem
    # ninguem para avanca-lo nem ler o cancelamento. RETOMA de onde parou.
    from app.enrichment.cve_import import get_import_status
    resume_cve = False
    async with SessionLocal() as session:
        st = await get_import_status(session)
        if st.state in ("connecting", "downloading"):
            st.phase = "retomando após reinício…"
            st.cancel_requested = False
            st.updated_at = datetime.now(timezone.utc)
            await session.commit()
            resume_cve = True
    if resume_cve:
        try:
            redis = ctx.get("redis")
            if redis is None:
                from arq import create_pool
                redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
            # update_cve_base(ctx, full=True, resume=True)
            await redis.enqueue_job("update_cve_base", True, True)
        except Exception:  # noqa: BLE001  se nao enfileirar, a UI permite forcar
            pass


_WORKER_HB_KEY = "expoz:worker:heartbeat"


async def _write_heartbeat(redis) -> None:
    import time as _t
    try:
        await redis.set(_WORKER_HB_KEY, str(int(_t.time())), ex=300)
    except Exception:  # noqa: BLE001
        pass


async def worker_heartbeat(ctx: dict) -> None:
    """Cron 1/min: marca que o MOTOR (worker) está vivo (chave no Redis, TTL 5min).
    A API lê isso para mostrar 'Motor: ativo/inativo' e avisar quando um scan fica
    na fila sem worker para executá-lo."""
    redis = ctx.get("redis")
    if redis is None:
        from arq import create_pool
        redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    await _write_heartbeat(redis)


async def scheduled_monitoring(ctx: dict) -> None:
    """CTEM contínuo: a cada vez que roda, dispara o re-scan NÃO-ofensivo dos
    engagements com monitoramento ligado cujo intervalo venceu, usando alvos e
    etapas PRÓPRIOS do engagement (escopo autorizado), não o último scan. Nunca
    dispara exploração sozinho — isso continua exigindo aprovação do operador."""
    from datetime import timedelta

    from sqlalchemy import select

    from app.models import Engagement
    now = datetime.now(timezone.utc)
    async with SessionLocal() as session:
        engs = list(await session.scalars(
            select(Engagement).where(Engagement.monitor_enabled.is_(True),
                                     Engagement.authorized.is_(True))))
        redis = ctx.get("redis")
        if redis is None:
            from arq import create_pool
            redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        for eng in engs:
            # Sem frequência escolhida não roda (sem valor inicial; a API só liga
            # com conteúdo E frequência, mas guardamos a trava aqui também).
            iv = eng.monitor_interval_hours
            if not iv or int(iv) < 1:
                continue
            last = eng.monitor_last_run
            if last is not None and (now - last) < timedelta(hours=int(iv)):
                continue
            # REQ-46: escopo acima do teto de hosts/varredura -> auto-pausa ESTE
            # cliente (motivo visível, audita 1x) em vez de gerar scan falho a
            # cada ciclo; retoma sozinho quando o escopo voltar a caber.
            over, nhosts = monitor_over_cap(eng)
            transition = monitor_scope_transition(eng.monitor_scope_paused, over)
            if transition == "pause":
                eng.monitor_scope_paused = True
                eng.monitor_scope_reason = monitor_over_cap_reason(nhosts)
                try:
                    from app.api.audit import record_event
                    await record_event(session, None, "monitor.autopause", {
                        "engagement_id": eng.id, "cliente": eng.client_name,
                        "causa": "escopo_acima_do_teto", "hosts": nhosts,
                        "summary": eng.monitor_scope_reason})
                except Exception:  # noqa: BLE001
                    pass
                await session.commit()
            elif transition == "resume":
                eng.monitor_scope_paused = False
                eng.monitor_scope_reason = None
                try:
                    from app.api.audit import record_event
                    await record_event(session, None, "monitor.resume", {
                        "engagement_id": eng.id, "cliente": eng.client_name,
                        "causa": "escopo_voltou_a_caber",
                        "summary": (f"monitoramento retomado em {eng.client_name} "
                                    f"(escopo dentro do limite)")})
                except Exception:  # noqa: BLE001
                    pass
                await session.commit()
            if over:
                continue  # não enfileira scan falho enquanto acima do teto
            # REQ-05: alvos e etapas PRÓPRIOS do engagement (escopo autorizado),
            # NUNCA copiados do último scan. Conteúdo sempre sanitizado (defesa em
            # profundidade: exploração/senha/validação nunca entram). Sem conteúdo
            # ou sem escopo => não roda nada.
            plan = monitor_scan_plan(eng)
            if plan is None:
                continue
            cols = plan["collectors"]
            new = ScanJob(
                engagement_id=eng.id, targets=plan["targets"], ports=plan["ports"],
                collectors=cols, profile=plan["profile"],
                substeps=[], params={"monitor": True}, status=ScanStatus.queued)
            session.add(new)
            await session.flush()
            eng.monitor_last_run = now
            try:
                from app.api.audit import record_event
                await record_event(session, None, "scan.monitoramento", {
                    "engagement_id": eng.id, "cliente": eng.client_name,
                    "collectors": cols, "gated": False,
                    "summary": f"re-scan automático (CTEM) em {eng.client_name}"})
            except Exception:  # noqa: BLE001
                pass
            await session.commit()
            await redis.enqueue_job("run_scan", new.id)


async def scheduled_acceptance_review(ctx: dict) -> None:
    """REQ-06: aceite de risco VENCIDO reabre sozinho. No vencimento, o achado
    aceito volta a 'aberto' (reusa reopen_finding -> limpa correcao, conta a
    reabertura, grava o historico e registra na auditoria) e o prazo passa a
    contar da reabertura. Roda no boot e periodicamente."""
    from sqlalchemy import select

    from app.models import Finding
    now = datetime.now(timezone.utc)
    async with SessionLocal() as session:
        rows = list(await session.scalars(
            select(Finding).where(Finding.status == "accepted",
                                  Finding.accepted_until.is_not(None),
                                  Finding.accepted_until <= now)))
        n = 0
        for f in rows:
            await reopen_finding(session, f, reason="aceite_vencido", when=now)
            n += 1
        if n:
            await session.commit()


def _cron_jobs():
    from arq import cron
    return [
        # Agenda da base (le a config no banco e decide se e hora de atualizar).
        cron(scheduled_cve_update, minute={0, 15, 30, 45}, run_at_startup=False),
        # Watchdog: a cada minuto, retoma um download de CVE travado.
        cron(cve_watchdog, minute=set(range(60)), run_at_startup=True),
        # Pulso de vida do motor: a cada minuto (e no startup).
        cron(worker_heartbeat, minute=set(range(60)), run_at_startup=True),
        # CTEM contínuo: a cada 15 min verifica quem está devendo re-scan.
        cron(scheduled_monitoring, minute={5, 20, 35, 50}, run_at_startup=False),
        # REQ-06: aceite de risco vencido reabre sozinho (no boot e de hora em hora).
        cron(scheduled_acceptance_review, minute={10}, run_at_startup=True),
        # REQ-38: atualiza o catalogo CISA KEV 1x/dia (03:17 UTC) e aquece no boot.
        cron(scheduled_kev_update, hour={3}, minute={17}, run_at_startup=True),
    ]


class WorkerSettings:
    functions = [run_scan, update_cve_base]
    cron_jobs = _cron_jobs()
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
    on_startup = _startup
    max_jobs = 10
    # Backstop final do ARQ (bem alto, 24h): a detecção de INATIVIDADE é o
    # mecanismo principal; scans lentos mas funcionais não são mortos por tempo.
    job_timeout = int(settings.scan_job_timeout)
    # Não re-enfileira automaticamente um scan que estourou (evita loop de 12h).
    max_tries = 1
