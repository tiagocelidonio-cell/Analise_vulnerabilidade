"""Listagem de achados com evidencias, para o painel e os relatorios."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import can_access, get_current_user, require_engagement_access
from app.db import get_session
from app.models import Engagement, Evidence, Finding, User
from app.schemas import FINDING_STATUSES, FindingOut, FindingUpdate
from app.scope import validate_targets

router = APIRouter(tags=["findings"])


class ReachBody(BaseModel):
    checks: list[dict]  # [{host, port}]


async def _tcp_check(host: str, port: int, timeout: float = 6.0) -> dict:
    import asyncio
    import time as _t
    t0 = _t.monotonic()
    try:
        fut = asyncio.open_connection(host, port)
        _, w = await asyncio.wait_for(fut, timeout=timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return {"host": host, "port": port, "status": "aberto",
                "ms": int((_t.monotonic() - t0) * 1000)}
    except asyncio.TimeoutError:
        return {"host": host, "port": port, "status": "filtrado", "ms": int(timeout * 1000)}
    except ConnectionRefusedError:
        return {"host": host, "port": port, "status": "fechado",
                "ms": int((_t.monotonic() - t0) * 1000)}
    except (OSError, Exception):  # noqa: BLE001
        return {"host": host, "port": port, "status": "inacessível",
                "ms": int((_t.monotonic() - t0) * 1000)}


@router.post("/engagements/{engagement_id}/reach-test")
async def reach_test(
    body: ReachBody,
    eng: Engagement = Depends(require_engagement_access),
) -> dict:
    """Teste de ALCANCE (TCP connect ao vivo) às portas, a partir do worker/API.
    Diz na hora se a porta responde — antes de disparar um ataque inteiro.
    aberto = conectou · fechado = recusou · filtrado = sem resposta (firewall/IPS)."""
    import asyncio
    checks = [(c["host"], int(c["port"])) for c in (body.checks or [])
              if c.get("host") and c.get("port")][:40]
    hosts = list({h for h, _ in checks})
    oos = validate_targets(hosts, eng.scope)
    if oos:
        raise HTTPException(422, f"Alvos fora do escopo autorizado: {oos}")
    results = await asyncio.gather(*[_tcp_check(h, p) for h, p in checks])
    return {"results": results}

_WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000, 9000, 8081, 8888, 5000}


def _url_path(u: str) -> str:
    rest = (u or "").split("://")[-1]
    i = rest.find("/")
    return rest[i:] if i >= 0 else "/"


@router.get("/engagements/{engagement_id}/cred-surfaces")
async def cred_surfaces(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Superfícies de autenticação detectadas nos achados, para o Ataque de
    Credenciais: SSH, FTP e portais de login HTTP (com suas URLs). O painel usa
    para o operador ESCOLHER o que testar, em vez de digitar às cegas."""
    findings = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == eng.id)))

    ssh: dict[tuple, dict] = {}
    ftp: dict[tuple, dict] = {}
    web_logins: dict[str, dict] = {}
    login_hosts: set[str] = set()
    web_hosts: set[str] = set()

    for f in findings:
        d = f.data or {}
        svc = (f.service or "").lower()
        host = f.target or ""
        port = f.port
        title = (f.title or "").lower()
        if not host:
            continue
        open_port = "aberta" in title or svc in ("ssh", "ftp", "http", "https")
        if (svc == "ssh" or port in (22, 2222)) and open_port:
            p = port or 22
            ssh[(host, p)] = {"host": host, "port": p, "label": f"{host}:{p}"}
        if (svc == "ftp" or port in (21, 2121)) and open_port:
            p = port or 21
            ftp[(host, p)] = {"host": host, "port": p, "label": f"{host}:{p}"}
        if d.get("category") == "pagina_login":
            url = d.get("url") or ""
            key = url or f"{host}:login"
            if key not in web_logins:
                web_logins[key] = {"host": host, "url": url,
                                   "path": _url_path(url) if url else "/",
                                   "label": f"{host}  {_url_path(url) if url else ''}".strip()}
            login_hosts.add(host)
        if svc in ("http", "https") or (port in _WEB_PORTS):
            web_hosts.add(host)

    # Hosts web SEM página de login detectada (o motor ainda tenta achar o login).
    web_only = sorted(web_hosts - login_hosts)

    return {
        "ssh": list(ssh.values()),
        "ftp": list(ftp.values()),
        "web_logins": list(web_logins.values()),
        "web_hosts": [{"host": h, "label": h} for h in web_only],
        "has_any": bool(ssh or ftp or web_logins or web_only),
    }


@router.post("/engagements/{engagement_id}/smart-wordlist")
async def smart_wordlist(
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Gera uma lista de credenciais DIRECIONADA ao alvo, a partir do contexto
    (nome da empresa, domínios, tecnologias, e-mails achados). Usa IA quando há
    chave; determinístico sempre. Complementa a biblioteca — não substitui."""
    from app.exploitation.smartcreds import smart_credentials
    findings = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == eng.id)))
    return await smart_credentials(eng, findings)


def _sev_from_cvss(cvss):
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


@router.post("/engagements/{engagement_id}/reenrich-cves")
async def reenrich_cves(
    engagement_id: str,
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Re-associa CVEs da BASE LOCAL aos achados JA EXISTENTES (sem re-escanear).

    Usa o produto/versao ja detectado em cada achado. Confirma (cve_ids) quando
    ha versao; senao anexa CVEs potenciais do produto. Agrupa por produto para
    fazer poucas consultas (rapido)."""
    from app.enrichment.local_cve import (
        cves_for_product, cves_for_service, extract_pv)
    from app.models import Severity

    findings = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == engagement_id)))
    conf_cache: dict = {}
    pot_cache: dict = {}
    updated = confirmed = potential = 0
    diag: dict = {"com_produto": 0, "sem_produto": 0, "produtos": {}}

    cleared = 0
    for f in findings:
        d = f.data or {}
        # Achados de EXPOSIÇÃO/conteúdo/recon não recebem CVE de produto. Se tinham
        # CVE associado por engano (falsos CRÍTICOS), limpa e corrige a severidade.
        is_exposure = (
            d.get("path") is not None
            or f.service in ("content", "dns", "protection", "diag")
            or d.get("kind") in ("coverage", "api_surface", "protection",
                                  "protection_absent", "dns_info")
            or d.get("source") in ("content_discovery", "net_recon", "web_content",
                                    "api_exploit_surface"))
        if is_exposure:
            if f.cve_ids or d.get("potential_cves") or d.get("cve_rule"):
                f.cve_ids = []
                f.cvss = None
                hint = d.get("severity_hint")
                if hint in ("info", "low", "medium", "high", "critical"):
                    f.severity = Severity(hint)
                for k in ("potential_cves", "cve_rule", "cve_rule_reason", "cve_source"):
                    d.pop(k, None)
                f.data = d
                cleared += 1
                updated += 1
            continue
        prod, ver = extract_pv(d, f.title or "")
        if not prod:
            diag["sem_produto"] += 1
            continue
        diag["com_produto"] += 1
        from app.enrichment.local_cve import is_hosting, product_to_cpe
        mapped = product_to_cpe(prod)
        if is_hosting(prod):
            cpe_key = f"«{(prod or '')[:40]}» = hospedagem estática (sem software versionado → sem CVE)"
        else:
            cpe_key = mapped or f"(sem mapeamento) «{(prod or '')[:50]}» ver={ver or '-'}"
        diag["produtos"][cpe_key] = diag["produtos"].get(cpe_key, 0) + 1
        cves = []
        if ver:
            key = (prod.lower(), ver)
            if key not in conf_cache:
                conf_cache[key] = await cves_for_service(session, prod, ver)
            cves = conf_cache[key]
        if cves:  # CONFIRMADO (produto + versao)
            f.cve_ids = [c["cve_id"] for c in cves]
            mx = max((c["cvss"] for c in cves if c["cvss"] is not None), default=None)
            if mx is not None:
                f.cvss = mx
                sv = _sev_from_cvss(mx)
                if sv:
                    f.severity = Severity(sv)
            d = dict(f.data or {})
            d["cve_source"] = "base local (versão)"
            d.pop("potential_cves", None)
            f.data = d
            confirmed += 1
            updated += 1
            continue
        # Sem versao / sem match confirmado -> REGRA conservadora: associa o CVE
        # de MENOR severidade como linha de base (severidade real, nao INFO) e
        # lista os demais como POSSIBILIDADES, informando o motivo.
        pk = prod.lower()
        if pk not in pot_cache:
            pot_cache[pk] = await cves_for_product(session, prod)
        pot = pot_cache[pk]
        if pot and not (f.cve_ids or []):
            with_cvss = [c for c in pot if c.get("cvss") is not None]
            rule_cve = (min(with_cvss, key=lambda c: c["cvss"])
                        if with_cvss else pot[0])
            d = dict(f.data or {})
            f.cve_ids = [rule_cve["cve_id"]]
            cv = rule_cve.get("cvss")
            if cv is not None:
                f.cvss = cv
            # Severidade conservadora = a do CVE de MENOR risco (nunca INFO:
            # existe CVE conhecido do produto). Sem CVSS -> 'low'.
            f.severity = Severity(_sev_from_cvss(cv) or "low")
            d["cve_source"] = "regra: menor severidade (versão não detectada)"
            d["cve_rule"] = rule_cve["cve_id"]
            d["cve_rule_reason"] = (
                "A versão do serviço não foi identificada. Pela regra "
                "conservadora, associamos o CVE de MENOR severidade conhecido do "
                "produto como linha de base; os demais CVEs do produto ficam como "
                "POSSIBILIDADES e só se confirmam com a versão exata do serviço.")
            others = [c for c in pot if c["cve_id"] != rule_cve["cve_id"]]
            d["potential_cves"] = others
            f.data = d
            potential += 1
            updated += 1

    await session.commit()
    return {"total": len(findings), "updated": updated, "cleared": cleared,
            "confirmed": confirmed, "potential": potential, "diag": diag}


@router.post("/engagements/{engagement_id}/revalidate-exposure")
async def revalidate_exposure(
    engagement_id: str,
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """AEV — recalcula o NÍVEL de exposição de cada achado, agora com o contexto
    de WAF/CDN do host (um achado num host protegido vira 'mitigado'). Retorna a
    contagem por nível para priorização."""
    from app.enrichment.exposure import compute_exposure

    findings = list(await session.scalars(
        select(Finding).where(Finding.engagement_id == engagement_id)))

    # Hosts com WAF/CDN (achado de proteção do net_recon).
    protected: set[str] = set()
    for f in findings:
        d = f.data or {}
        if d.get("kind") == "protection" and d.get("waf_cdn"):
            h = (f.target or "").split(":")[0].lower()
            if h:
                protected.add(h)

    counts: dict[str, int] = {}
    for f in findings:
        d = dict(f.data or {})
        if f.port and "aberta" in (f.title or "").lower():
            d["port_open"] = True
        host = (f.target or "").split(":")[0].lower()
        exp = compute_exposure(d, cve_ids=f.cve_ids, in_kev=f.in_kev,
                               host_protected=host in protected)
        d2 = dict(f.data or {})
        d2["exposure"] = exp
        f.data = d2
        counts[exp["level"]] = counts.get(exp["level"], 0) + 1

    await session.commit()
    return {"total": len(findings), "by_level": counts,
            "protected_hosts": sorted(protected)}


@router.patch("/findings/{finding_id}", response_model=FindingOut)
async def update_finding(
    finding_id: str,
    body: FindingUpdate,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> Finding:
    """Atualiza o ciclo de vida do achado (status/responsavel/notas)."""
    stmt = (
        select(Finding).where(Finding.id == finding_id)
        .options(selectinload(Finding.evidences))
    )
    f = await session.scalar(stmt)
    if f is None:
        raise HTTPException(404, "Achado nao encontrado")
    eng = await session.get(Engagement, f.engagement_id)
    if eng is None or not can_access(user, eng):
        raise HTTPException(403, "Sem acesso a este achado")
    if body.status is not None and body.status in FINDING_STATUSES:
        f.status = body.status
        # Marca o instante da correcao (MTTR). Só na transicao para "fixed";
        # ao reabrir, limpa para nao contar tempo de algo que voltou a abrir.
        if body.status == "fixed":
            f.fixed_at = datetime.now(timezone.utc)
        elif body.status in ("open", "confirmed", "in_progress"):
            f.fixed_at = None
        # Saiu do aceite de risco -> some a data de revisão.
        if body.status != "accepted":
            f.accepted_until = None
        # Saiu de mitigado -> some o controle compensatório.
        if body.status != "mitigated":
            f.mitigation = None
    # Aceite de risco com data de revisão (enviado explicitamente).
    if "accepted_until" in body.model_fields_set:
        f.accepted_until = body.accepted_until
    # Controle compensatório (enviado explicitamente).
    if "mitigation" in body.model_fields_set:
        f.mitigation = (body.mitigation or "").strip() or None
    if body.assignee is not None:
        f.assignee = body.assignee.strip() or None
    if body.notes is not None:
        f.notes = body.notes or None
    await session.commit()
    await session.refresh(f)
    return f


class DeleteFindingsBody(BaseModel):
    ids: list[str]


@router.post("/engagements/{engagement_id}/findings/delete")
async def delete_findings(
    body: DeleteFindingsBody,
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Exclui os achados selecionados (e suas evidencias) deste cliente."""
    if not body.ids:
        return {"deleted": 0}
    # So apaga achados que pertencem a este engagement (seguranca).
    rows = list(await session.scalars(
        select(Finding.id).where(
            Finding.engagement_id == eng.id, Finding.id.in_(body.ids))))
    if rows:
        await session.execute(delete(Evidence).where(Evidence.finding_id.in_(rows)))
        await session.execute(delete(Finding).where(Finding.id.in_(rows)))
        await session.commit()
    return {"deleted": len(rows)}


class BulkUpdateBody(BaseModel):
    ids: list[str]
    status: str | None = None
    assignee: str | None = None  # "" limpa o responsável; None = não mexe
    accepted_until: datetime | None = None  # data de revisão do aceite de risco
    mitigation: str | None = None  # controle compensatório (quando mitigated)


@router.post("/engagements/{engagement_id}/findings/bulk")
async def bulk_update_findings(
    body: BulkUpdateBody,
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Aplica status e/ou responsavel a varios achados de uma vez (fila de
    remediacao). So mexe nos achados deste cliente."""
    if not body.ids:
        return {"updated": 0}
    rows = list(await session.scalars(
        select(Finding).where(
            Finding.engagement_id == eng.id, Finding.id.in_(body.ids))))
    now = datetime.now(timezone.utc)
    sets_accept = "accepted_until" in body.model_fields_set
    sets_mit = "mitigation" in body.model_fields_set
    for f in rows:
        if body.status is not None and body.status in FINDING_STATUSES:
            f.status = body.status
            if body.status == "fixed":
                f.fixed_at = now
            elif body.status in ("open", "confirmed", "in_progress"):
                f.fixed_at = None
            if body.status != "accepted":
                f.accepted_until = None
            if body.status != "mitigated":
                f.mitigation = None
        if sets_accept:
            f.accepted_until = body.accepted_until
        if sets_mit:
            f.mitigation = (body.mitigation or "").strip() or None
        if body.assignee is not None:
            f.assignee = body.assignee.strip() or None
    if rows:
        await session.commit()
    return {"updated": len(rows)}


@router.get("/engagements/{engagement_id}/findings", response_model=list[FindingOut])
async def list_findings(
    severity: str | None = None,
    eng: Engagement = Depends(require_engagement_access),
    session: AsyncSession = Depends(get_session),
) -> list[Finding]:
    stmt = (
        select(Finding)
        .where(Finding.engagement_id == eng.id)
        .options(selectinload(Finding.evidences))
        .order_by(Finding.confidence.desc())
    )
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    rows = await session.scalars(stmt)
    return list(rows)


@router.get("/findings/{finding_id}", response_model=FindingOut)
async def get_finding(
    finding_id: str,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> Finding:
    stmt = (
        select(Finding)
        .where(Finding.id == finding_id)
        .options(selectinload(Finding.evidences))
    )
    finding = await session.scalar(stmt)
    if finding is None:
        raise HTTPException(404, "Achado nao encontrado")
    eng = await session.get(Engagement, finding.engagement_id)
    if eng is None or not can_access(user, eng):
        raise HTTPException(403, "Sem acesso a este achado")
    return finding
