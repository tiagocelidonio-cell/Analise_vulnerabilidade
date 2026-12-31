"""Visao global (dashboard Lozinsky): agrega todos os clientes acessiveis
+ benchmarking de vulnerabilidades mais comuns.

Admin ve todos os clientes; consultor ve apenas os seus.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import get_current_user, scope_to_user
from app.benchmark import build_benchmark, categorize
from app.db import get_session
from app.models import Engagement, Finding, PlatformConfig, User
from app.risk import build_matrix, score_finding
from app.sla import counts_as_acceptance_review, due_for, sla_state

router = APIRouter(tags=["overview"])

_SEV = ["critical", "high", "medium", "low", "info"]


async def compute_overview(session: AsyncSession, user: User) -> dict:
    stmt = scope_to_user(select(Engagement), user)
    engagements = list(await session.scalars(stmt))
    eng_by_id = {e.id: e for e in engagements}

    from app.config import settings as _settings
    empty = {"total_clients": 0, "total_findings": 0, "severity_dist": {},
             "level_dist": {}, "top_clients": [], "benchmark": [], "insights": [],
             "matrix": [[0] * 5 for _ in range(5)], "avg_score": 0.0, "kev_count": 0,
             "cve_stats": {"distinct": 0, "kev": 0, "high_epss": 0, "top": [],
                           "sources": "NVD + EPSS (FIRST) + CISA KEV"},
             "program": {"status_dist": {}, "open_count": 0, "unassigned": 0,
                         "fixed_count": 0, "mttr_days": None, "sla_overdue": 0,
                         "sla_soon": 0, "accept_expired": 0, "assets_total": 0,
                         "crit_high": 0, "authorized_units": 0},
             "app_mode": _settings.app_mode, "report_logo": None, "kev_base": None,
             "cve_base": {"ready": False, "count": 0, "with_cpe": 0,
                          "last_updated": None, "not_consulted": 0}}
    if not engagements:
        _cfg0 = await session.get(PlatformConfig, "main")
        empty["report_logo"] = (_cfg0.logo if _cfg0 else None) or None
        return empty

    rows = await session.scalars(
        select(Finding).where(Finding.engagement_id.in_(list(eng_by_id.keys()))))
    findings = list(rows)

    severity_dist = {s: 0 for s in _SEV}
    level_dist: dict[str, int] = {}
    per_client: dict[str, dict] = {}
    bench_items = []
    fd_list = []
    cve_agg: dict[str, dict] = {}  # cve_id -> {clients:set, cvss, epss, kev}

    for f in findings:
        eng = eng_by_id.get(f.engagement_id)
        if eng is None:
            continue
        sev = f.severity.value
        for cid in (f.cve_ids or []):
            c = cve_agg.setdefault(cid, {
                "cve_id": cid, "clients": set(), "cvss": None,
                "epss": None, "in_kev": False})
            c["clients"].add(eng.id)
            if f.cvss is not None:
                c["cvss"] = max(c["cvss"] or 0.0, f.cvss)
            if f.epss is not None:
                c["epss"] = max(c["epss"] or 0.0, f.epss)
            if f.in_kev:
                c["in_kev"] = True
        severity_dist[sev] = severity_dist.get(sev, 0) + 1
        fd = {"severity": sev, "cvss": f.cvss, "epss": f.epss, "in_kev": f.in_kev,
              "service": f.service, "exposure": (f.data or {}).get("exposure")}
        fd_list.append(fd)
        s = score_finding(fd)
        level_dist[s["level"]] = level_dist.get(s["level"], 0) + 1

        c = per_client.setdefault(eng.id, {
            "client": eng.client_name, "name": eng.name, "total": 0,
            "crit_high": 0, "score_sum": 0,
            "business_value": getattr(eng, "business_value", "medium")})
        c["total"] += 1
        if sev in ("critical", "high"):
            c["crit_high"] += 1
        c["score_sum"] += s["score"]

        bench_items.append({
            "category": categorize(f.title, f.service, f.cve_ids),
            "client": eng.client_name, "severity": sev})

    # Peso do valor de negócio (Prioritize "Assign value"): pondera a ordenação
    # entre clientes — crítico sobe, baixo desce.
    _VALUE_WEIGHT = {"critical": 1.5, "high": 1.25, "medium": 1.0, "low": 0.75}
    top_clients = sorted(
        [{"client": c["client"], "name": c["name"], "total": c["total"],
          "crit_high": c["crit_high"],
          "avg_score": round(c["score_sum"] / c["total"], 1) if c["total"] else 0,
          "business_value": c.get("business_value", "medium"),
          "weighted_score": round(
              (c["score_sum"] / c["total"] if c["total"] else 0)
              * _VALUE_WEIGHT.get(c.get("business_value", "medium"), 1.0), 1)}
         for c in per_client.values()],
        key=lambda x: (x["weighted_score"], x["crit_high"]), reverse=True)[:10]

    benchmark = build_benchmark(bench_items)
    agg = build_matrix(fd_list)

    # Base de CVEs detectada na carteira (item: CVE atualizada na Visao Geral).
    # Prevalencia = % de clientes em que o CVE aparece (anonimo, p/ benchmarking).
    n_clients = max(len(engagements), 1)
    top_cves = sorted(
        ({"cve_id": c["cve_id"],
          "clients": len(c["clients"]),
          "prevalence": round(100 * len(c["clients"]) / n_clients),
          "cvss": c["cvss"], "epss": c["epss"], "in_kev": c["in_kev"]}
         for c in cve_agg.values()),
        key=lambda x: (x["in_kev"], x["clients"], x["cvss"] or 0, x["epss"] or 0),
        reverse=True)[:15]
    cve_stats = {
        "distinct": len(cve_agg),
        "kev": sum(1 for c in cve_agg.values() if c["in_kev"]),
        "high_epss": sum(1 for c in cve_agg.values() if (c["epss"] or 0) >= 0.5),
        "top": top_cves,
        "sources": "NVD + EPSS (FIRST) + CISA KEV",
    }

    # --- Métricas de PROGRAMA agregadas (cockpit da carteira — modo empresa) ---
    _OPEN = ("open", "confirmed", "in_progress")
    cfg = await session.get(PlatformConfig, "main")
    policy = getattr(cfg, "sla_days", None) if cfg else None
    prog_status: dict[str, int] = {}
    prog_open = prog_unassigned = prog_sla_overdue = prog_sla_soon = prog_accept_expired = 0
    cve_not_consulted = 0  # REQ-35: serviços cuja consulta de CVE não foi possível
    prog_durations: list[float] = []
    targets: set[str] = set()
    for eng in engagements:
        for t in (eng.scope or []):
            if (t or "").strip():
                targets.add(t.strip())
    for f in findings:
        st = f.status or "open"
        prog_status[st] = prog_status.get(st, 0) + 1
        if (f.target or "").strip():
            targets.add(f.target.strip())
        if st in _OPEN:
            prog_open += 1
            if not (f.assignee or "").strip():
                prog_unassigned += 1
        if st == "fixed" and f.fixed_at and f.created_at:
            prog_durations.append((f.fixed_at - f.created_at).total_seconds() / 86400.0)
        # REQ-01: mesma regra do painel do cliente (conta da reabertura).
        state = sla_state(due_for(f, policy), st)
        if state == "overdue":
            prog_sla_overdue += 1
        elif state == "soon":
            prog_sla_soon += 1
        # REQ-06: inclui o que o job ja reabriu por aceite vencido (status 'open'
        # com ultima reabertura = aceite_vencido), para nao ficar quase sempre 0.
        if counts_as_acceptance_review(f):
            prog_accept_expired += 1
        # REQ-35: achado cuja consulta de CVE por versão não foi possível.
        if (f.data or {}).get("cve_status") == "nao_consultado":
            cve_not_consulted += 1
    program = {
        "status_dist": prog_status,
        "open_count": prog_open,
        "unassigned": prog_unassigned,
        "fixed_count": prog_status.get("fixed", 0),
        "mttr_days": round(sum(prog_durations) / len(prog_durations), 1) if prog_durations else None,
        "sla_overdue": prog_sla_overdue,
        "sla_soon": prog_sla_soon,
        "accept_expired": prog_accept_expired,
        "assets_total": len(targets),
        "crit_high": severity_dist.get("critical", 0) + severity_dist.get("high", 0),
        "authorized_units": sum(1 for e in engagements if e.authorized),
    }

    from app.config import settings
    _un = "unidade(s)" if settings.app_mode == "empresa" else "cliente(s)"
    insights = []
    if benchmark:
        top = benchmark[0]
        insights.append(
            f"Vulnerabilidade mais comum: '{top['category']}' — presente em "
            f"{top['clients']} {_un} ({top['prevalence']}% da base).")
    crit = severity_dist.get("critical", 0) + severity_dist.get("high", 0)
    if crit:
        insights.append(f"{crit} achado(s) de severidade alta/crítica na base.")
    kev = sum(1 for f in findings if f.in_kev)
    if kev:
        insights.append(f"{kev} achado(s) com exploração ativa (KEV) — prioridade máxima.")

    # REQ-38: data da base CISA KEV para o painel exibir ("base de <data>") e
    # sinalizar quando esta desatualizada/nao consultada.
    kev_base = None
    try:
        from app.models import KevCatalog
        _kev = await session.get(KevCatalog, "main")
        if _kev and _kev.fetched_at:
            kev_base = {"fetched_at": _kev.fetched_at.isoformat(),
                        "count": _kev.count}
    except Exception:  # noqa: BLE001
        kev_base = None

    # REQ-35 (DEF-10): estado da base local de CVE + quantos serviços ficaram sem
    # consulta, para o painel avisar em vez de o "zero CVE" parecer "limpo".
    cve_base = {"ready": False, "count": 0, "with_cpe": 0, "last_updated": None,
                "not_consulted": cve_not_consulted}
    try:
        from app.enrichment.cve_import import base_status as _cve_base_status
        _bs = await _cve_base_status(session)
        cve_base.update({"ready": bool(_bs.get("ready_for_match")),
                         "count": _bs.get("count", 0),
                         "with_cpe": _bs.get("with_cpe", 0),
                         "last_updated": _bs.get("last_updated")})
    except Exception:  # noqa: BLE001
        pass

    return {
        "total_clients": len(engagements),
        "total_findings": len(findings),
        "kev_base": kev_base,
        "cve_base": cve_base,
        "severity_dist": severity_dist,
        "level_dist": level_dist,
        "top_clients": top_clients,
        "benchmark": benchmark,
        "insights": insights,
        "matrix": agg["matrix"],
        "avg_score": agg["avg_score"],
        "kev_count": agg["kev_count"],
        "cve_stats": cve_stats,
        "program": program,
        "app_mode": settings.app_mode,
        "report_logo": (cfg.logo if cfg else None) or None,
    }


@router.get("/overview")
async def overview(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> dict:
    return await compute_overview(session, user)


@router.get("/overview/report.html", response_class=HTMLResponse)
async def overview_report_html(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    from app.reporting.overview_report import render_consolidated_html
    data = await compute_overview(session, user)
    return HTMLResponse(render_consolidated_html(data, data.get("app_mode", "consultoria")))


@router.get("/overview/report.pdf")
async def overview_report_pdf(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> Response:
    from app.reporting.overview_report import render_consolidated_html
    from app.reporting.report import html_to_pdf
    data = await compute_overview(session, user)
    try:
        pdf = html_to_pdf(render_consolidated_html(data, data.get("app_mode", "consultoria")))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"Falha ao gerar PDF: {exc}")
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="relatorio-consolidado.pdf"'})


def _ensure_benchmark_allowed() -> None:
    """Benchmarking (anonimizado, entre clientes) so faz sentido na consultoria."""
    from app.config import settings
    if settings.app_mode == "empresa":
        raise HTTPException(404, "Benchmarking disponível apenas no modo consultoria.")


@router.get("/overview/benchmark.html", response_class=HTMLResponse)
async def overview_benchmark_html(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> HTMLResponse:
    _ensure_benchmark_allowed()
    from app.reporting.overview_report import render_overview_html
    data = await compute_overview(session, user)
    return HTMLResponse(render_overview_html(data))


@router.get("/overview/benchmark.pdf")
async def overview_benchmark_pdf(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> Response:
    _ensure_benchmark_allowed()
    from app.reporting.overview_report import render_overview_html
    from app.reporting.report import html_to_pdf
    data = await compute_overview(session, user)
    try:
        pdf = html_to_pdf(render_overview_html(data))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"Falha ao gerar PDF: {exc}")
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="benchmarking.pdf"'})
