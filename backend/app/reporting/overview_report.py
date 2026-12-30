"""Relatorios da Visao Geral.

Dois relatorios distintos:

* CONSOLIDADO (`render_consolidated_html`) — panorama executivo que reune TUDO
  da carteira/portfolio: KPIs, saude do programa (SLA, MTTR, status), matriz de
  risco agregada, severidade, exposicao validada (AEV), ranking por risco
  ponderado COM os nomes das unidades/clientes, base de CVEs e insights.
  Disponivel nos dois modos; o vocabulario se adapta (cliente ↔ unidade de
  negocio).

* BENCHMARKING (`render_overview_html`) — ANONIMIZADO, nao expoe nomes. Matriz de
  risco comum e vulnerabilidades mais frequentes com prevalencia (%). Inteligencia
  interna para orientar novos clientes. Exclusivo do modo CONSULTORIA.
"""
from __future__ import annotations

from datetime import datetime, timezone

from jinja2 import Template

from app.reporting.report import _SEV_COLOR, _score_color

_SEV = [("critical", "Crítico"), ("high", "Alto"), ("medium", "Médio"),
        ("low", "Baixo"), ("info", "Info")]

# Niveis de risco (risk.py::RISK_LEVELS) -> rotulo e cor para o consolidado.
_RISK_LEVELS = [("critico", "Crítico", "#7f1d1d"), ("alto", "Alto", "#b91c1c"),
                ("elevado", "Elevado", "#c2410c"), ("moderado", "Moderado", "#a16207"),
                ("baixo", "Baixo", "#15803d")]
_VALUE_PT = {"critical": "Crítico", "high": "Alto", "medium": "Médio",
             "low": "Baixo"}


def _terms(mode: str) -> dict:
    """Vocabulario do relatorio conforme o modo (espelha frontend/terms.js)."""
    empresa = mode == "empresa"
    return {
        "empresa": empresa,
        "unit": "unidade de negócio" if empresa else "cliente",
        "Unit": "Unidade de negócio" if empresa else "Cliente",
        "units": "unidades de negócio" if empresa else "clientes",
        "Units": "Unidades" if empresa else "Clientes",
        "portfolio": "Risco corporativo consolidado" if empresa
                     else "Carteira de clientes — consolidado",
        "scope": "ambiente corporativo" if empresa else "carteira de clientes",
    }

_TEMPLATE = Template(
    """<!doctype html><html lang="pt-br"><head><meta charset="utf-8"><style>
  @page { size: A4; margin: 2cm; @bottom-center { content: counter(page); color:#64748b; } }
  body { font-family:'DejaVu Sans',sans-serif; color:#0f172a; font-size:11px; }
  h1 { font-size:24px; margin:0; } h2 { font-size:15px; border-bottom:2px solid #e2e8f0;
       padding-bottom:4px; margin-top:26px; }
  .muted { color:#64748b; } .pill { color:#fff; padding:2px 8px; border-radius:10px;
       font-size:10px; font-weight:bold; }
  table { width:100%; border-collapse:collapse; margin-top:8px; }
  th,td { text-align:left; padding:6px 8px; border-bottom:1px solid #e2e8f0; }
  th { background:#f1f5f9; font-size:10px; text-transform:uppercase; color:#475569; }
  .kpis { display:flex; gap:10px; margin-top:12px; }
  .kpi { flex:1; border:1px solid #e2e8f0; border-radius:8px; padding:10px; text-align:center; }
  .kpi .n { font-size:22px; font-weight:bold; } .kpi .l { font-size:10px; color:#64748b; }
  .rmatrix { border-collapse:collapse; margin:8px 0; }
  .rmatrix td { width:40px; height:30px; text-align:center; color:#fff; font-weight:bold;
       border:2px solid #fff; font-size:11px; }
  .rmatrix th { color:#64748b; font-size:9px; padding:3px; }
  .bar { background:#e2e8f0; border-radius:6px; height:12px; overflow:hidden; width:120px;
       display:inline-block; vertical-align:middle; }
  .barf { height:100%; }
</style></head><body>

<div class="muted">RELATÓRIO DE BENCHMARKING · INTELIGÊNCIA DE VULNERABILIDADES</div>
<h1>Visão geral da base</h1>
<p class="muted">Gerado em {{ now }} · Dados anonimizados (sem identificação de clientes).</p>

<div class="kpis">
  <div class="kpi"><div class="n">{{ d.total_clients }}</div><div class="l">CLIENTES</div></div>
  <div class="kpi"><div class="n">{{ d.total_findings }}</div><div class="l">ACHADOS</div></div>
  <div class="kpi"><div class="n" style="color:#b91c1c">{{ crit_high }}</div><div class="l">CRÍTICO+ALTO</div></div>
  <div class="kpi"><div class="n" style="color:#7f1d1d">{{ d.kev_count }}</div><div class="l">KEV</div></div>
  <div class="kpi"><div class="n">{{ d.avg_score }}</div><div class="l">SCORE MÉDIO</div></div>
</div>

<h2>Matriz de risco comum (probabilidade × impacto)</h2>
<table class="rmatrix">
  {% for row in risk_rows %}
  <tr><th>P{{ row.p }}</th>
    {% for c in row.cells %}<td style="background:{{ c.color }}">{{ c.n if c.n else '' }}</td>{% endfor %}
  </tr>{% endfor %}
  <tr><th></th>{% for i in [1,2,3,4,5] %}<th>I{{ i }}</th>{% endfor %}</tr>
</table>
<p class="muted">Linhas = probabilidade (P1..P5); colunas = impacto (I1..I5). Agregado de toda a base.</p>

<h2>Vulnerabilidades mais comuns</h2>
<table><thead><tr><th>Categoria</th><th>Clientes</th><th>Prevalência</th>
  <th>Ocorrências</th><th>Pior severidade</th></tr></thead><tbody>
{% for b in d.benchmark[:20] %}
<tr>
  <td>{{ b.category }}</td>
  <td>{{ b.clients }}</td>
  <td><span class="bar"><span class="barf" style="width:{{ b.prevalence }}%;
     background:{{ sev_color.get(b.worst_severity,'#334155') }}"></span></span> {{ b.prevalence }}%</td>
  <td>{{ b.occurrences }}</td>
  <td><span class="pill" style="background:{{ sev_color.get(b.worst_severity,'#334155') }}">{{ b.worst_severity|upper }}</span></td>
</tr>{% endfor %}
{% if not d.benchmark %}<tr><td colspan="5" class="muted">Sem dados ainda.</td></tr>{% endif %}
</tbody></table>

<h2>Severidade na base</h2>
<table><tbody>
{% for key, label in sev_labels %}
<tr><td style="width:120px">{{ label }}</td>
  <td><span class="bar"><span class="barf" style="width:{{ pct(key) }}%; background:{{ sev_color[key] }}"></span></span></td>
  <td style="width:50px; text-align:right"><b>{{ d.severity_dist.get(key, 0) }}</b></td></tr>
{% endfor %}
</tbody></table>

<h2>Distribuição de risco entre clientes (anonimizado)</h2>
<table><thead><tr><th>#</th><th>Cliente</th><th>Achados</th><th>Crít/Alto</th><th>Score médio</th></tr></thead><tbody>
{% for c in d.top_clients %}
<tr><td>{{ loop.index }}</td><td>Cliente {{ loop.index }}</td><td>{{ c.total }}</td>
  <td>{{ c.crit_high }}</td><td>{{ c.avg_score }}</td></tr>
{% endfor %}
{% if not d.top_clients %}<tr><td colspan="5" class="muted">Sem dados.</td></tr>{% endif %}
</tbody></table>

<h2>Insights</h2>
<ul>{% for i in d.insights if i %}<li>{{ i }}</li>{% endfor %}{% if not d.insights %}<li class="muted">Sem insights ainda — rode varreduras.</li>{% endif %}</ul>

<p class="muted" style="margin-top:28px; font-size:9px;">
  Relatório de inteligência interna. Não identifica clientes. Uso restrito à equipe.</p>
</body></html>"""
)


def render_overview_html(d: dict) -> str:
    matrix = d.get("matrix") or [[0] * 5 for _ in range(5)]
    risk_rows = [
        {"p": p, "cells": [
            {"n": matrix[p - 1][i - 1],
             "color": _score_color(p * i) if matrix[p - 1][i - 1] else "#e2e8f0"}
            for i in range(1, 6)]}
        for p in (5, 4, 3, 2, 1)
    ]
    total = d.get("total_findings", 0) or 1
    crit_high = d.get("severity_dist", {}).get("critical", 0) + d.get("severity_dist", {}).get("high", 0)
    return _TEMPLATE.render(
        d=d, risk_rows=risk_rows, sev_color=_SEV_COLOR, sev_labels=_SEV,
        crit_high=crit_high,
        pct=lambda k: round(100 * d.get("severity_dist", {}).get(k, 0) / total),
        now=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )


# ---------------------------------------------------------------------------
# RELATORIO CONSOLIDADO (executivo) — reune TUDO da carteira/portfolio.
# ---------------------------------------------------------------------------
_CONSOLIDATED = Template(
    """<!doctype html><html lang="pt-br"><head><meta charset="utf-8"><style>
  @page { size:A4; margin:2cm; @bottom-center { content:counter(page); color:#64748b; font-size:9px; } }
  body { font-family:'DejaVu Sans',sans-serif; color:#0f172a; font-size:11px; line-height:1.5; }
  h1 { font-size:26px; margin:0; color:#052e16; }
  h2 { font-size:16px; border-bottom:2px solid #15A35B; padding-bottom:4px; margin-top:26px; color:#052e16; }
  h3 { font-size:12px; margin:14px 0 4px; color:#334155; }
  .cover { margin-top:16%; border-left:6px solid #15A35B; padding-left:16px; }
  .muted { color:#64748b; } .small { font-size:9px; }
  .pill { display:inline-block; color:#fff; padding:2px 8px; border-radius:10px; font-size:10px; font-weight:bold; }
  table { width:100%; border-collapse:collapse; margin-top:8px; table-layout:fixed; }
  th,td { text-align:left; padding:6px 8px; border-bottom:1px solid #e2e8f0; vertical-align:top;
          overflow-wrap:anywhere; word-break:break-word; }
  th { background:#f1f5f9; font-size:10px; text-transform:uppercase; color:#475569; }
  .kpis { display:flex; gap:8px; margin-top:12px; flex-wrap:wrap; }
  .kpi { flex:1; min-width:90px; border:1px solid #e2e8f0; border-radius:8px; padding:9px; text-align:center; }
  .kpi .n { font-size:20px; font-weight:bold; } .kpi .l { font-size:9px; color:#64748b; text-transform:uppercase; }
  .rmatrix { border-collapse:collapse; margin:8px 0; width:auto; table-layout:auto; }
  .rmatrix td { width:40px; height:30px; text-align:center; color:#fff; font-weight:bold; border:2px solid #fff; }
  .rmatrix th { color:#64748b; font-size:9px; padding:3px; background:none; }
  .bar { background:#e2e8f0; border-radius:6px; height:12px; overflow:hidden; width:120px;
         display:inline-block; vertical-align:middle; }
  .barf { height:100%; }
  .legal { background:#f8fafc; border:1px solid #e2e8f0; border-radius:6px; padding:10px; font-size:10px; }
</style></head><body>

<div class="cover">
  {% if report_logo %}<img src="{{ report_logo }}" style="max-height:64px; max-width:280px; margin-bottom:16px;">{% endif %}
  <div class="muted">RELATÓRIO CONSOLIDADO · GESTÃO DE EXPOSIÇÃO E VULNERABILIDADES</div>
  <h1>{{ T.portfolio }}</h1>
  <p class="muted">Panorama de {{ T.scope }} · {{ d.total_clients }} {{ T.units|lower }} ·
     {{ d.total_findings }} achado(s)<br>Emitido em {{ now }}</p>
  <p class="small muted">Documento CONFIDENCIAL — uso interno.</p>
</div>

<h2 class="pb">1. Panorama de risco</h2>
<div class="kpis">
  <div class="kpi"><div class="n">{{ d.total_clients }}</div><div class="l">{{ T.Units }}</div></div>
  <div class="kpi"><div class="n">{{ d.total_findings }}</div><div class="l">Achados</div></div>
  <div class="kpi"><div class="n" style="color:#b91c1c">{{ crit_high }}</div><div class="l">Crítico+Alto</div></div>
  <div class="kpi"><div class="n" style="color:#7f1d1d">{{ d.kev_count }}</div><div class="l">KEV</div></div>
  <div class="kpi"><div class="n">{{ d.avg_score }}</div><div class="l">Score médio</div></div>
</div>
<p>Foram consolidados <strong>{{ d.total_findings }}</strong> achado(s) em
   <strong>{{ d.total_clients }}</strong> {{ T.units|lower }}, dos quais
   <strong>{{ crit_high }}</strong> de severidade alta ou crítica e
   <strong>{{ d.kev_count }}</strong> com exploração ativa conhecida (KEV).
   {{ headline }}</p>

<h2>2. Saúde do programa de remediação</h2>
<div class="kpis">
  <div class="kpi"><div class="n">{{ p.open_count }}</div><div class="l">Abertos</div></div>
  <div class="kpi"><div class="n">{{ p.fixed_count }}</div><div class="l">Corrigidos</div></div>
  <div class="kpi"><div class="n">{{ p.unassigned }}</div><div class="l">Sem dono</div></div>
  <div class="kpi"><div class="n">{{ p.mttr_days if p.mttr_days is not none else '—' }}</div><div class="l">MTTR (dias)</div></div>
  <div class="kpi"><div class="n" style="color:#b91c1c">{{ p.sla_overdue }}</div><div class="l">SLA vencido</div></div>
  <div class="kpi"><div class="n" style="color:#c2410c">{{ p.sla_soon }}</div><div class="l">SLA próximo</div></div>
</div>
<p class="muted small">Ativos monitorados: <strong>{{ p.assets_total }}</strong> ·
   {{ T.units|capitalize }} com {{ 'ciência' if T.empresa else 'autorização' }} registrada:
   <strong>{{ p.authorized_units }}</strong> de {{ d.total_clients }} ·
   Aceitações de risco expiradas: <strong>{{ p.accept_expired }}</strong>.</p>

<h2>3. Matriz de risco consolidada (probabilidade × impacto)</h2>
<table class="rmatrix">
  {% for row in risk_rows %}
  <tr><th>P{{ row.p }}</th>
    {% for c in row.cells %}<td style="background:{{ c.color }}">{{ c.n if c.n else '' }}</td>{% endfor %}
  </tr>{% endfor %}
  <tr><th></th>{% for i in [1,2,3,4,5] %}<th>I{{ i }}</th>{% endfor %}</tr>
</table>
<p class="muted small">Linhas = probabilidade (P1 baixa … P5 alta); colunas = impacto (I1 … I5).
   Número = achados na célula. Agregado de {{ T.scope }}.</p>

<h2>4. Distribuição por severidade</h2>
<table style="table-layout:auto"><tbody>
{% for key, label in sev_labels %}
<tr><td style="width:120px">{{ label }}</td>
  <td><span class="bar"><span class="barf" style="width:{{ pct(key) }}%; background:{{ sev_color[key] }}"></span></span></td>
  <td style="width:60px; text-align:right"><b>{{ d.severity_dist.get(key, 0) }}</b></td></tr>
{% endfor %}
</tbody></table>

{% if level_rows %}
<h2>5. Exposição validada (AEV)</h2>
<p class="muted small">Classificação de risco real de cada achado após validação de
   exposição — do que é efetivamente acionável ao que é apenas inferido.</p>
<table style="table-layout:auto"><thead><tr><th>Nível de risco</th><th>Achados</th></tr></thead><tbody>
{% for lv in level_rows %}
<tr><td><span class="pill" style="background:{{ lv.color }}">{{ lv.label|upper }}</span></td>
    <td><b>{{ lv.n }}</b></td></tr>
{% endfor %}
</tbody></table>
{% endif %}

<h2>6. Ranking por risco ponderado — {{ T.units }}</h2>
<p class="muted small">Ordenado pelo score médio ponderado pela criticidade de negócio
   de cada {{ T.unit }}. Prioriza quem mais importa.</p>
<table style="table-layout:auto"><thead><tr><th>#</th><th>{{ T.Unit }}</th><th>Trabalho</th>
  <th>Achados</th><th>Crít/Alto</th><th>Score</th><th>Criticidade</th></tr></thead><tbody>
{% for c in d.top_clients %}
<tr><td>{{ loop.index }}</td><td><strong>{{ c.client }}</strong></td><td class="muted">{{ c.name }}</td>
  <td>{{ c.total }}</td><td>{{ c.crit_high }}</td><td><b>{{ c.weighted_score }}</b></td>
  <td class="muted small">{{ value_pt.get(c.business_value, '—') }}</td></tr>
{% endfor %}
{% if not d.top_clients %}<tr><td colspan="7" class="muted">Sem dados ainda.</td></tr>{% endif %}
</tbody></table>

<h2>7. Vulnerabilidades mais frequentes</h2>
<table style="table-layout:auto"><thead><tr><th>Categoria</th><th>{{ T.Units }}</th>
  <th>Ocorrências</th><th>Pior severidade</th></tr></thead><tbody>
{% for b in d.benchmark[:20] %}
<tr><td>{{ b.category }}</td><td>{{ b.clients }}</td><td>{{ b.occurrences }}</td>
  <td><span class="pill" style="background:{{ sev_color.get(b.worst_severity,'#334155') }}">{{ b.worst_severity|upper }}</span></td></tr>
{% endfor %}
{% if not d.benchmark %}<tr><td colspan="4" class="muted">Sem dados ainda.</td></tr>{% endif %}
</tbody></table>

<h2>8. Base de CVEs da {{ T.scope }}</h2>
<p class="muted small">Fontes: {{ d.cve_stats.sources }} · {{ d.cve_stats.distinct }} CVE(s)
   distinto(s) · {{ d.cve_stats.kev }} em KEV · {{ d.cve_stats.high_epss }} com EPSS ≥ 0,5.</p>
<table style="table-layout:auto"><thead><tr><th>CVE</th><th>{{ T.Units }}</th><th>Prevalência</th>
  <th>CVSS</th><th>EPSS</th><th>KEV</th></tr></thead><tbody>
{% for c in d.cve_stats.top %}
<tr><td>{{ c.cve_id }}</td><td>{{ c.clients }}</td>
  <td><span class="bar"><span class="barf" style="width:{{ c.prevalence }}%; background:#b91c1c"></span></span> {{ c.prevalence }}%</td>
  <td>{{ '%.1f'|format(c.cvss) if c.cvss else '-' }}</td>
  <td>{{ (c.epss*100)|round|int ~ '%' if c.epss is not none else '-' }}</td>
  <td>{{ 'SIM' if c.in_kev else '-' }}</td></tr>
{% endfor %}
{% if not d.cve_stats.top %}<tr><td colspan="6" class="muted">Nenhum CVE correlacionado ainda.</td></tr>{% endif %}
</tbody></table>

<h2>9. Insights e prioridades</h2>
<ul>{% for i in d.insights if i %}<li>{{ i }}</li>{% endfor %}{% if not d.insights %}<li class="muted">Sem insights ainda — execute varreduras para consolidar a base.</li>{% endif %}</ul>

<div class="legal" style="margin-top:22px;">A segurança é dinâmica: novos CVEs surgem
   diariamente e a superfície muda. Este consolidado reflete o estado de {{ T.scope }}
   no momento da emissão e deve ser acompanhado de forma contínua, com reavaliação
   após as correções.</div>
<p class="muted small" style="margin-top:14px;">Documento confidencial de uso interno.
   Gerado automaticamente a partir dos dados de {{ T.scope }}.</p>
</body></html>"""
)


def render_consolidated_html(d: dict, mode: str = "consultoria") -> str:
    T = _terms(mode)
    matrix = d.get("matrix") or [[0] * 5 for _ in range(5)]
    risk_rows = [
        {"p": p, "cells": [
            {"n": matrix[p - 1][i - 1],
             "color": _score_color(p * i) if matrix[p - 1][i - 1] else "#e2e8f0"}
            for i in range(1, 6)]}
        for p in (5, 4, 3, 2, 1)
    ]
    sd = d.get("severity_dist", {})
    total = d.get("total_findings", 0) or 1
    crit_high = sd.get("critical", 0) + sd.get("high", 0)
    ld = d.get("level_dist", {}) or {}
    level_rows = [{"label": lbl, "color": col, "n": ld.get(key, 0)}
                  for key, lbl, col in _RISK_LEVELS if ld.get(key, 0)]
    kev = d.get("kev_count", 0)
    if crit_high:
        headline = ("Há exposição relevante que exige ação priorizada"
                    + (", em especial os itens com exploração ativa (KEV)." if kev else "."))
    elif sd.get("medium"):
        headline = "Sem achados críticos; há itens de severidade média a tratar no ciclo."
    else:
        headline = "Nenhum achado de alta severidade consolidado neste momento."
    return _CONSOLIDATED.render(
        d=d, T=T, p=d.get("program", {}), risk_rows=risk_rows,
        sev_color=_SEV_COLOR, sev_labels=_SEV, crit_high=crit_high,
        level_rows=level_rows, value_pt=_VALUE_PT, headline=headline,
        report_logo=d.get("report_logo"),
        pct=lambda k: round(100 * sd.get(k, 0) / total),
        now=datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC"),
    )
