import React, { useEffect, useState, useCallback } from "react";
import { tr, trDyn } from "./i18n.js";
import Icon from "./Icon.jsx";
import { api } from "./api.js";
import { fmtDateTime } from "./branding.js";
import CustomDashboard from "./CustomDashboard.jsx";
import { terms } from "./terms.js";

const SEV = [
  { key: "critical", label: tr("Crítico"), color: "#7f1d1d" },
  { key: "high", label: tr("Alto"), color: "#b91c1c" },
  { key: "medium", label: tr("Médio"), color: "#c2410c" },
  { key: "low", label: tr("Baixo"), color: "#a16207" },
  { key: "info", label: "Info", color: "#64748b" },
];
const SEV_COLOR = Object.fromEntries(SEV.map((s) => [s.key, s.color]));
const fmtPct = (x) => (x == null ? "—" : `${Math.round(x * 100)}%`);

// KPI (tile de indicador).
function Kpi({ label, value, sub, color }) {
  return (
    <div className="kcard">
      <div className="kl">{label}</div>
      <div className="kn" style={{ color: color || "var(--text)" }}>{value}</div>
      {sub && <div className="ks">{sub}</div>}
    </div>
  );
}

// Rosca por severidade da base consolidada.
function SevDonut({ dist, total }) {
  let acc = 0;
  const segs = [];
  for (const s of SEV) {
    const n = dist[s.key] || 0;
    if (!n || !total) continue;
    const start = (acc / total) * 360;
    acc += n;
    const end = (acc / total) * 360;
    segs.push(`${s.color} ${start.toFixed(1)}deg ${end.toFixed(1)}deg`);
  }
  const bg = segs.length ? `conic-gradient(${segs.join(",")})` : "var(--line)";
  return (
    <div className="donutwrap">
      <div className="donut" style={{ background: bg }}>
        <div className="ctr"><b>{total}</b><span>{tr("Achados")}</span></div>
      </div>
      <div className="leg">
        {SEV.map((s) => {
          const n = dist[s.key] || 0;
          const pct = total ? Math.round((n / total) * 100) : 0;
          return (
            <div key={s.key} className="lr">
              <i style={{ background: s.color }} />
              <span className="nm">{s.label}</span>
              <span className="ct">{n}</span>
              <span className="pc">{pct}%</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default function Overview({ mode, onReport }) {
  const T = terms(mode);
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const [cveSt, setCveSt] = useState(null);
  const [recent, setRecent] = useState([]);
  const [rel, setRel] = useState(null);
  const [relAll, setRelAll] = useState(false);
  const [recentAll, setRecentAll] = useState(false);

  const load = useCallback(async () => {
    try { setD(await api.overview()); } catch (e) { setErr(e.message); }
  }, []);
  const loadCve = useCallback(async () => {
    try { setCveSt(await api.cveStatus()); } catch { /* ignore */ }
    try { setRecent((await api.cveRecent(30)).cves || []); } catch { /* ignore */ }
    try { setRel(await api.intelRelevant()); } catch { /* ignore */ }
  }, []);
  useEffect(() => { load(); loadCve(); }, [load, loadCve]);

  if (err) return <div className="err">{err}</div>;
  if (!d) return <div className="muted">{tr("Carregando visão geral…")}</div>;

  const critHigh = (d.severity_dist.critical || 0) + (d.severity_dist.high || 0);
  const maxBench = Math.max(1, ...d.benchmark.map((b) => b.clients));
  const cve = d.cve_stats || { distinct: 0, kev: 0, high_epss: 0, top: [], sources: "" };

  const relCounts = rel ? SEV.reduce((a, s) => {
    a[s.key] = rel.matches.filter((m) => m.severity === s.key).length; return a;
  }, {}) : {};
  const relShown = rel ? (relAll ? rel.matches : rel.matches.slice(0, 12)) : [];
  const recentShown = recentAll ? recent : recent.slice(0, 8);

  return (
    <div className="dashwrap">
      {/* Cabeçalho */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 12, marginBottom: 14 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 24 }}>{tr("Visão geral —")} {T.unitsAll}</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>{tr("Consolidação de risco e benchmarking da base")}</div>
        </div>
        <div className="row" style={{ gap: 8 }}>
          {onReport && <button className="btn primary" onClick={onReport}><Icon name="report" size={15} /> {tr("Gerar relatório")}</button>}
          <button className="btn" onClick={() => { load(); loadCve(); }}>{tr("Atualizar")}</button>
        </div>
      </div>

      {/* Faixa de KPIs */}
      <div className="dgrid">
        <Kpi label={T.unitsShort} value={d.total_clients} />
        <Kpi label={tr("Achados")} value={d.total_findings} />
        <Kpi label={tr("Crítico + alto")} value={critHigh} color={critHigh ? "#b91c1c" : undefined}
          sub={d.total_findings ? `${Math.round((critHigh / d.total_findings) * 100)}% ${tr("da base")}` : "—"} />
        <Kpi label={tr("CVEs distintos")} value={cve.distinct} />
        <Kpi label={tr("KEV (expl. ativa)")} value={cve.kev} color={cve.kev ? "#7f1d1d" : undefined}
          sub={cve.kev ? tr("prioridade máxima") : tr("nenhum")} />
        <Kpi label={tr("EPSS ≥ 50%")} value={cve.high_epss} color={cve.high_epss ? "#c2410c" : undefined}
          sub={tr("alta prob. de exploração")} />
      </div>

      {/* Painéis — personalizáveis (arraste/oculte, salvo no navegador) */}
      <CustomDashboard storageKey="overview" widgets={[
        { id: "insights", title: "Insights", wide: true, node: (
          d.insights.length > 0
            ? d.insights.map((t, i) => <p key={i} style={{ margin: "5px 0", fontSize: 14 }}>• {trDyn(t)}</p>)
            : <p className="muted">{tr("Sem insights ainda.")}</p>
        ) },
        { id: "sev", title: tr("Severidade na base"), node: (
          <>
            <SevDonut dist={d.severity_dist} total={d.total_findings} />
            <p className="muted" style={{ fontSize: 11, margin: "8px 0 0" }}>
              {tr("Severidade técnica dos achados (Crítico/Alto/Médio/Baixo/Info). Não é o nível de risco, que pesa probabilidade × impacto.")}
            </p>
          </>
        ) },
        { id: "topunits", title: T.topUnits, node: (
          <>
            <div className="muted" style={{ fontSize: 12, marginTop: -2, marginBottom: 8 }}>
              {tr("Ordenado por risco ponderado pelo valor de negócio")} {T.empresa ? tr("da unidade") : tr("do cliente")} {tr("(Prioritize).")}
            </div>
            <table className="t">
              <thead><tr><th>{T.Unit}</th><th>{tr("Valor")}</th><th>{tr("Achados")}</th><th>{tr("Crít/Alto")}</th><th>{tr("Score")}</th><th>{tr("Ponderado")}</th></tr></thead>
              <tbody>
                {d.top_clients.map((c, i) => {
                  const BV = { critical: [tr("Crítico"), "#7f1d1d"], high: [tr("Alto"), "#b91c1c"], medium: [tr("Médio"), "#c2410c"], low: [tr("Baixo"), "#15803d"] };
                  const [lbl, col] = BV[c.business_value] || BV.medium;
                  return (
                    <tr key={i}>
                      <td><b>{c.client}</b></td>
                      <td><span className="vbadge" style={{ background: col }}>{lbl}</span></td>
                      <td className="mono">{c.total}</td>
                      <td className="mono" style={{ color: c.crit_high ? "#b91c1c" : "inherit" }}>{c.crit_high}</td>
                      <td className="mono muted">{c.avg_score}</td>
                      <td className="mono"><b>{c.weighted_score != null ? c.weighted_score : c.avg_score}</b></td>
                    </tr>
                  );
                })}
                {d.top_clients.length === 0 && <tr><td colSpan={6} className="muted">{tr("Sem dados.")}</td></tr>}
              </tbody>
            </table>
          </>
        ) },
        { id: "relev", title: tr("Relevantes para a sua carteira"), wide: true, node: (
          !rel ? <p className="muted">{tr("Carregando…")}</p>
            : rel.matches.length === 0 ? (
              <p className="muted">
                {tr("Nenhum CVE recente casou com as tecnologias detectadas")}
                {rel.counts?.technologies ? ` — ${rel.counts.technologies} ${tr("tecnologias mapeadas")}` : ""}.
                {" "}{tr("Rode varreduras com")} <b>{tr("Tecnologias")}</b> {tr("e baixe a")} <b>{tr("base completa de CVEs")}</b> {tr("para ativar os alertas.")}
              </p>
            ) : (
              <>
                <div className="info" style={{ fontSize: 12, marginBottom: 8 }}>
                  <b>{tr("Exposição potencial")}</b> — {rel.counts.matches} {tr("CVE(s) recente(s) afetam uma tecnologia detectada em")} <b>{rel.counts.clients}</b> {T.unitParen}.
                  <b> {tr("Não é achado confirmado")}</b>{tr(": confirme a")} <b>{tr("versão")}</b> {tr("do ativo.")}
                </div>
                <div className="row" style={{ gap: 6, flexWrap: "wrap", marginBottom: 8 }}>
                  {SEV.filter((s) => relCounts[s.key]).map((s) => (
                    <span key={s.key} className="sevpill" style={{ background: s.color, fontSize: 11 }}>
                      {s.label}: {relCounts[s.key]}
                    </span>
                  ))}
                </div>
                <table className="t">
                  <thead><tr>
                    <th>{tr("Publicado")}</th><th>{tr("CVE")}</th><th>{tr("Sev")}</th><th>{tr("CVSS")}</th>
                    <th>{T.unitsShort}</th><th>{tr("Tecnologia")}</th><th>{tr("Match")}</th>
                  </tr></thead>
                  <tbody>
                    {relShown.map((m) => (
                      <tr key={m.cve_id}>
                        <td className="muted" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{m.published ? fmtDateTime(m.published) : "—"}</td>
                        <td><a href={`https://nvd.nist.gov/vuln/detail/${m.cve_id}`} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>{m.cve_id}</a></td>
                        <td><span className="sevpill" style={{ background: SEV_COLOR[m.severity] || "#64748b", fontSize: 10 }}>{m.severity.toUpperCase()}</span></td>
                        <td className="mono">{m.cvss != null ? m.cvss.toFixed(1) : "—"}</td>
                        <td style={{ fontSize: 12 }}>{m.clients.join(", ") || "—"}</td>
                        <td style={{ fontSize: 12 }}>{m.technologies.join(", ")}</td>
                        <td><span className="sevpill" style={{ background: m.confidence === "alta" ? "#15803d" : "#a16207", fontSize: 10 }}>{m.confidence === "alta" ? tr("produto") : tr("descrição")}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {rel.matches.length > 12 && (
                  <button className="btn" style={{ marginTop: 8, padding: "4px 11px" }}
                    onClick={() => setRelAll((v) => !v)}>
                    {relAll ? tr("▲ Mostrar só os 12 principais") : `▼ Mostrar todos (${rel.matches.length})`}
                  </button>
                )}
                <p className="muted" style={{ fontSize: 11, marginTop: 6 }}>
                  <b>{tr("produto")}</b> {tr("= o produto afetado bate com o CPE do CVE ·")} <b>{tr("descrição")}</b> {tr("= citado só na descrição. Ordenado por força do match e CVSS.")}
                </p>
              </>
            )
        ) },
        { id: "bench", title: tr("Vulnerabilidades mais comuns · benchmarking"), node: (
          <table className="t">
            <thead><tr><th>{tr("Categoria")}</th><th>{T.unitsShort}</th><th>{tr("Prev.")}</th><th>{tr("Ocorr.")}</th><th>{tr("Pior")}</th></tr></thead>
            <tbody>
              {d.benchmark.slice(0, 12).map((b, i) => (
                <tr key={i}>
                  <td><b>{trDyn(b.category)}</b>
                    <div className="bartrack" style={{ marginTop: 4 }}>
                      <div className="barfill" style={{ width: `${(b.clients / maxBench) * 100}%`,
                        background: SEV_COLOR[b.worst_severity] || "#64748b" }} /></div>
                  </td>
                  <td className="mono">{b.clients}</td><td className="mono">{b.prevalence}%</td><td className="mono">{b.occurrences}</td>
                  <td><span className="sevpill" style={{ background: SEV_COLOR[b.worst_severity] }}>{b.worst_severity.toUpperCase()}</span></td>
                </tr>
              ))}
              {d.benchmark.length === 0 && <tr><td colSpan={5} className="muted">{tr("Sem dados ainda.")}</td></tr>}
            </tbody>
          </table>
        ) },
        { id: "cvebase", title: tr("Base de CVEs · mais relevantes"), node: (
          <>
            <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
              {cve.distinct} {tr("CVEs ·")} {cve.kev} {tr("em KEV ·")} {cve.high_epss} {tr("com EPSS ≥ 50% · base local:")} <b>{cveSt?.count ?? "—"}</b>
              {cveSt?.last_updated && ` · atualizada ${fmtDateTime(cveSt.last_updated)}`}
              {d.kev_base?.fetched_at
                ? ` · ${tr("base KEV de")} ${fmtDateTime(d.kev_base.fetched_at)}`
                : ` · ${tr("base KEV não consultada")}`}
            </div>
            {d.cve_base && !d.cve_base.ready && (
              <div style={{ fontSize: 12, marginBottom: 6, color: "#b45309" }}>
                ⚠ {tr("Base de CVE vazia ou sem dados de versão: achados saem como “CVE não consultado”, não como “sem CVE”. Atualize a base.")}
              </div>
            )}
            {d.cve_base?.not_consulted > 0 && (
              <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
                {d.cve_base.not_consulted} {tr("serviço(s) sem consulta de CVE possível (ver motivo no achado).")}
              </div>
            )}
            <table className="t">
              <thead><tr><th>{tr("CVE")}</th><th>{T.unitsShort}</th><th>{tr("Prev.")}</th><th>{tr("CVSS")}</th><th>{tr("EPSS")}</th><th>{tr("KEV")}</th></tr></thead>
              <tbody>
                {cve.top.map((c) => (
                  <tr key={c.cve_id}>
                    <td><a href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`} target="_blank" rel="noreferrer"
                      style={{ color: "var(--accent)" }}>{c.cve_id}</a></td>
                    <td className="mono">{c.clients}</td><td className="mono">{c.prevalence}%</td>
                    <td className="mono">{c.cvss != null ? c.cvss.toFixed(1) : "—"}</td>
                    <td className="mono">{fmtPct(c.epss)}</td>
                    <td>{c.in_kev ? <span className="kevb"><Icon name="zap" size={11} /> {tr("KEV")}</span> : <span className="muted">—</span>}</td>
                  </tr>
                ))}
                {cve.top.length === 0 && <tr><td colSpan={6} className="muted">{tr("Nenhum CVE detectado ainda.")}</td></tr>}
              </tbody>
            </table>
          </>
        ) },
        { id: "recent", title: tr("CVEs recentes · feed de notícias"), wide: true, node: (
          recent.length === 0
            ? <p className="muted">{tr("Sem CVEs recentes. Baixe a base completa em")} <b>{tr("Administração › Base de CVEs")}</b>.</p>
            : (
              <>
                <table className="t">
                  <thead><tr><th>{tr("Publicado")}</th><th>{tr("CVE")}</th><th>{tr("Sev")}</th><th>{tr("CVSS")}</th><th>{tr("Descrição")}</th></tr></thead>
                  <tbody>
                    {recentShown.map((c) => (
                      <tr key={c.cve_id}>
                        <td className="muted" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{c.published ? fmtDateTime(c.published) : "—"}</td>
                        <td><a href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>{c.cve_id}</a></td>
                        <td><span className="sevpill" style={{ background: SEV_COLOR[c.severity] || "#64748b", fontSize: 10 }}>{c.severity.toUpperCase()}</span></td>
                        <td className="mono">{c.cvss != null ? c.cvss.toFixed(1) : "—"}</td>
                        <td style={{ fontSize: 12 }}>{(c.description || "").slice(0, 140)}{(c.description || "").length > 140 ? "…" : ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {recent.length > 8 && (
                  <button className="btn" style={{ marginTop: 8, padding: "4px 11px" }}
                    onClick={() => setRecentAll((v) => !v)}>
                    {recentAll ? tr("▲ Mostrar menos") : `▼ Mostrar todos (${recent.length})`}
                  </button>
                )}
              </>
            )
        ) },
      ]} />
    </div>
  );
}
