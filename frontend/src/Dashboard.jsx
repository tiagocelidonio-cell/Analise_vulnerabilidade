import React, { useEffect, useState, useCallback } from "react";
import { api } from "./api.js";
import CustomDashboard from "./CustomDashboard.jsx";
import { captureTopologyPng } from "./topoImage.js";

// Cor da celula/nivel conforme o score (prob x impacto), 1..25.
function scoreColor(score) {
  if (score >= 20) return "#7f1d1d"; // critico
  if (score >= 15) return "#b91c1c"; // alto
  if (score >= 10) return "#c2410c"; // elevado
  if (score >= 5) return "#a16207";  // moderado
  return "#15803d";                  // baixo
}
const LEVELS = [
  { key: "critico", label: "Crítico", color: "#7f1d1d" },
  { key: "alto", label: "Alto", color: "#b91c1c" },
  { key: "elevado", label: "Elevado", color: "#c2410c" },
  { key: "moderado", label: "Moderado", color: "#a16207" },
  { key: "baixo", label: "Baixo", color: "#15803d" },
];

function RiskMatrix({ matrix }) {
  // matrix[prob-1][impact-1] = contagem. Probabilidade cresce para cima.
  const probs = [5, 4, 3, 2, 1];
  const impacts = [1, 2, 3, 4, 5];
  return (
    <div className="matrixWrap">
      <div className="axisY">Probabilidade →</div>
      <table className="matrix">
        <tbody>
          {probs.map((p) => (
            <tr key={p}>
              <th className="axisN">{p}</th>
              {impacts.map((i) => {
                const n = matrix[p - 1][i - 1];
                const score = p * i;
                return (
                  <td key={i} style={{ background: n ? scoreColor(score) : "#0d1526" }}
                      title={`Prob ${p} x Impacto ${i} = ${score}`}>
                    {n > 0 ? n : ""}
                  </td>
                );
              })}
            </tr>
          ))}
          <tr>
            <th></th>
            {impacts.map((i) => <th key={i} className="axisN">{i}</th>)}
          </tr>
        </tbody>
      </table>
      <div className="axisX">Impacto →</div>
    </div>
  );
}

const SEV_OPTS = [
  { v: "info", l: "Tudo (inclui informativos)" },
  { v: "low", l: "Baixo ou acima" },
  { v: "medium", l: "Médio ou acima" },
  { v: "high", l: "Alto ou acima" },
  { v: "critical", l: "Só crítico" },
];

function ReportConfig({ engagement, onClose }) {
  const [opt, setOpt] = useState({
    min_sev: "info", methodology: true, matrix: true, targets: true, evidence: true,
    topology_image: true,
  });
  const [busy, setBusy] = useState("");
  const [note, setNote] = useState("");
  const set = (k, v) => setOpt((o) => ({ ...o, [k]: v }));
  const chk = (k, label) => (
    <label className="check"><input type="checkbox" checked={opt[k]}
      onChange={(e) => set(k, e.target.checked)} /> {label}</label>
  );

  // Se "incluir topologia" está marcado, captura o desenho e envia ao servidor
  // antes de abrir o relatório; depois navega para a URL (preview ou PDF).
  async function open(kind) {
    setNote("");
    try {
      if (opt.topology_image) {
        setBusy(kind);
        const data = await api.topology(engagement.id);
        const png = await captureTopologyPng(data);
        await api.saveTopologyImage(engagement.id, png || "");
        if (!png) setNote("Sem dados de topologia — o relatório sai sem o desenho.");
      }
      const url = kind === "pdf"
        ? api.reportPdfUrl(engagement.id, opt)
        : api.reportHtmlUrl(engagement.id, opt);
      window.open(url, kind === "pdf" ? "_self" : "_blank");
    } catch (e) {
      setNote(`Falha: ${e.message}`);
    } finally { setBusy(""); }
  }

  return (
    <div className="modalOverlay" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modalHead">
          <h2 style={{ margin: 0 }}>Configurar relatório</h2>
          <button className="btn" onClick={onClose}>✕</button>
        </div>
        <label className="muted" style={{ fontSize: 12 }}>Severidade mínima a incluir</label>
        <select value={opt.min_sev} onChange={(e) => set("min_sev", e.target.value)}>
          {SEV_OPTS.map((s) => <option key={s.v} value={s.v}>{s.l}</option>)}
        </select>
        <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 6 }}>
          {chk("methodology", "Incluir introdução / metodologia / aviso legal")}
          {chk("matrix", "Incluir matriz de risco")}
          {chk("targets", "Incluir seção de alvos identificados")}
          {chk("evidence", "Incluir evidências (saída bruta)")}
          {chk("topology_image", "Incluir desenho da topologia")}
        </div>
        {note && <div className="info" style={{ marginTop: 8 }}>{note}</div>}
        <div className="modalFoot">
          <button className="btn" disabled={!!busy} onClick={() => open("html")}>
            {busy === "html" ? "Preparando…" : "Preview"}</button>
          <button className="btn primary" disabled={!!busy} onClick={() => open("pdf")}>
            {busy === "pdf" ? "Preparando…" : "Baixar PDF"}</button>
        </div>
      </div>
    </div>
  );
}

export default function Dashboard({ engagement }) {
  const [data, setData] = useState(null);
  const [surf, setSurf] = useState(null);
  const [rel, setRel] = useState(null);
  const [trend, setTrend] = useState(null);
  const [msg, setMsg] = useState("");
  const [cfgOpen, setCfgOpen] = useState(false);

  const load = useCallback(async () => {
    try { setData(await api.risk(engagement.id)); }
    catch (e) { setMsg(e.message); }
    try { setSurf(await api.surface(engagement.id)); } catch { /* ignore */ }
    try { setRel(await api.engagementRelevantCves(engagement.id)); } catch { /* ignore */ }
    try { setTrend(await api.trend(engagement.id)); } catch { /* ignore */ }
  }, [engagement.id]);

  async function setMon(patch) {
    const m = trend?.monitor || { enabled: false, interval_hours: 168 };
    const body = { enabled: m.enabled, interval_hours: m.interval_hours, ...patch };
    try { await api.setMonitor(engagement.id, body); setTrend(await api.trend(engagement.id)); }
    catch (e) { setMsg(e.message); }
  }

  useEffect(() => { load(); }, [load]);

  if (!data) return <div className="muted">Carregando risco…</div>;

  const critAlto = (data.by_level.critico || 0) + (data.by_level.alto || 0);
  const sc = surf?.counts || {};

  const snaps = trend?.snapshots || [];
  const ch = trend?.changed;
  const mon = trend?.monitor || { enabled: false, interval_hours: 168 };
  const expVal = (s) => ((s.counts.exposure || {}).confirmado || 0) + ((s.counts.exposure || {}).exposto || 0);
  const maxExp = Math.max(1, ...snaps.map(expVal));
  const delta = (n, bad = true) => {
    if (!n) return <span className="muted">0</span>;
    const up = n > 0;
    const color = (up === bad) ? "#dc2626" : "#16a34a";
    return <span style={{ color, fontWeight: 700 }}>{up ? "+" : ""}{n}</span>;
  };

  const widgets = [
    {
      id: "ctem", title: "Tendência de exposição", wide: true, node: (
        <div>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
            <label className="check" style={{ fontSize: 13 }}>
              <input type="checkbox" checked={!!mon.enabled} onChange={(e) => setMon({ enabled: e.target.checked })} />
              Monitoramento contínuo
            </label>
            <div className="row" style={{ gap: 8, alignItems: "center" }}>
              <span className="muted" style={{ fontSize: 12 }}>Reavaliar a cada</span>
              <select value={mon.interval_hours} onChange={(e) => setMon({ interval_hours: parseInt(e.target.value, 10) })}
                style={{ width: "auto", padding: "4px 8px", fontSize: 13 }}>
                <option value={24}>24 h</option><option value={72}>3 dias</option>
                <option value={168}>7 dias</option><option value={720}>30 dias</option>
              </select>
            </div>
          </div>
          {ch && !ch.first && (
            <div className="row" style={{ gap: 20, marginTop: 12, flexWrap: "wrap", fontSize: 14 }}>
              <span>Confirmado+Exposto: {delta(ch.expostos_criticos)}</span>
              <span>Críticos: {delta(ch.criticos)}</span>
              <span>Confirmados: {delta(ch.confirmado)}</span>
              <span>Total: {delta(ch.total)}</span>
              <span className="muted" style={{ fontSize: 12 }}>desde o ciclo anterior</span>
            </div>
          )}
          {snaps.length >= 2 ? (
            <div className="row" style={{ alignItems: "flex-end", gap: 6, height: 90, marginTop: 14 }}>
              {snaps.slice(-16).map((s, i) => (
                <div key={i} title={`${new Date(s.at).toLocaleDateString()} · exposto/confirmado: ${expVal(s)}`}
                  style={{ flex: 1, background: "var(--accent)", opacity: 0.85, borderRadius: "3px 3px 0 0",
                    height: `${Math.max(4, (expVal(s) / maxExp) * 86)}px` }} />
              ))}
            </div>
          ) : (
            <p className="muted" style={{ fontSize: 13, marginTop: 12 }}>
              A tendência aparece após o segundo ciclo. Ligue o monitoramento para acompanhar a exposição no tempo.
            </p>
          )}
        </div>
      ),
    },
    {
      id: "surface", title: "Superfície de ataque", wide: true, node: (
        <div className="kpis" style={{ margin: 0, flexWrap: "wrap" }}>
          <div className="kpi"><div className="n">{sc.domains ?? "—"}</div><div className="l">DOMÍNIOS</div></div>
          <div className="kpi"><div className="n">{sc.subdomains ?? "—"}</div><div className="l">SUBDOMÍNIOS</div></div>
          <div className="kpi"><div className="n">{sc.ips ?? "—"}</div><div className="l">IPs</div></div>
          <div className="kpi"><div className="n">{sc.services ?? "—"}</div><div className="l">SERVIÇOS</div></div>
          <div className="kpi"><div className="n">{sc.web_services ?? "—"}</div><div className="l">SERVIÇOS WEB</div></div>
          <div className="kpi"><div className="n">{sc.emails ?? "—"}</div><div className="l">E-MAILS</div></div>
        </div>
      ),
    },
    {
      id: "techmap", title: "Mapa de tecnologias", wide: true, node: (
        (surf?.tech_map || []).length === 0
          ? <p className="muted">Sem tecnologias ainda. Rode uma <b>Varredura Web</b> ou <b>Reconhecimento Web</b>.</p>
          : (
            <table className="t">
              <thead><tr><th>Categoria</th><th>Tecnologias</th><th>Hosts</th></tr></thead>
              <tbody>
                {surf.tech_map.map((c) => (
                  <tr key={c.category}>
                    <td><b>{c.category}</b></td>
                    <td>{c.items.map((i) => i.tech).slice(0, 8).join(", ")}{c.items.length > 8 ? "…" : ""}</td>
                    <td>{c.items.reduce((a, i) => Math.max(a, i.count), 0)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
      ),
    },
    {
      id: "potential", title: "⚡ CVEs potenciais (por tecnologia)", wide: true, node: (
        !rel ? <p className="muted">Carregando…</p>
          : (rel.matches || []).length === 0 ? (
            <p className="muted">
              Nenhum CVE recente casou com as tecnologias detectadas deste cliente.
              {" "}(Baixe a base completa de CVEs e rode <b>Tecnologias</b>.)
            </p>
          ) : (
            <>
              <div className="info" style={{ fontSize: 12, marginBottom: 8 }}>
                <b>Exposição potencial</b> — {rel.matches.length} CVE(s) recente(s) afetam uma
                tecnologia deste cliente. <b>Não é achado confirmado</b>: o produto tem CVE novo,
                mas falta confirmar a <b>versão</b> do ativo (por isso não aparece nos Achados).
              </div>
              <table className="t">
                <thead><tr><th>Publicado</th><th>CVE</th><th>Sev</th><th>CVSS</th><th>Tecnologia</th><th>Match</th></tr></thead>
                <tbody>
                  {rel.matches.slice(0, 15).map((m) => {
                    const col = { critical: "#7f1d1d", high: "#b91c1c", medium: "#c2410c", low: "#a16207", info: "#334155" }[m.severity] || "#334155";
                    return (
                      <tr key={m.cve_id}>
                        <td className="muted" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{m.published ? m.published.slice(0, 10) : "—"}</td>
                        <td><a href={`https://nvd.nist.gov/vuln/detail/${m.cve_id}`} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>{m.cve_id}</a></td>
                        <td><span className="pill" style={{ background: col, fontSize: 10 }}>{m.severity.toUpperCase()}</span></td>
                        <td>{m.cvss != null ? m.cvss.toFixed(1) : "—"}</td>
                        <td style={{ fontSize: 12 }}>{(m.technologies || []).join(", ")}</td>
                        <td><span className="pill" style={{ background: m.confidence === "alta" ? "#15803d" : "#a16207", fontSize: 10 }}>{m.confidence === "alta" ? "produto" : "descrição"}</span></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {rel.matches.length > 15 && (
                <p className="muted" style={{ fontSize: 11, marginTop: 4 }}>+{rel.matches.length - 15} outros.</p>
              )}
            </>
          )
      ),
    },
    {
      id: "kpis", title: "Indicadores", wide: true, node: (
        <div className="kpis" style={{ margin: 0 }}>
          <div className="kpi"><div className="n">{data.total}</div><div className="l">ACHADOS</div></div>
          <div className="kpi"><div className="n" style={{ color: "#b91c1c" }}>{critAlto}</div><div className="l">CRÍTICO + ALTO</div></div>
          <div className="kpi"><div className="n" style={{ color: "#7f1d1d" }}>{data.kev_count}</div><div className="l">EXPLORADOS (KEV)</div></div>
          <div className="kpi"><div className="n" style={{ color: scoreColor(data.avg_score) }}>{data.avg_score}</div><div className="l">SCORE MÉDIO</div></div>
        </div>
      ),
    },
    {
      id: "matrix", title: "Matriz de risco (probabilidade × impacto)", node: (
        <>
          <RiskMatrix matrix={data.matrix} />
          <div className="legend">
            {LEVELS.map((l) => (<span key={l.key} className="lg"><i style={{ background: l.color }} /> {l.label}</span>))}
          </div>
        </>
      ),
    },
    {
      id: "dist", title: "Distribuição por nível", node: (
        LEVELS.map((l) => {
          const n = data.by_level[l.key] || 0;
          const pct = data.total ? Math.round((n / data.total) * 100) : 0;
          return (
            <div key={l.key} className="bar">
              <span className="barlabel">{l.label}</span>
              <div className="bartrack"><div className="barfill" style={{ width: `${pct}%`, background: l.color }} /></div>
              <span className="barn">{n}</span>
            </div>
          );
        })
      ),
    },
    {
      id: "toprisks", title: "Top 10 riscos priorizados", wide: true, node: (
        <table className="t">
          <thead><tr><th>#</th><th>Risco</th><th>Alvo</th><th>CVEs</th><th>Prob.</th><th>Impacto</th><th>Score</th><th>Nível</th></tr></thead>
          <tbody>
            {data.top_risks.map((r, idx) => (
              <tr key={r.id || idx}>
                <td>{idx + 1}</td><td>{r.title}</td><td>{r.target}</td>
                <td>{r.cve_ids && r.cve_ids.length
                  ? r.cve_ids.slice(0, 3).join(", ") + (r.cve_ids.length > 3 ? ` +${r.cve_ids.length - 3}` : "")
                  : "—"}</td>
                <td>{r.probability}</td><td>{r.impact}</td><td><b>{r.score}</b></td>
                <td><span className="pill" style={{ background: scoreColor(r.score) }}>{r.level.toUpperCase()}</span></td>
              </tr>
            ))}
            {data.top_risks.length === 0 && <tr><td colSpan={8} className="muted">Sem achados ainda.</td></tr>}
          </tbody>
        </table>
      ),
    },
  ];

  const actions = (
    <>
      <button className="btn" onClick={load}>Atualizar</button>
      <button className="btn primary" onClick={() => setCfgOpen(true)}>📄 Gerar relatório</button>
    </>
  );

  return (
    <>
      {msg && <div className="err">{msg}</div>}
      {cfgOpen && <ReportConfig engagement={engagement} onClose={() => setCfgOpen(false)} />}
      <CustomDashboard storageKey={`dash_client_v1`} widgets={widgets} actions={actions}
        title={`Painel de risco — ${data.engagement.client_name}`}
        subtitle={data.engagement.name} />
    </>
  );
}
