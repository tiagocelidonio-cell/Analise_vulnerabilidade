import React, { useEffect, useState, useCallback } from "react";
import { api } from "./api.js";
import { captureTopologyPng } from "./topoImage.js";

// Cor da celula/nivel conforme o score (prob x impacto), 1..25.
function scoreColor(score) {
  if (score >= 20) return "#7f1d1d"; // critico
  if (score >= 15) return "#b91c1c"; // alto
  if (score >= 10) return "#c2410c"; // elevado
  if (score >= 5) return "#a16207";  // moderado
  return "#15803d";                  // baixo
}
function scoreLabel(s) {
  if (s >= 20) return "Crítico";
  if (s >= 15) return "Alto";
  if (s >= 10) return "Elevado";
  if (s >= 5) return "Moderado";
  return "Baixo";
}
const LEVELS = [
  { key: "critico", label: "Crítico", color: "#7f1d1d" },
  { key: "alto", label: "Alto", color: "#b91c1c" },
  { key: "elevado", label: "Elevado", color: "#c2410c" },
  { key: "moderado", label: "Moderado", color: "#a16207" },
  { key: "baixo", label: "Baixo", color: "#15803d" },
];
// Ciclo de vida do achado (espelha FINDING_STATUS do App.jsx).
const STATUS = [
  { k: "open", l: "Aberto", c: "#c2410c" },
  { k: "confirmed", l: "Confirmado", c: "#b91c1c" },
  { k: "in_progress", l: "Em correção", c: "#1c476b" },
  { k: "mitigated", l: "Mitigado", c: "#0d9488" },
  { k: "fixed", l: "Corrigido", c: "#15803d" },
  { k: "accepted", l: "Risco aceito", c: "#6b7280" },
  { k: "false_positive", l: "Falso-positivo", c: "#94a3b8" },
];
const STATUS_MAP = Object.fromEntries(STATUS.map((s) => [s.k, s]));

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

// --- KPI (tile de indicador, com medidor opcional) ---
function Kpi({ label, value, sub, color, tag, tagColor, gauge }) {
  return (
    <div className="kcard">
      {gauge != null && (
        <div className="gauge" style={{ "--p": Math.max(0, Math.min(100, gauge)), "--gc": color }}>
          <b style={{ color }}>{value}</b>
        </div>
      )}
      <div className="kl">{label}</div>
      <div className="kn" style={{ color: color || "var(--text)" }}>{value}</div>
      {sub && <div className="ks">{sub}</div>}
      {tag && <span className="ktag" style={{ background: (tagColor || "#7f1d1d") + "22", color: tagColor || "#b91c1c" }}>{tag}</span>}
    </div>
  );
}

// --- Rosca de distribuição por nível de risco ---
function Donut({ byLevel, total }) {
  let acc = 0;
  const segs = [];
  for (const l of LEVELS) {
    const n = byLevel[l.key] || 0;
    if (!n || !total) continue;
    const start = (acc / total) * 360;
    acc += n;
    const end = (acc / total) * 360;
    segs.push(`${l.color} ${start.toFixed(1)}deg ${end.toFixed(1)}deg`);
  }
  const bg = segs.length ? `conic-gradient(${segs.join(",")})` : "var(--line)";
  return (
    <div className="donutwrap">
      <div className="donut" style={{ background: bg }}>
        <div className="ctr"><b>{total}</b><span>Achados</span></div>
      </div>
      <div className="leg">
        {LEVELS.map((l) => {
          const n = byLevel[l.key] || 0;
          const pct = total ? Math.round((n / total) * 100) : 0;
          return (
            <div key={l.key} className="lr">
              <i style={{ background: l.color }} />
              <span className="nm">{l.label}</span>
              <span className="ct">{n}</span>
              <span className="pc">{pct}%</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// --- Área de tendência de exposição (SVG) ---
function TrendArea({ points }) {
  const W = 600, H = 120, pad = 6;
  const n = points.length;
  const max = Math.max(1, ...points);
  const xs = (i) => (n > 1 ? (i / (n - 1)) * W : W / 2);
  const ys = (v) => H - pad - (v / max) * (H - pad * 2);
  const line = points.map((v, i) => `${xs(i).toFixed(1)},${ys(v).toFixed(1)}`).join(" ");
  const area = `0,${H} ${line} ${W},${H}`;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none"
      style={{ width: "100%", height: 130, display: "block" }}>
      <defs>
        <linearGradient id="trendfill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.32" />
          <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <polygon points={area} fill="url(#trendfill)" />
      <polyline points={line} fill="none" stroke="var(--accent)" strokeWidth="2"
        vectorEffect="non-scaling-stroke" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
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
  const delta = (n, bad = true) => {
    if (!n) return <span className="muted">0</span>;
    const up = n > 0;
    const color = (up === bad) ? "#dc2626" : "#16a34a";
    return <span style={{ color, fontWeight: 700 }}>{up ? "+" : ""}{n}</span>;
  };

  const openCount = data.open_count ?? data.total;
  const unassigned = data.unassigned ?? 0;
  const mttr = data.mttr_days;
  const statusDist = data.status_dist || {};
  const maxStatus = Math.max(1, ...STATUS.map((s) => statusDist[s.k] || 0));
  const trendPts = snaps.slice(-16).map(expVal);

  return (
    <div className="dashwrap">
      {msg && <div className="err">{msg}</div>}
      {cfgOpen && <ReportConfig engagement={engagement} onClose={() => setCfgOpen(false)} />}

      {/* Cabeçalho */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 12, marginBottom: 14 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 24 }}>Painel de risco — {data.engagement.client_name}</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span>{data.engagement.name}{mon.enabled ? " · monitoramento contínuo ativo" : ""}</span>
            {(() => {
              const BV = { critical: ["Crítico", "#7f1d1d"], high: ["Alto", "#b91c1c"], medium: ["Médio", "#c2410c"], low: ["Baixo", "#15803d"] };
              const [lbl, col] = BV[data.engagement.business_value] || BV.medium;
              return <span className="vbadge" style={{ background: col }} title="Valor de negócio do ativo (Prioritize — Assign value)">◈ Valor: {lbl}</span>;
            })()}
          </div>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <button className="btn" onClick={load}>Atualizar</button>
          <button className="btn primary" onClick={() => setCfgOpen(true)}>📄 Gerar relatório</button>
        </div>
      </div>

      {/* Faixa de KPIs */}
      <div className="dgrid">
        <Kpi label="Score de risco" value={data.avg_score} color={scoreColor(data.avg_score)}
          gauge={(data.avg_score / 25) * 100} tag={scoreLabel(data.avg_score)} tagColor={scoreColor(data.avg_score)} />
        <Kpi label="Achados abertos" value={openCount} sub={`de ${data.total} no total`} />
        <Kpi label="Crítico + alto" value={critAlto} color={critAlto ? "#b91c1c" : undefined}
          sub={data.total ? `${Math.round((critAlto / data.total) * 100)}% do total` : "—"} />
        <Kpi label="Explorados (KEV)" value={data.kev_count} color={data.kev_count ? "#7f1d1d" : undefined}
          tag={data.kev_count ? "exploração ativa" : undefined} tagColor="#b91c1c" />
        <Kpi label="MTTR" value={mttr != null ? `${mttr}d` : "—"}
          sub={mttr != null ? "tempo médio de correção" : "sem correções ainda"} />
        <Kpi label="Sem responsáveis" value={unassigned} color={unassigned ? "#c2410c" : "#15803d"}
          sub={unassigned ? "atribuir dono" : "tudo atribuído"} />
      </div>

      {(data.sla_overdue > 0 || data.accept_expired > 0) && (
        <div className="info" style={{ marginTop: 12, borderColor: "#fca5a5", background: "#fef2f2",
          display: "flex", gap: 16, flexWrap: "wrap", alignItems: "center", fontSize: 13 }}>
          {data.sla_overdue > 0 && <span style={{ color: "#b91c1c", fontWeight: 700 }}>⏰ {data.sla_overdue} achado(s) com SLA vencido</span>}
          {data.sla_soon > 0 && <span className="muted">· {data.sla_soon} vencendo em breve</span>}
          {data.accept_expired > 0 && <span style={{ color: "#b45309", fontWeight: 700 }}>🔁 {data.accept_expired} aceite(s) de risco a revisar</span>}
          <span className="muted" style={{ fontSize: 12 }}>— veja a aba Remediação</span>
        </div>
      )}

      {/* Rosca + tendência */}
      <div className="dpanels">
        <div className="card2">
          <h3>Distribuição por nível de risco</h3>
          <Donut byLevel={data.by_level} total={data.total} />
        </div>
        <div className="card2">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
            <h3 style={{ margin: 0 }}>Tendência de exposição</h3>
            <div className="row" style={{ gap: 10, alignItems: "center" }}>
              <label className="check" style={{ fontSize: 12 }}>
                <input type="checkbox" checked={!!mon.enabled} onChange={(e) => setMon({ enabled: e.target.checked })} />
                Monitoramento
              </label>
              <select value={mon.interval_hours} onChange={(e) => setMon({ interval_hours: parseInt(e.target.value, 10) })}
                style={{ width: "auto", padding: "4px 8px", fontSize: 12 }}>
                <option value={24}>24 h</option><option value={72}>3 dias</option>
                <option value={168}>7 dias</option><option value={720}>30 dias</option>
              </select>
            </div>
          </div>
          {ch && !ch.first && (
            <div className="row" style={{ gap: 16, marginTop: 10, flexWrap: "wrap", fontSize: 13 }}>
              <span>Exposto/confirmado: {delta(ch.expostos_criticos)}</span>
              <span>Críticos: {delta(ch.criticos)}</span>
              <span>Total: {delta(ch.total)}</span>
              <span className="muted" style={{ fontSize: 11 }}>desde o ciclo anterior</span>
            </div>
          )}
          {trendPts.length >= 2 ? (
            <div style={{ marginTop: 12 }}>
              <TrendArea points={trendPts} />
              <div className="row" style={{ justifyContent: "space-between", fontSize: 11 }} >
                <span className="muted">há {trendPts.length} ciclos</span>
                <span className="muted">agora</span>
              </div>
            </div>
          ) : (
            <p className="muted" style={{ fontSize: 13, marginTop: 14 }}>
              A tendência aparece após o segundo ciclo. Ligue o monitoramento para acompanhar a exposição no tempo.
            </p>
          )}
        </div>
      </div>

      {/* Status do ciclo de vida + matriz */}
      <div className="dpanels" style={{ gridTemplateColumns: "1.05fr 1.6fr" }}>
        <div className="card2">
          <h3>Ciclo de vida dos achados</h3>
          <div className="statusbar">
            {STATUS.map((s) => {
              const n = statusDist[s.k] || 0;
              return (
                <div key={s.k} className="sb">
                  <span className="sbt">{s.l}</span>
                  <div className="track"><div className="fill" style={{ width: `${(n / maxStatus) * 100}%`, background: s.c }} /></div>
                  <span className="sbn">{n}</span>
                </div>
              );
            })}
          </div>
        </div>
        <div className="card2">
          <h3>Matriz de risco · probabilidade × impacto</h3>
          <RiskMatrix matrix={data.matrix} />
          <div className="legend" style={{ marginTop: 10 }}>
            {LEVELS.map((l) => (<span key={l.key} className="lg"><i style={{ background: l.color }} /> {l.label}</span>))}
          </div>
        </div>
      </div>

      {/* Fila de remediação priorizada */}
      <div className="card2" style={{ marginTop: 12 }}>
        <h3>Fila de remediação priorizada <span className="muted" style={{ fontWeight: 400, fontSize: 12 }}>· ordenada por risco (probabilidade × impacto)</span></h3>
        <table className="t">
          <thead><tr>
            <th>#</th><th>Risco</th><th>Alvo</th><th>CVE</th><th>CVSS</th><th>EPSS</th>
            <th>Explorado</th><th>Status</th><th>Nível</th>
          </tr></thead>
          <tbody>
            {data.top_risks.slice(0, 10).map((r, idx) => {
              const st = STATUS_MAP[r.status] || STATUS_MAP.open;
              const cve = (r.cve_ids || [])[0];
              return (
                <tr key={r.id || idx}>
                  <td className="mono">{idx + 1}</td>
                  <td><b>{r.title}</b></td>
                  <td className="muted">{r.target}</td>
                  <td>{cve
                    ? <a href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>{cve}</a>
                    : <span className="muted">—</span>}</td>
                  <td className="mono">{r.cvss != null ? r.cvss.toFixed(1) : "—"}</td>
                  <td className="mono">{r.epss != null ? r.epss.toFixed(2) : "—"}</td>
                  <td>{r.in_kev ? <span className="kevb">⚡ KEV</span> : <span className="muted">—</span>}</td>
                  <td><span className="sevpill" style={{ background: st.c }}>{st.l}</span></td>
                  <td><span className="sevpill" style={{ background: scoreColor(r.score) }}>{r.level[0].toUpperCase() + r.level.slice(1)}</span></td>
                </tr>
              );
            })}
            {data.top_risks.length === 0 && <tr><td colSpan={9} className="muted">Sem achados ainda.</td></tr>}
          </tbody>
        </table>
      </div>

      {/* Superfície de ataque */}
      <h3 style={{ margin: "20px 0 10px", fontSize: 13, letterSpacing: ".5px", color: "var(--muted)" }}>SUPERFÍCIE DE ATAQUE</h3>
      <div className="dgrid surf">
        <Kpi label="Domínios" value={sc.domains ?? "—"} />
        <Kpi label="Subdomínios" value={sc.subdomains ?? "—"} />
        <Kpi label="IPs" value={sc.ips ?? "—"} />
        <Kpi label="Serviços" value={sc.services ?? "—"} />
        <Kpi label="Serviços web" value={sc.web_services ?? "—"} />
        <Kpi label="E-mails" value={sc.emails ?? "—"} />
      </div>

      {/* Tecnologias + CVEs potenciais */}
      <div className="dpanels" style={{ marginTop: 12 }}>
        <div className="card2">
          <h3>Mapa de tecnologias</h3>
          {(surf?.tech_map || []).length === 0
            ? <p className="muted">Sem tecnologias ainda. Rode uma <b>Varredura Web</b> ou <b>Reconhecimento Web</b>.</p>
            : (
              <table className="t">
                <thead><tr><th>Categoria</th><th>Tecnologias</th><th>Hosts</th></tr></thead>
                <tbody>
                  {surf.tech_map.map((c) => (
                    <tr key={c.category}>
                      <td><b>{c.category}</b></td>
                      <td>{c.items.map((i) => i.tech).slice(0, 8).join(", ")}{c.items.length > 8 ? "…" : ""}</td>
                      <td className="mono">{c.items.reduce((a, i) => Math.max(a, i.count), 0)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
        </div>
        <div className="card2">
          <h3>⚡ CVEs potenciais <span className="muted" style={{ fontWeight: 400, fontSize: 12 }}>· por tecnologia</span></h3>
          {!rel ? <p className="muted">Carregando…</p>
            : (rel.matches || []).length === 0 ? (
              <p className="muted">
                Nenhum CVE recente casou com as tecnologias detectadas deste cliente.
                {" "}Baixe a base completa de CVEs e rode <b>Tecnologias</b>.
              </p>
            ) : (
              <>
                <div className="info" style={{ fontSize: 12, marginBottom: 8 }}>
                  <b>Exposição potencial</b> — {rel.matches.length} CVE(s) recente(s) afetam uma
                  tecnologia deste cliente. <b>Não é achado confirmado</b>: falta confirmar a <b>versão</b> do ativo.
                </div>
                <table className="t">
                  <thead><tr><th>Publicado</th><th>CVE</th><th>Sev</th><th>CVSS</th><th>Tecnologia</th></tr></thead>
                  <tbody>
                    {rel.matches.slice(0, 12).map((m) => {
                      const col = { critical: "#7f1d1d", high: "#b91c1c", medium: "#c2410c", low: "#a16207", info: "#334155" }[m.severity] || "#334155";
                      return (
                        <tr key={m.cve_id}>
                          <td className="muted" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{m.published ? m.published.slice(0, 10) : "—"}</td>
                          <td><a href={`https://nvd.nist.gov/vuln/detail/${m.cve_id}`} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>{m.cve_id}</a></td>
                          <td><span className="sevpill" style={{ background: col, fontSize: 10 }}>{m.severity.toUpperCase()}</span></td>
                          <td className="mono">{m.cvss != null ? m.cvss.toFixed(1) : "—"}</td>
                          <td style={{ fontSize: 12 }}>{(m.technologies || []).join(", ")}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                {rel.matches.length > 12 && (
                  <p className="muted" style={{ fontSize: 11, marginTop: 4 }}>+{rel.matches.length - 12} outros.</p>
                )}
              </>
            )}
        </div>
      </div>
    </div>
  );
}
