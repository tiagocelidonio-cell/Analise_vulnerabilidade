import React, { useEffect, useState, useCallback } from "react";
import { tr } from "./i18n.js";
import Icon from "./Icon.jsx";
import { api } from "./api.js";
import { captureTopologyPng } from "./topoImage.js";
import CustomDashboard from "./CustomDashboard.jsx";

// Cor da celula/nivel conforme o score (prob x impacto), 1..25.
function scoreColor(score) {
  if (score >= 20) return "#7f1d1d"; // critico
  if (score >= 15) return "#b91c1c"; // alto
  if (score >= 10) return "#c2410c"; // elevado
  if (score >= 5) return "#a16207";  // moderado
  return "#15803d";                  // baixo
}
function scoreLabel(s) {
  if (s >= 20) return tr("Crítico");
  if (s >= 15) return tr("Alto");
  if (s >= 10) return tr("Elevado");
  if (s >= 5) return tr("Moderado");
  return tr("Baixo");
}
const LEVELS = [
  { key: "critico", label: tr("Crítico"), color: "#7f1d1d" },
  { key: "alto", label: tr("Alto"), color: "#b91c1c" },
  { key: "elevado", label: tr("Elevado"), color: "#c2410c" },
  { key: "moderado", label: tr("Moderado"), color: "#a16207" },
  { key: "baixo", label: tr("Baixo"), color: "#15803d" },
];
// Formata o prazo de SLA de um item da fila. O ESTADO (overdue/soon/none) vem do
// backend (sla.py) e manda — o painel não redecide; só conta os dias para o
// texto, com a MESMA conta da aba Remediação (Math.round sobre data+hora) e os
// mesmos tokens de tradução. Sem prazo (fixed/false_positive => state "none"),
// mostra "—".
function slaCell(due, state) {
  if (!due || !state || state === "none") return { text: "—", color: "var(--muted)" };
  const days = Math.round((new Date(due) - Date.now()) / 86400000);
  if (state === "overdue")
    return days >= 0
      ? { text: tr("venceu hoje"), color: "var(--danger)" }
      : { text: `${tr("vencido há")} ${-days}${tr("d")}`, color: "var(--danger)" };
  if (state === "soon")
    return days <= 0
      ? { text: tr("vence hoje"), color: "#b45309" }
      : { text: `${tr("vence em")} ${days}${tr("d")}`, color: "#b45309" };
  return { text: `${Math.max(0, days)}${tr("d restantes")}`, color: "var(--muted)" };
}
// Ciclo de vida do achado (espelha FINDING_STATUS do App.jsx).
const STATUS = [
  { k: "open", l: tr("Aberto"), c: "#c2410c" },
  { k: "confirmed", l: tr("Confirmado"), c: "#b91c1c" },
  { k: "in_progress", l: tr("Em correção"), c: "#475569" },
  { k: "mitigated", l: tr("Mitigado"), c: "#0d9488" },
  { k: "fixed", l: tr("Corrigido"), c: "#15803d" },
  { k: "accepted", l: tr("Risco aceito"), c: "#6b7280" },
  { k: "false_positive", l: tr("Falso-positivo"), c: "#94a3b8" },
];
const STATUS_MAP = Object.fromEntries(STATUS.map((s) => [s.k, s]));
// Rótulo legível da frequência de monitoramento (horas -> dias/horas).
function freqLabel(h) {
  if (!h) return "";
  if (h % 24 === 0) { const d = h / 24; return d + " " + (d === 1 ? tr("dia") : tr("dias")); }
  return h + " h";
}
// nível de risco (backend manda a chave minúscula: critico/alto/...) -> rótulo traduzido
const LEVEL_MAP = Object.fromEntries(LEVELS.map((l) => [l.key, l.label]));

function RiskMatrix({ matrix }) {
  // matrix[prob-1][impact-1] = contagem. Probabilidade cresce para cima.
  const probs = [5, 4, 3, 2, 1];
  const impacts = [1, 2, 3, 4, 5];
  return (
    <div className="matrixWrap">
      <div className="axisY">{tr("Probabilidade →")}</div>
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
      <div className="axisX">{tr("Impacto →")}</div>
    </div>
  );
}

// --- KPI (tile de indicador, com medidor opcional) ---
function Kpi({ label, value, sub, color, tag, tagColor, gauge, muted }) {
  return (
    <div className="kcard">
      {gauge != null && (
        <div className="gauge" style={{ "--p": Math.max(0, Math.min(100, gauge)), "--gc": color }}>
          <b style={{ color }}>{value}</b>
        </div>
      )}
      <div className="kl">{label}</div>
      <div className="kn" style={muted
        ? { color: "var(--muted)", fontSize: 15, fontWeight: 600, lineHeight: 1.3 }
        : { color: color || "var(--text)" }}>{value}</div>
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
        <div className="ctr"><b>{total}</b><span>{tr("Achados")}</span></div>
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

// Severidades (para as barras empilhadas estilo Tenable).
const SEVS = [
  { k: "critical", l: tr("Crítico"), c: "#7f1d1d" },
  { k: "high", l: tr("Alto"), c: "#b91c1c" },
  { k: "medium", l: tr("Médio"), c: "#c2410c" },
  { k: "low", l: tr("Baixo"), c: "#a16207" },
  { k: "info", l: "Info", c: "#334155" },
];
const SEV_W = { critical: 1000, high: 100, medium: 10, low: 1, info: 0.01 };

// --- Barras horizontais empilhadas por severidade (Top hosts / Top vulnerabilidades) ---
function SevBars({ rows, labelKey }) {
  const max = Math.max(1, ...rows.map((r) => r.total));
  return (
    <div className="sevbars">
      {rows.map((r, i) => (
        <div className="sbar" key={r[labelKey] + i}>
          <span className="sbl" title={r[labelKey]}>{r[labelKey]}</span>
          <div className="sbtrack">
            {SEVS.map((s) => (r[s.k] > 0 ? (
              <div key={s.k} className="sbseg" style={{ width: `${(r[s.k] / max) * 100}%`, background: s.c }}
                title={`${s.l}: ${r[s.k]}`} />
            ) : null))}
          </div>
          <span className="sbnum">{r.total}</span>
        </div>
      ))}
      <div className="sblegend">
        {SEVS.map((s) => <span key={s.k} className="sblgi"><i style={{ background: s.c }} /> {s.l}</span>)}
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
  { v: "info", l: tr("Tudo (inclui informativos)") },
  { v: "low", l: tr("Baixo ou acima") },
  { v: "medium", l: tr("Médio ou acima") },
  { v: "high", l: tr("Alto ou acima") },
  { v: "critical", l: tr("Só crítico") },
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
        if (!png) setNote(tr("Sem dados de topologia — o relatório sai sem o desenho."));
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
          <h2 style={{ margin: 0 }}>{tr("Configurar relatório")}</h2>
          <button className="iconbtn" onClick={onClose} aria-label={tr("Fechar")}><Icon name="close" size={18} /></button>
        </div>
        <label className="muted" style={{ fontSize: 12 }}>{tr("Severidade mínima a incluir")}</label>
        <select value={opt.min_sev} onChange={(e) => set("min_sev", e.target.value)}>
          {SEV_OPTS.map((s) => <option key={s.v} value={s.v}>{s.l}</option>)}
        </select>
        <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 6 }}>
          {chk("methodology", tr("Incluir introdução / metodologia / aviso legal"))}
          {chk("matrix", tr("Incluir matriz de risco"))}
          {chk("targets", tr("Incluir seção de alvos identificados"))}
          {chk("evidence", tr("Incluir evidências (saída bruta)"))}
          {chk("topology_image", tr("Incluir desenho da topologia"))}
        </div>
        {note && <div className="info" style={{ marginTop: 8 }}>{note}</div>}
        <div className="modalFoot">
          <button className="btn" disabled={!!busy} onClick={() => open("html")}>
            {busy === "html" ? tr("Preparando…") : tr("Preview")}</button>
          <button className="btn primary" disabled={!!busy} onClick={() => open("pdf")}>
            {busy === "pdf" ? tr("Preparando…") : tr("Baixar PDF")}</button>
        </div>
      </div>
    </div>
  );
}

export default function Dashboard({ engagement, mode }) {
  const empresa = mode === "empresa";
  const [data, setData] = useState(null);
  const [surf, setSurf] = useState(null);
  const [rel, setRel] = useState(null);
  const [trend, setTrend] = useState(null);
  const [finds, setFinds] = useState(null);
  const [msg, setMsg] = useState("");
  const [cfgOpen, setCfgOpen] = useState(false);

  const load = useCallback(async () => {
    try { setData(await api.risk(engagement.id)); }
    catch (e) { setMsg(e.message); }
    try { setSurf(await api.surface(engagement.id)); } catch { /* ignore */ }
    try { setRel(await api.engagementRelevantCves(engagement.id)); } catch { /* ignore */ }
    try { setTrend(await api.trend(engagement.id)); } catch { /* ignore */ }
    try { setFinds(await api.listFindings(engagement.id)); } catch { /* ignore */ }
  }, [engagement.id]);

  async function setMon(patch) {
    const m = trend?.monitor || { enabled: false, interval_hours: null, collectors: [] };
    // REQ-05 "sem valor inicial": NÃO assume 7 dias. Mantém o que estiver (pode
    // ser null) e só muda o que o patch trouxer — a API recusa ligar sem os dois.
    const body = {
      enabled: m.enabled,
      interval_hours: m.interval_hours ?? null,
      collectors: m.collectors || [],
      ...patch,
    };
    try { await api.setMonitor(engagement.id, body); setTrend(await api.trend(engagement.id)); }
    catch (e) { setMsg(e.message); }
  }

  // REQ-05: liga/desliga um coletor do conteúdo monitorado (sem mexer no resto).
  function toggleMonCol(id) {
    const cur = new Set((trend?.monitor?.collectors) || []);
    if (cur.has(id)) cur.delete(id); else cur.add(id);
    setMon({ collectors: Array.from(cur) });
  }

  useEffect(() => { load(); }, [load]);

  if (!data) return <div className="muted">{tr("Carregando risco…")}</div>;

  const critAlto = (data.by_level.critico || 0) + (data.by_level.alto || 0);
  const sc = surf?.counts || {};

  const snaps = trend?.snapshots || [];
  const ch = trend?.changed;
  const mon = trend?.monitor || { enabled: false, interval_hours: null, collectors: [], autopaused: false };
  const expVal = (s) => ((s.counts.exposure || {}).confirmado || 0) + ((s.counts.exposure || {}).exposto || 0);
  const delta = (n, bad = true) => {
    if (!n) return <span className="muted">0</span>;
    const up = n > 0;
    const color = (up === bad) ? "#dc2626" : "#16a34a";
    return <span style={{ color, fontWeight: 700 }}>{up ? "+" : ""}{n}</span>;
  };

  // Agrega os achados por host e por vulnerabilidade para as barras empilhadas.
  const fl = finds || [];
  const hostMap = {};
  const vulnMap = {};
  for (const f of fl) {
    const t = f.target || "—";
    const h = hostMap[t] || (hostMap[t] = { host: t, critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0, w: 0 });
    if (h[f.severity] != null) h[f.severity]++;
    h.total++; h.w += (SEV_W[f.severity] || 0);
    const vk = f.title || "—";
    const v = vulnMap[vk] || (vulnMap[vk] = { vuln: vk, critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0, w: 0 });
    if (v[f.severity] != null) v[f.severity]++;
    v.total++; v.w += (SEV_W[f.severity] || 0);
  }
  const topHosts = Object.values(hostMap).sort((a, b) => b.w - a.w || b.total - a.total).slice(0, 10);
  const topVulns = Object.values(vulnMap).sort((a, b) => b.w - a.w || b.total - a.total).slice(0, 10);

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
          <h1 style={{ margin: 0, fontSize: 24 }}>{tr("Painel de risco —")} {data.engagement.client_name}</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span>{data.engagement.name}{mon.enabled ? tr(" · monitoramento contínuo ativo") : ""}</span>
          </div>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <button className="btn" onClick={load}>{tr("Atualizar")}</button>
          <button className="btn primary" onClick={() => setCfgOpen(true)}><Icon name="report" size={15} /> {tr("Gerar relatório")}</button>
        </div>
      </div>

      {/* Faixa de KPIs */}
      <div className="dgrid">
        <Kpi label={tr("Score de risco")} value={data.avg_score} color={scoreColor(data.avg_score)}
          gauge={(data.avg_score / 25) * 100} tag={scoreLabel(data.avg_score)} tagColor={scoreColor(data.avg_score)} />
        <Kpi label={tr("Achados abertos")} value={openCount} sub={`${tr("de")} ${data.total} ${tr("no total")}`} />
        <Kpi label={tr("Crítico + alto")} value={critAlto} color={critAlto ? "var(--danger)" : undefined}
          sub={data.total ? `${Math.round((critAlto / data.total) * 100)}% ${tr("do total")}` : "—"} />
        <Kpi label={tr("SLA vencido")} value={data.sla_overdue} color={data.sla_overdue ? "var(--danger)" : "#15803d"}
          sub={data.sla_soon ? `+${data.sla_soon} ${tr("vencendo em breve")}` : tr("nada vencendo")} />
        <Kpi label={tr("Explorados (KEV)")} value={data.kev_count} color={data.kev_count ? "#7f1d1d" : undefined}
          tag={data.kev_count ? tr("exploração ativa") : undefined} tagColor="#b91c1c" />
        {/* Cobertura: sem cálculo real ainda — indicador fixo "Sem informações",
            nunca estimado por nº de scans/achados (REQ: dado real ou nada). */}
        <Kpi label={tr("Cobertura")} value={tr("Sem informações")} muted
          sub={tr("superfície varrida")} />
        <Kpi label="MTTR" value={mttr != null ? `${mttr}d` : "—"}
          sub={mttr != null ? tr("tempo médio de correção") : tr("sem correções ainda")} />
        <Kpi label={tr("Sem responsáveis")} value={unassigned} color={unassigned ? "#c2410c" : "#15803d"}
          sub={unassigned ? tr("atribuir dono") : tr("tudo atribuído")} />
      </div>

      {/* SLA agora é tile na faixa do topo; o aviso cobre só o aceite de risco a
          revisar, para não repetir o mesmo número. */}
      {data.accept_expired > 0 && (
        <div className="info" style={{ marginTop: 12, borderColor: "#fca5a5", background: "#fef2f2",
          display: "flex", gap: 16, flexWrap: "wrap", alignItems: "center", fontSize: 13 }}>
          <span style={{ color: "#b45309", fontWeight: 700 }}>🔁 {data.accept_expired} {tr("aceite(s) de risco a revisar")}</span>
          <span className="muted" style={{ fontSize: 12 }}>{tr("— reaberto(s) automaticamente no vencimento; veja a aba Remediação")}</span>
        </div>
      )}
      {/* REQ-06: aviso 7 dias antes do vencimento do aceite de risco. */}
      {data.accept_soon > 0 && (
        <div className="info" style={{ marginTop: 12, borderColor: "#fde68a", background: "#fffbeb",
          display: "flex", gap: 16, flexWrap: "wrap", alignItems: "center", fontSize: 13 }}>
          <span style={{ color: "#b45309", fontWeight: 700 }}>⏰ {data.accept_soon} {tr("aceite(s) de risco vencendo em até 7 dias")}</span>
          <span className="muted" style={{ fontSize: 12 }}>{tr("— revise antes do vencimento, senão reabre sozinho")}</span>
        </div>
      )}

      {/* Painéis de detalhe — personalizáveis (arraste/oculte, salvo no navegador) */}
      <CustomDashboard storageKey={`dash:${engagement.id}`}
        defaultOrder={["nivel", "matriz", "fila", "ciclo", "tophosts", "tech", "tend", "topvulns", "surf", "cves"]}
        widgets={[
        { id: "nivel", title: tr("Distribuição por nível de risco"), node: (
          <>
            <Donut byLevel={data.by_level} total={data.total} />
            <p className="muted" style={{ fontSize: 11, margin: "8px 0 0" }}>
              {tr("Nível de risco = probabilidade × impacto (Crítico/Alto/Elevado/Moderado/Baixo). Não é a severidade técnica da base.")}
            </p>
          </>
        ) },
        { id: "tophosts", title: tr("Top hosts por severidade"), wide: true, node: (
          topHosts.length === 0
            ? <p className="muted">{tr("Sem achados ainda.")}</p>
            : <SevBars rows={topHosts} labelKey="host" />
        ) },
        { id: "topvulns", title: tr("Top vulnerabilidades"), wide: true, node: (
          topVulns.length === 0
            ? <p className="muted">{tr("Sem achados ainda.")}</p>
            : <SevBars rows={topVulns} labelKey="vuln" />
        ) },
        { id: "tend", title: tr("Tendência de exposição"), node: (
          <>
            <div style={{ marginBottom: 4 }}>
              <div className="row" style={{ gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                <label className="check" style={{ fontSize: 12 }}>
                  <input type="checkbox" checked={!!mon.enabled}
                    disabled={!((mon.collectors && mon.collectors.length) && mon.interval_hours)}
                    onChange={(e) => setMon({ enabled: e.target.checked })} />
                  {tr("Monitoramento")}
                </label>
                <label className="muted" style={{ fontSize: 12, display: "flex", alignItems: "center", gap: 6 }}>
                  {tr("a cada")}
                  {/* REQ-05 "sem valor inicial": começa em "Escolha a frequência"
                      (valor vazio) até o cliente escolher; nada de 7 dias por default. */}
                  <select value={mon.interval_hours || ""} onChange={(e) => setMon({ interval_hours: e.target.value ? parseInt(e.target.value, 10) : null })}
                    style={{ width: "auto", padding: "4px 8px", fontSize: 12 }}>
                    <option value="">{tr("Escolha a frequência")}</option>
                    <option value={24}>{tr("24 h")}</option><option value={72}>{tr("3 dias")}</option>
                    <option value={168}>{tr("7 dias")}</option><option value={720}>{tr("30 dias")}</option>
                  </select>
                </label>
              </div>
              {/* REQ-05: monitoramento que estava ligado sem conteúdo foi pausado
                  na atualização; frequência anterior só como referência. */}
              {mon.autopaused && !((mon.collectors && mon.collectors.length) && mon.interval_hours) && (
                <div style={{ fontSize: 11, marginTop: 4, color: "var(--danger)" }}>
                  {tr("Monitoramento pausado na atualização: faltava escolher o conteúdo.")}
                  {mon.prev_interval_hours ? " " + tr("Frequência anterior") + ": " + freqLabel(mon.prev_interval_hours) + " " + tr("(só como referência).") : ""}
                </div>
              )}
              {mon.scope_paused && (
                <div style={{ fontSize: 11, marginTop: 4, color: "var(--danger)" }}>
                  ⚠ {mon.scope_reason || tr("Monitoramento pausado: escopo acima do limite de hosts por varredura. Retoma sozinho quando couber.")}
                </div>
              )}
              {/* Conteúdo escolhido por cliente (REQ-05). Só base não-ofensiva —
                  exploração, teste de senhas e validação nunca aparecem aqui. */}
              <details style={{ marginTop: 6 }}>
                <summary className="muted" style={{ fontSize: 12, cursor: "pointer" }}>
                  {tr("Conteúdo monitorado")} ({(mon.collectors || []).length})
                </summary>
                <div className="row" style={{ gap: 8, flexWrap: "wrap", marginTop: 6 }}>
                  {(mon.options || []).map((o) => (
                    <label key={o.id} className="check" style={{ fontSize: 11 }}>
                      <input type="checkbox" checked={(mon.collectors || []).includes(o.id)}
                        onChange={() => toggleMonCol(o.id)} />
                      {tr(o.label)}
                    </label>
                  ))}
                </div>
                <div className="muted" style={{ fontSize: 11, marginTop: 6 }}>
                  {tr("Só varredura não-ofensiva. Exploração, teste de senhas e validação nunca entram.")}
                </div>
                <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
                  {tr("O monitoramento reavalia o escopo já autorizado; não procura ativos novos.")}
                </div>
              </details>
              {!((mon.collectors && mon.collectors.length) && mon.interval_hours) && (
                <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
                  {tr("Escolha o conteúdo e a frequência para ligar o monitoramento.")}
                </div>
              )}
            </div>
            {ch && !ch.first && (
              <div className="row" style={{ gap: 16, marginTop: 6, flexWrap: "wrap", fontSize: 13 }}>
                <span>{tr("Exposto/confirmado:")} {delta(ch.expostos_criticos)}</span>
                <span>{tr("Críticos:")} {delta(ch.criticos)}</span>
                <span>{tr("Total:")} {delta(ch.total)}</span>
                <span className="muted" style={{ fontSize: 11 }}>{tr("desde o ciclo anterior")}</span>
              </div>
            )}
            {trendPts.length >= 2 ? (
              <div style={{ marginTop: 12 }}>
                <TrendArea points={trendPts} />
                <div className="row" style={{ justifyContent: "space-between", fontSize: 11 }} >
                  <span className="muted">{tr("há")} {trendPts.length} {tr("ciclos")}</span>
                  <span className="muted">{tr("agora")}</span>
                </div>
              </div>
            ) : (
              <p className="muted" style={{ fontSize: 13, marginTop: 14 }}>
                {tr("A tendência aparece após o segundo ciclo. Ligue o monitoramento para acompanhar a exposição no tempo.")}
              </p>
            )}
          </>
        ) },
        { id: "ciclo", title: tr("Ciclo de vida dos achados"), node: (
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
        ) },
        { id: "matriz", title: tr("Matriz de risco · probabilidade × impacto"), node: (
          <>
            <RiskMatrix matrix={data.matrix} />
            <div className="legend" style={{ marginTop: 10 }}>
              {LEVELS.map((l) => (<span key={l.key} className="lg"><i style={{ background: l.color }} /> {l.label}</span>))}
            </div>
          </>
        ) },
        { id: "fila", title: tr("Fila de remediação priorizada"), wide: true, node: (
          <>
            <p className="muted" style={{ margin: "0 0 8px", fontWeight: 400, fontSize: 12 }}>{tr("Ordenada por risco — probabilidade × impacto.")}</p>
            <table className="t">
              <thead><tr>
                <th>#</th><th>{tr("Risco")}</th><th>{tr("Alvo")}</th><th>{tr("CVE")}</th><th>{tr("CVSS")}</th><th>{tr("EPSS")}</th>
                <th>{tr("Explorado")}</th><th>{tr("Status")}</th><th>{tr("Nível")}</th><th>{tr("SLA / prazo")}</th>
              </tr></thead>
              <tbody>
                {data.top_risks.slice(0, 10).map((r, idx) => {
                  const st = STATUS_MAP[r.status] || STATUS_MAP.open;
                  const cve = (r.cve_ids || [])[0];
                  const sla = slaCell(r.due, r.sla_state);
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
                      <td>{r.in_kev ? <span className="kevb"><Icon name="zap" size={11} /> {tr("KEV")}</span> : <span className="muted">—</span>}</td>
                      <td><span className="sevpill" style={{ background: st.c }}>{st.l}</span></td>
                      <td><span className="sevpill" style={{ background: scoreColor(r.score) }}>{LEVEL_MAP[r.level] || r.level}</span></td>
                      <td style={{ color: sla.color, fontSize: 12, whiteSpace: "nowrap" }}>{sla.text}</td>
                    </tr>
                  );
                })}
                {data.top_risks.length === 0 && <tr><td colSpan={10} className="muted">{tr("Sem achados ainda.")}</td></tr>}
              </tbody>
            </table>
          </>
        ) },
        { id: "surf", title: tr("Superfície de ataque"), wide: true, node: (
          <div className="dgrid surf">
            <Kpi label={tr("Domínios")} value={sc.domains ?? "—"} />
            <Kpi label={tr("Subdomínios")} value={sc.subdomains ?? "—"} />
            <Kpi label="IPs" value={sc.ips ?? "—"} />
            <Kpi label={tr("Serviços")} value={sc.services ?? "—"} />
            <Kpi label={tr("Serviços web")} value={sc.web_services ?? "—"} />
            <Kpi label="E-mails" value={sc.emails ?? "—"} />
          </div>
        ) },
        { id: "tech", title: tr("Mapa de tecnologias"), node: (
          (surf?.tech_map || []).length === 0
            ? <p className="muted">{tr("Sem tecnologias ainda. Rode uma")} <b>{tr("Varredura Web")}</b> {tr("ou")} <b>{tr("Reconhecimento Web")}</b>.</p>
            : (
              <table className="t">
                <thead><tr><th>{tr("Categoria")}</th><th>{tr("Tecnologias")}</th><th>{tr("Hosts")}</th></tr></thead>
                <tbody>
                  {surf.tech_map.map((c) => (
                    <tr key={c.category}>
                      <td><b>{tr(c.category)}</b></td>
                      <td>{c.items.map((i) => i.tech).slice(0, 8).join(", ")}{c.items.length > 8 ? "…" : ""}</td>
                      <td className="mono">{c.items.reduce((a, i) => Math.max(a, i.count), 0)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
        ) },
        { id: "cves", title: tr("CVEs potenciais · por tecnologia"), node: (
          !rel ? <p className="muted">{tr("Carregando…")}</p>
            : (rel.matches || []).length === 0 ? (
              <p className="muted">
                {empresa ? tr("Nenhum CVE recente casou com as tecnologias detectadas desta unidade.") : tr("Nenhum CVE recente casou com as tecnologias detectadas deste cliente.")}
                {" "}{tr("Baixe a base completa de CVEs e rode")} <b>{tr("Tecnologias")}</b>.
              </p>
            ) : (
              <>
                <div className="info" style={{ fontSize: 12, marginBottom: 8 }}>
                  <b>{tr("Exposição potencial")}</b> — {rel.matches.length} {empresa ? tr("CVE(s) recente(s) afetam uma tecnologia desta unidade.") : tr("CVE(s) recente(s) afetam uma tecnologia deste cliente.")} <b>{tr("Não é achado confirmado")}</b>{tr(": falta confirmar a")} <b>{tr("versão")}</b> {tr("do ativo.")}
                </div>
                <table className="t">
                  <thead><tr><th>{tr("Publicado")}</th><th>{tr("CVE")}</th><th>{tr("Sev")}</th><th>{tr("CVSS")}</th><th>{tr("Tecnologia")}</th></tr></thead>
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
                  <p className="muted" style={{ fontSize: 11, marginTop: 4 }}>+{rel.matches.length - 12} {tr("outros.")}</p>
                )}
              </>
            )
        ) },
      ]} />
    </div>
  );
}
