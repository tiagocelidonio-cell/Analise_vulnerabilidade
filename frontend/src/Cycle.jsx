import React, { useEffect, useState, useCallback } from "react";
import { api } from "./api.js";
import { terms } from "./terms.js";

// Cockpit do ciclo de gestão (Gartner VM) — dados REAIS por engajamento.
// Cada etapa mostra os números do cliente/unidade selecionado e leva à tela
// que opera aquela etapa.
const BV = { critical: ["Crítico", "#7f1d1d"], high: ["Alto", "#b91c1c"], medium: ["Médio", "#c2410c"], low: ["Baixo", "#15803d"] };

function Kpi({ label, value, color, strong }) {
  return (
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", marginBottom: 7 }}>
      <span className="muted" style={{ fontSize: 12 }}>{label}</span>
      <span className="mono" style={{ fontSize: strong ? 17 : 14, fontWeight: 700, color: color || "var(--text)" }}>{value}</span>
    </div>
  );
}

function Stage({ title, kpis, actionLabel, onAction }) {
  return (
    <div className="cystage">
      <div className="sh">{title}</div>
      <div className="sb" style={{ display: "flex", flexDirection: "column" }}>
        <div style={{ flex: 1 }}>{kpis.map((k, i) => <Kpi key={i} {...k} />)}</div>
        <button className="btn" style={{ marginTop: 6, fontSize: 12, padding: "5px 9px", width: "100%" }}
          onClick={onAction}>{actionLabel} →</button>
      </div>
    </div>
  );
}

export default function Cycle({ mode, engagements = [], onOpen }) {
  const T = terms(mode);
  const [engId, setEngId] = useState(engagements[0]?.id || "");
  const [risk, setRisk] = useState(null);
  const [assets, setAssets] = useState(null);
  const [cfg, setCfg] = useState(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!engId && engagements[0]) setEngId(engagements[0].id);
  }, [engagements, engId]);

  const load = useCallback(async () => {
    if (!engId) return;
    setErr(""); setRisk(null); setAssets(null);
    try {
      const [r, a] = await Promise.all([api.risk(engId), api.assets(engId)]);
      setRisk(r); setAssets(a);
    } catch (e) { setErr(e.message); }
    try { setCfg(await api.getConfig()); } catch { /* opcional */ }
  }, [engId]);
  useEffect(() => { load(); }, [load]);

  const eng = engagements.find((e) => e.id === engId);

  if (engagements.length === 0)
    return <div className="dashwrap"><h1 style={{ fontSize: 22 }}>Ciclo de gestão</h1>
      <p className="muted">Cadastre {T.empresa ? "uma unidade de negócio" : "um cliente"} para ver o cockpit do ciclo.</p></div>;

  const open = (tab) => eng && onOpen && onOpen(eng, tab);

  // --- Derivações dos dados reais ---
  const byL = (risk && risk.by_level) || {};
  const sd = (risk && risk.status_dist) || {};
  const total = risk ? risk.total : 0;
  const critAlto = (byL.critico || 0) + (byL.alto || 0);
  const openCount = risk ? risk.open_count : 0;
  const slaOverdue = risk ? risk.sla_overdue : 0;
  const slaSoon = risk ? risk.sla_soon : 0;
  const acceptExpired = risk ? risk.accept_expired : 0;
  const fixed = risk ? risk.fixed_count : 0;
  const unassigned = risk ? risk.unassigned : 0;
  const mttr = risk ? risk.mttr_days : null;
  const assetsTotal = assets ? assets.total : 0;
  const semAchado = assets ? assets.assets.filter((a) => (a.findings || 0) === 0).length : 0;
  const bv = BV[eng?.business_value] || BV.medium;
  const slaConfigured = cfg && cfg.sla_days && Object.keys(cfg.sla_days).length > 0;
  const noPrazo = openCount > 0 ? Math.round((100 * (openCount - slaOverdue)) / openCount) : 100;

  // Saúde do programa a partir dos dados (não é cobertura de feature).
  let health = null;
  if (total > 0) {
    const remediado = fixed / total;
    const prazo = openCount > 0 ? (openCount - slaOverdue) / openCount : 1;
    const dono = openCount > 0 ? (openCount - unassigned) / openCount : 1;
    health = Math.round(100 * (0.34 * prazo + 0.33 * dono + 0.33 * remediado));
  }
  const healthColor = health == null ? "var(--muted)" : health >= 75 ? "#15803d" : health >= 50 ? "#d97706" : "#b91c1c";

  const chk = (ok) => ({ color: "#fff", background: ok ? "#15803d" : "#9ca3af" });

  return (
    <div className="dashwrap">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22 }}>Ciclo de gestão — {eng?.client_name}</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>
            {eng?.name} · onde a operação está em cada etapa (Assess · Prioritize · Act · Re-assess · Improve)
          </div>
        </div>
        <div className="row" style={{ gap: 8, alignItems: "center" }}>
          <select value={engId} onChange={(e) => setEngId(e.target.value)} style={{ padding: "6px 10px", fontSize: 13 }}>
            {engagements.map((e) => <option key={e.id} value={e.id}>{e.client_name} — {e.name}</option>)}
          </select>
          <button className="btn" onClick={load}>Atualizar</button>
        </div>
      </div>

      {err && <div className="err" style={{ marginTop: 12 }}>{err}</div>}
      {!risk && !err && <p className="muted" style={{ marginTop: 16 }}>Carregando dados do programa…</p>}

      {risk && (
        <>
          <div className="cyclanes" style={{ marginTop: 14 }}>
            <div className="prework">
              <h3>Preparação</h3>
              <div className="pwi"><span className="cyic" style={chk((eng?.scope || []).length > 0)}>{(eng?.scope || []).length > 0 ? "✓" : "○"}</span>
                <span>Escopo definido <span className="muted" style={{ fontSize: 11 }}>{(eng?.scope || []).length} alvo(s)</span></span></div>
              <div className="pwi"><span className="cyic" style={chk(!!eng?.authorized)}>{eng?.authorized ? "✓" : "○"}</span>
                <span>Autorização <span className="muted" style={{ fontSize: 11 }}>{eng?.authorized ? "autorizado" : "pendente"}</span></span></div>
              <div className="pwi"><span className="cyic" style={chk(true)}>✓</span>
                <span>Valor de negócio <span className="vbadge" style={{ background: bv[1], fontSize: 10 }}>{bv[0]}</span></span></div>
              <div className="pwi"><span className="cyic" style={chk(!!slaConfigured)}>{slaConfigured ? "✓" : "○"}</span>
                <span>Política de SLA <span className="muted" style={{ fontSize: 11 }}>{slaConfigured ? "ativa" : "padrão"}</span></span></div>
              <div style={{ borderTop: "1px solid var(--line)", marginTop: 10, paddingTop: 10 }}>
                <div className="muted" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: ".3px", fontWeight: 700 }}>Saúde do programa</div>
                <div className="mono" style={{ fontSize: 30, fontWeight: 800, color: healthColor, lineHeight: 1.1 }}>
                  {health == null ? "—" : `${health}%`}</div>
                <div className="muted" style={{ fontSize: 12 }}>{total} achados · {openCount} abertos{mttr != null ? ` · MTTR ${mttr}d` : ""}</div>
              </div>
            </div>

            <div>
              <div className="cystages">
                <Stage title="Assess"
                  kpis={[
                    { label: "Ativos descobertos", value: assetsTotal, strong: true },
                    { label: "Achados", value: total },
                    { label: "Ativos sem achado", value: semAchado, color: "var(--muted)" },
                  ]}
                  actionLabel="Ativos" onAction={() => open("assets")} />
                <Stage title="Prioritize"
                  kpis={[
                    { label: "Crít/Alto", value: critAlto, color: critAlto ? "#b91c1c" : "var(--text)", strong: true },
                    { label: "Em catálogo KEV", value: risk.kev_count || 0, color: risk.kev_count ? "#7f1d1d" : "var(--text)" },
                    { label: "Valor do ativo", value: bv[0], color: bv[1] },
                  ]}
                  actionLabel="Dashboard" onAction={() => open("dashboard")} />
                <Stage title="Act"
                  kpis={[
                    { label: "Em correção", value: sd.in_progress || 0, strong: true },
                    { label: "Corrigidos", value: fixed, color: fixed ? "#15803d" : "var(--text)" },
                    { label: "SLA vencido", value: slaOverdue, color: slaOverdue ? "#b91c1c" : "var(--text)" },
                    { label: "Sem responsável", value: unassigned, color: unassigned ? "#b45309" : "var(--text)" },
                  ]}
                  actionLabel="Remediação" onAction={() => open("remed")} />
                <Stage title="Re-assess"
                  kpis={[
                    { label: "Abertos a revalidar", value: openCount, strong: true },
                    { label: "Vencendo em breve", value: slaSoon, color: slaSoon ? "#b45309" : "var(--text)" },
                  ]}
                  actionLabel="Remediação" onAction={() => open("remed")} />
                <Stage title="Improve"
                  kpis={[
                    { label: "MTTR", value: mttr == null ? "—" : `${mttr}d`, strong: true },
                    { label: "Dentro do prazo", value: `${noPrazo}%`, color: noPrazo >= 75 ? "#15803d" : noPrazo >= 50 ? "#d97706" : "#b91c1c" },
                    { label: "Aceites a revisar", value: acceptExpired, color: acceptExpired ? "#b45309" : "var(--text)" },
                  ]}
                  actionLabel="Dashboard" onAction={() => open("dashboard")} />
              </div>
              <div className="cyhub"><span>→</span><span className="cyhubv">VM</span><span>ciclo contínuo</span><span>↩</span></div>
            </div>
          </div>

          <div className="muted" style={{ fontSize: 12, marginTop: 12 }}>
            Números do programa de <b>{eng?.client_name}</b> em tempo real. Clique em cada etapa para operá-la.
          </div>
        </>
      )}
    </div>
  );
}
