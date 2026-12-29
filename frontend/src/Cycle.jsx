import React, { useEffect, useState, useCallback } from "react";
import { tr } from "./i18n.js";
import { api } from "./api.js";
import Icon from "./Icon.jsx";
import { terms } from "./terms.js";

// Cockpit do ciclo de gestão (Gartner VM) com dados REAIS.
//  - CycleCockpit: um engajamento (aba dentro do cliente/unidade).
//  - Cycle (default): carteira agregada (modo empresa, no menu global).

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
        {onAction && (
          <button className="btn" style={{ marginTop: 6, fontSize: 12, padding: "5px 9px", width: "100%" }}
            onClick={onAction}>{actionLabel} →</button>
        )}
      </div>
    </div>
  );
}

// Saúde do programa a partir dos dados (não é "cobertura de feature").
function programHealth({ total, open, slaOverdue, unassigned, fixed }) {
  if (!total) return { health: null, color: "var(--muted)" };
  const remediado = fixed / total;
  const prazo = open > 0 ? (open - slaOverdue) / open : 1;
  const dono = open > 0 ? (open - unassigned) / open : 1;
  const h = Math.round(100 * (0.34 * prazo + 0.33 * dono + 0.33 * remediado));
  return { health: h, color: h >= 75 ? "#15803d" : h >= 50 ? "#d97706" : "#b91c1c" };
}

// ---------- Cockpit de UM engajamento (aba dentro do cliente/unidade) ----------
export function CycleCockpit({ engagement, onOpen, mode }) {
  const empresa = mode === "empresa";
  const [risk, setRisk] = useState(null);
  const [assets, setAssets] = useState(null);
  const [cfg, setCfg] = useState(null);
  const [err, setErr] = useState("");

  const load = useCallback(async () => {
    setErr(""); setRisk(null); setAssets(null);
    try {
      const [r, a] = await Promise.all([api.risk(engagement.id), api.assets(engagement.id)]);
      setRisk(r); setAssets(a);
    } catch (e) { setErr(e.message); }
    try { setCfg(await api.getConfig()); } catch { /* opcional */ }
  }, [engagement.id]);
  useEffect(() => { load(); }, [load]);

  const go = (tab) => onOpen && onOpen(tab);

  if (err) return <div className="err" style={{ margin: "12px 0" }}>{err}</div>;
  if (!risk) return <p className="muted" style={{ marginTop: 16 }}>{tr("Carregando dados do programa…")}</p>;

  const byL = risk.by_level || {};
  const sd = risk.status_dist || {};
  const total = risk.total;
  const critAlto = (byL.critico || 0) + (byL.alto || 0);
  const openCount = risk.open_count;
  const noPrazo = openCount > 0 ? Math.round((100 * (openCount - risk.sla_overdue)) / openCount) : 100;
  const semAchado = assets ? assets.assets.filter((a) => (a.findings || 0) === 0).length : 0;
  const slaConfigured = cfg && cfg.sla_days && Object.keys(cfg.sla_days).length > 0;
  const { health, color } = programHealth({ total, open: openCount, slaOverdue: risk.sla_overdue, unassigned: risk.unassigned, fixed: risk.fixed_count });
  const chk = (ok) => ({ color: "#fff", background: ok ? "#15803d" : "#9ca3af" });

  return (
    <div style={{ marginTop: 6 }}>
      <div className="cyclanes">
        <div className="prework">
          <h3>{tr("Preparação")}</h3>
          <div className="pwi"><span className="cyic" style={chk((engagement.scope || []).length > 0)}>{(engagement.scope || []).length > 0 ? <Icon name="check" size={12} /> : null}</span>
            <span>{tr("Escopo definido")} <span className="muted" style={{ fontSize: 11 }}>{(engagement.scope || []).length} {tr("alvo(s)")}</span></span></div>
          <div className="pwi"><span className="cyic" style={chk(!!engagement.authorized)}>{engagement.authorized ? <Icon name="check" size={12} /> : null}</span>
            <span>{empresa ? tr("Ciência") : tr("Autorização")} <span className="muted" style={{ fontSize: 11 }}>{engagement.authorized ? (empresa ? tr("confirmada") : tr("autorizado")) : tr("pendente")}</span></span></div>
          <div className="pwi"><span className="cyic" style={chk(true)}><Icon name="check" size={12} /></span>
            <span>{tr("Valor de negócio")} <span className="muted" style={{ fontSize: 11 }}>{tr("por ativo — aba Ativos")}</span></span></div>
          <div className="pwi"><span className="cyic" style={chk(!!slaConfigured)}>{slaConfigured ? <Icon name="check" size={12} /> : null}</span>
            <span>{tr("Política de SLA")} <span className="muted" style={{ fontSize: 11 }}>{slaConfigured ? tr("ativa") : tr("padrão")}</span></span></div>
          <div style={{ borderTop: "1px solid var(--line)", marginTop: 10, paddingTop: 10 }}>
            <div className="muted" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: ".3px", fontWeight: 700 }}>{tr("Saúde do programa")}</div>
            <div className="mono" style={{ fontSize: 30, fontWeight: 800, color, lineHeight: 1.1 }}>{health == null ? "—" : `${health}%`}</div>
            <div className="muted" style={{ fontSize: 12 }}>{total} {tr("achados ·")} {openCount} {tr("abertos")}{risk.mttr_days != null ? ` · MTTR ${risk.mttr_days}d` : ""}</div>
          </div>
        </div>
        <div>
          <div className="cystages">
            <Stage title={tr("Avaliar")} actionLabel="Ativos" onAction={() => go("assets")}
              kpis={[
                { label: tr("Ativos descobertos"), value: assets ? assets.total : 0, strong: true },
                { label: tr("Achados"), value: total },
                { label: tr("Ativos sem achado"), value: semAchado, color: "var(--muted)" },
              ]} />
            <Stage title={tr("Priorizar")} actionLabel="Dashboard" onAction={() => go("dashboard")}
              kpis={[
                { label: tr("Crít/Alto"), value: critAlto, color: critAlto ? "#b91c1c" : "var(--text)", strong: true },
                { label: tr("Em catálogo KEV"), value: risk.kev_count || 0, color: risk.kev_count ? "#7f1d1d" : "var(--text)" },
                { label: tr("Ativos sem valor"), value: assets ? assets.pending : 0,
                  color: (assets && assets.pending) ? "#b45309" : "var(--text)" },
              ]} />
            <Stage title={tr("Agir")} actionLabel={tr("Remediação")} onAction={() => go("remed")}
              kpis={[
                { label: tr("Em correção"), value: sd.in_progress || 0, strong: true },
                { label: "Mitigados", value: sd.mitigated || 0, color: sd.mitigated ? "#0d9488" : "var(--text)" },
                { label: "Corrigidos", value: risk.fixed_count, color: risk.fixed_count ? "#15803d" : "var(--text)" },
                { label: tr("SLA vencido"), value: risk.sla_overdue, color: risk.sla_overdue ? "#b91c1c" : "var(--text)" },
                { label: tr("Sem responsável"), value: risk.unassigned, color: risk.unassigned ? "#b45309" : "var(--text)" },
              ]} />
            <Stage title={tr("Reavaliar")} actionLabel={tr("Remediação")} onAction={() => go("remed")}
              kpis={[
                { label: tr("Abertos a revalidar"), value: openCount, strong: true },
                { label: tr("Vencendo em breve"), value: risk.sla_soon, color: risk.sla_soon ? "#b45309" : "var(--text)" },
              ]} />
            <Stage title={tr("Melhorar")} actionLabel="Causa-raiz" onAction={() => go("rootcause")}
              kpis={[
                { label: "MTTR", value: risk.mttr_days == null ? "—" : `${risk.mttr_days}d`, strong: true },
                { label: tr("Dentro do prazo"), value: `${noPrazo}%`, color: noPrazo >= 75 ? "#15803d" : noPrazo >= 50 ? "#d97706" : "#b91c1c" },
                { label: tr("Aceites a revisar"), value: risk.accept_expired, color: risk.accept_expired ? "#b45309" : "var(--text)" },
              ]} />
          </div>
        </div>
      </div>
    </div>
  );
}

// ---------- Cockpit AGREGADO da carteira (modo empresa, menu global) ----------
export default function Cycle({ mode }) {
  const T = terms(mode);
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");

  const load = useCallback(async () => {
    setErr(""); setD(null);
    try { setD(await api.overview()); } catch (e) { setErr(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  if (err) return <div className="dashwrap"><div className="err">{err}</div></div>;
  if (!d) return <div className="dashwrap"><p className="muted">{tr("Carregando a carteira…")}</p></div>;

  const p = d.program || {};
  const sd = p.status_dist || {};
  const total = d.total_findings || 0;
  const noPrazo = p.open_count > 0 ? Math.round((100 * (p.open_count - p.sla_overdue)) / p.open_count) : 100;
  const { health, color } = programHealth({ total, open: p.open_count, slaOverdue: p.sla_overdue, unassigned: p.unassigned, fixed: p.fixed_count });

  return (
    <div className="dashwrap">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22 }}>{tr("Ciclo da")} {T.empresa ? "empresa" : "carteira"}</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>
            {tr("Programa consolidado de")} {d.total_clients} {d.total_clients === 1 ? T.unit : T.units} {tr("· onde a operação está em cada etapa")}
          </div>
        </div>
        <button className="btn" onClick={load}>{tr("Atualizar")}</button>
      </div>

      <div className="cyclanes" style={{ marginTop: 14 }}>
        <div className="prework">
          <h3>{T.empresa ? "Empresa" : "Carteira"}</h3>
          <Kpi label={T.empresa ? "Unidades" : "Clientes"} value={d.total_clients} strong />
          <Kpi label="Autorizados" value={`${p.authorized_units || 0}/${d.total_clients}`} />
          <Kpi label="Ativos" value={p.assets_total || 0} />
          <Kpi label="Achados" value={total} />
          <div style={{ borderTop: "1px solid var(--line)", marginTop: 10, paddingTop: 10 }}>
            <div className="muted" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: ".3px", fontWeight: 700 }}>{tr("Saúde consolidada")}</div>
            <div className="mono" style={{ fontSize: 30, fontWeight: 800, color, lineHeight: 1.1 }}>{health == null ? "—" : `${health}%`}</div>
            <div className="muted" style={{ fontSize: 12 }}>{p.open_count || 0} {tr("abertos")}{p.mttr_days != null ? ` · MTTR ${p.mttr_days}d` : ""}</div>
          </div>
        </div>
        <div>
          <div className="cystages">
            <Stage title={tr("Avaliar")} kpis={[
              { label: tr("Ativos"), value: p.assets_total || 0, strong: true },
              { label: tr("Achados"), value: total },
            ]} />
            <Stage title={tr("Priorizar")} kpis={[
              { label: tr("Crít/Alto"), value: p.crit_high || 0, color: p.crit_high ? "#b91c1c" : "var(--text)", strong: true },
              { label: tr("Em catálogo KEV"), value: d.kev_count || 0, color: d.kev_count ? "#7f1d1d" : "var(--text)" },
            ]} />
            <Stage title={tr("Agir")} kpis={[
              { label: tr("Em correção"), value: sd.in_progress || 0, strong: true },
              { label: "Mitigados", value: sd.mitigated || 0, color: sd.mitigated ? "#0d9488" : "var(--text)" },
              { label: "Corrigidos", value: p.fixed_count || 0, color: p.fixed_count ? "#15803d" : "var(--text)" },
              { label: tr("SLA vencido"), value: p.sla_overdue || 0, color: p.sla_overdue ? "#b91c1c" : "var(--text)" },
              { label: tr("Sem responsável"), value: p.unassigned || 0, color: p.unassigned ? "#b45309" : "var(--text)" },
            ]} />
            <Stage title={tr("Reavaliar")} kpis={[
              { label: tr("Abertos a revalidar"), value: p.open_count || 0, strong: true },
              { label: tr("Vencendo em breve"), value: p.sla_soon || 0, color: p.sla_soon ? "#b45309" : "var(--text)" },
            ]} />
            <Stage title={tr("Melhorar")} kpis={[
              { label: "MTTR", value: p.mttr_days == null ? "—" : `${p.mttr_days}d`, strong: true },
              { label: tr("Dentro do prazo"), value: `${noPrazo}%`, color: noPrazo >= 75 ? "#15803d" : noPrazo >= 50 ? "#d97706" : "#b91c1c" },
              { label: tr("Aceites a revisar"), value: p.accept_expired || 0, color: p.accept_expired ? "#b45309" : "var(--text)" },
            ]} />
          </div>
        </div>
      </div>

      <div className="muted" style={{ fontSize: 12, marginTop: 12 }}>
        {tr("Consolidado de todas as")} {T.units}{tr(". Para operar, abra")} {T.empresa ? tr("uma unidade") : tr("um cliente")} {tr("e veja a aba Ciclo.")}
      </div>
    </div>
  );
}
