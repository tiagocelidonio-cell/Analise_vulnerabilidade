import React, { useEffect, useState, useCallback } from "react";
import { tr, trDyn } from "./i18n.js";
import { api } from "./api.js";
import { downloadXlsx } from "./xlsx.js";

// Causa-raiz (etapa Improve): agrupa achados pela mesma origem para corrigir
// uma vez e resolver vários. Vem ordenado do backend pelo que mais rende.
const SEV = { critical: [tr("Crítico"), "#7f1d1d"], high: [tr("Alto"), "#b91c1c"], medium: [tr("Médio"), "#c2410c"], low: [tr("Baixo"), "#a16207"], info: ["Info", "#64748b"] };

export default function RootCause({ engagement, onOpen }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const [open, setOpen] = useState(new Set());

  const load = useCallback(async () => {
    setErr(""); setD(null);
    try { setD(await api.rootCauses(engagement.id)); } catch (e) { setErr(e.message); }
  }, [engagement.id]);
  useEffect(() => { load(); }, [load]);

  const toggle = (k) => setOpen((s) => { const n = new Set(s); n.has(k) ? n.delete(k) : n.add(k); return n; });

  function exportXlsx() {
    const rows = [[tr("Tipo"), tr("Causa"), tr("Severidade"), tr("Achados"), tr("Ativos"), tr("Abertos"), tr("Remediação"), tr("Alvos")]];
    for (const g of d.groups) {
      const sv = (SEV[g.worst_severity] || [g.worst_severity])[0];
      rows.push([
        g.kind === "cve" ? tr("CVE") : tr("Categoria"),
        g.label, sv, g.findings, g.assets, g.open, g.hint, (g.targets || []).join(", "),
      ]);
    }
    const slug = String(engagement.name || `eng-${engagement.id}`).replace(/[^\w.-]+/g, "_");
    downloadXlsx(`causa-raiz-${slug}`, [{ name: tr("Causa-raiz"), rows, cols: [12, 40, 12, 10, 10, 10, 52, 44] }]);
  }

  if (err) return <div className="err" style={{ margin: "12px 0" }}>{err}</div>;
  if (!d) return <p className="muted" style={{ marginTop: 16 }}>{tr("Agrupando por causa-raiz…")}</p>;

  const maxF = Math.max(1, ...d.groups.map((g) => g.findings));

  return (
    <div style={{ marginTop: 6 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 10, marginBottom: 12 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 19 }}>{tr("Causa-raiz")}</h2>
          <div className="muted" style={{ fontSize: 13, marginTop: 3 }}>
            {tr("Corrija uma vez, resolva vários —")} {d.total_findings} {tr("achados em")} <b>{d.total_groups}</b> {tr("causa(s).")}
          </div>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <button className="btn" onClick={exportXlsx} disabled={d.groups.length === 0}
            title={tr("Exporta as causas-raiz agrupadas em planilha (.xlsx)")}>{tr("Exportar XLSX")}</button>
          <button className="btn" onClick={load}>{tr("Atualizar")}</button>
        </div>
      </div>

      {d.groups.length === 0 && <p className="muted">{tr("Sem achados para agrupar ainda.")}</p>}

      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {d.groups.map((g) => {
          const sv = SEV[g.worst_severity] || SEV.info;
          const isOpen = open.has(g.key);
          return (
            <div key={g.key} className="card2" style={{ padding: "12px 14px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
                <div style={{ flex: 1, minWidth: 220 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span className="sevpill" style={{ background: g.kind === "cve" ? "#0d9488" : "#475569", fontSize: 10 }}>
                      {g.kind === "cve" ? tr("CVE") : tr("Categoria")}</span>
                    <b style={{ fontSize: 14 }}>{g.kind === "cve" ? g.label : trDyn(g.label)}</b>
                    <span className="sevpill" style={{ background: sv[1], fontSize: 10 }}>{sv[0]}</span>
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>{g.hint}</div>
                </div>
                <div style={{ textAlign: "right", minWidth: 150 }}>
                  <div className="mono" style={{ fontSize: 20, fontWeight: 800 }}>
                    {g.findings} <span className="muted" style={{ fontSize: 12, fontWeight: 400 }}>{tr("achados")}</span>
                  </div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    {g.assets} {tr("ativo(s) ·")} {g.open > 0 ? <b style={{ color: "#c2410c" }}>{g.open} {tr("aberto(s)")}</b> : tr("0 abertos")}
                  </div>
                  <div className="bartrack" style={{ marginTop: 6, width: 150, marginLeft: "auto" }}>
                    <div className="barfill" style={{ width: `${(g.findings / maxF) * 100}%`, background: sv[1] }} />
                  </div>
                </div>
              </div>
              <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                <button className="btn" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => toggle(g.key)}>
                  {isOpen ? tr("Ocultar ativos") : `Ver ${g.assets} ativo(s)`}
                </button>
                {onOpen && (
                  <button className="btn" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => onOpen("remed")}>
                    {tr("Abrir na Remediação →")}
                  </button>
                )}
              </div>
              {isOpen && (
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 10 }}>
                  {g.targets.map((t) => (
                    <span key={t} className="mono" style={{ fontSize: 12, background: "var(--bg)", border: "1px solid var(--line)", borderRadius: 7, padding: "2px 8px" }}>{t}</span>
                  ))}
                  {g.assets > g.targets.length && <span className="muted" style={{ fontSize: 12 }}>+{g.assets - g.targets.length}…</span>}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
