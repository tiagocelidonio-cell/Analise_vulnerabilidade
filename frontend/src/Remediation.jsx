import React, { useEffect, useState, useCallback } from "react";
import { api } from "./api.js";

// Ciclo de vida (espelha FINDING_STATUS do App.jsx / do backend).
const STATUS = [
  { k: "open", l: "Aberto", c: "#c2410c" },
  { k: "confirmed", l: "Confirmado", c: "#b91c1c" },
  { k: "in_progress", l: "Em correção", c: "#1c476b" },
  { k: "fixed", l: "Corrigido", c: "#15803d" },
  { k: "accepted", l: "Risco aceito", c: "#6b7280" },
  { k: "false_positive", l: "Falso-positivo", c: "#94a3b8" },
];
const ST = Object.fromEntries(STATUS.map((s) => [s.k, s]));
const OPEN_STATES = ["open", "confirmed", "in_progress"];

const SEV = [
  { k: "critical", l: "Crítico", c: "#7f1d1d" },
  { k: "high", l: "Alto", c: "#b91c1c" },
  { k: "medium", l: "Médio", c: "#c2410c" },
  { k: "low", l: "Baixo", c: "#a16207" },
  { k: "info", l: "Info", c: "#64748b" },
];
const SEVC = Object.fromEntries(SEV.map((s) => [s.k, s]));
const SEV_RANK = Object.fromEntries(SEV.map((s, i) => [s.k, i]));

function priorityScore(f) {
  // Ordena a fila: severidade, depois KEV, EPSS, CVSS.
  const sev = 5 - (SEV_RANK[f.severity] ?? 5);
  return sev * 100 + (f.in_kev ? 50 : 0) + (f.epss || 0) * 20 + (f.cvss || 0);
}

export default function Remediation({ engagement }) {
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [sel, setSel] = useState(new Set());
  const [busy, setBusy] = useState(false);

  // Filtros.
  const [fStatus, setFStatus] = useState("");       // "" = todos
  const [fSev, setFSev] = useState("");
  const [fAssignee, setFAssignee] = useState("");    // "" = todos | "__none__" = sem dono
  const [q, setQ] = useState("");
  const [bulkAssignee, setBulkAssignee] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try { setFindings(await api.listFindings(engagement.id)); setErr(""); }
    catch (e) { setErr(e.message); }
    finally { setLoading(false); }
  }, [engagement.id]);
  useEffect(() => { load(); }, [load]);

  const assignees = Array.from(new Set(findings.map((f) => (f.assignee || "").trim()).filter(Boolean))).sort();
  const counts = STATUS.reduce((a, s) => { a[s.k] = 0; return a; }, {});
  for (const f of findings) counts[f.status || "open"] = (counts[f.status || "open"] || 0) + 1;
  const unassigned = findings.filter((f) => OPEN_STATES.includes(f.status || "open") && !(f.assignee || "").trim()).length;

  const filtered = findings
    .filter((f) => !fStatus || (f.status || "open") === fStatus)
    .filter((f) => !fSev || f.severity === fSev)
    .filter((f) => fAssignee === "" ? true : fAssignee === "__none__" ? !(f.assignee || "").trim() : (f.assignee || "").trim() === fAssignee)
    .filter((f) => !q || `${f.title} ${f.target} ${(f.cve_ids || []).join(" ")}`.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => priorityScore(b) - priorityScore(a));

  const allSel = filtered.length > 0 && filtered.every((f) => sel.has(f.id));
  const toggle = (id) => setSel((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n; });
  const toggleAll = () => setSel(allSel ? new Set() : new Set(filtered.map((f) => f.id)));

  async function apply(ids, patch) {
    if (!ids.length) return;
    setBusy(true);
    try { await api.bulkUpdateFindings(engagement.id, { ids, ...patch }); await load(); }
    catch (e) { window.alert(e.message); }
    finally { setBusy(false); }
  }
  const setRowStatus = (f, status) => apply([f.id], { status });
  const bulkStatus = (status) => { apply(Array.from(sel), { status }); };
  const bulkAssign = () => { apply(Array.from(sel), { assignee: bulkAssignee }); setBulkAssignee(""); };

  if (loading) return <div className="muted">Carregando fila de remediação…</div>;
  if (err) return <div className="err">{err}</div>;

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 10, marginBottom: 12 }}>
        <div>
          <h2 style={{ margin: 0 }}>Fila de remediação</h2>
          <p className="muted" style={{ margin: "3px 0 0", fontSize: 13 }}>
            Ciclo de vida de cada achado — atribua responsável, mova o status e priorize a correção.
          </p>
        </div>
        <button className="btn" onClick={load}>Atualizar</button>
      </div>

      {/* Resumo por status (clicável = filtra) */}
      <div className="dgrid" style={{ gridTemplateColumns: "repeat(7, 1fr)" }}>
        {STATUS.map((s) => (
          <button key={s.k} className="kcard" style={{ cursor: "pointer", textAlign: "left",
            borderColor: fStatus === s.k ? s.c : "var(--line)" }}
            onClick={() => setFStatus((v) => v === s.k ? "" : s.k)}>
            <div className="kl" style={{ color: s.c }}>{s.l}</div>
            <div className="kn" style={{ fontSize: 22 }}>{counts[s.k] || 0}</div>
          </button>
        ))}
        <button className="kcard" style={{ cursor: "pointer", textAlign: "left",
          borderColor: fAssignee === "__none__" ? "#c2410c" : "var(--line)" }}
          onClick={() => setFAssignee((v) => v === "__none__" ? "" : "__none__")}>
          <div className="kl" style={{ color: "#c2410c" }}>Sem responsável</div>
          <div className="kn" style={{ fontSize: 22 }}>{unassigned}</div>
        </button>
      </div>

      {/* Filtros */}
      <div className="card2" style={{ marginTop: 12, padding: "12px 14px" }}>
        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <select value={fStatus} onChange={(e) => setFStatus(e.target.value)} style={{ width: "auto", padding: "5px 9px", fontSize: 13 }}>
            <option value="">Status: todos</option>
            {STATUS.map((s) => <option key={s.k} value={s.k}>{s.l}</option>)}
          </select>
          <select value={fSev} onChange={(e) => setFSev(e.target.value)} style={{ width: "auto", padding: "5px 9px", fontSize: 13 }}>
            <option value="">Severidade: todas</option>
            {SEV.map((s) => <option key={s.k} value={s.k}>{s.l}</option>)}
          </select>
          <select value={fAssignee} onChange={(e) => setFAssignee(e.target.value)} style={{ width: "auto", padding: "5px 9px", fontSize: 13 }}>
            <option value="">Responsável: todos</option>
            <option value="__none__">— sem responsável —</option>
            {assignees.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
          <input placeholder="Buscar risco, alvo ou CVE…" value={q} onChange={(e) => setQ(e.target.value)}
            style={{ flex: 1, minWidth: 180, padding: "5px 9px", fontSize: 13 }} />
          <span className="muted" style={{ fontSize: 12 }}>{filtered.length} de {findings.length}</span>
        </div>
      </div>

      {/* Ações em lote */}
      {sel.size > 0 && (
        <div className="selbar" style={{ marginTop: 10 }}>
          <span><b>{sel.size}</b> selecionado(s)</span>
          <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <span className="muted" style={{ fontSize: 12 }}>Mover para:</span>
            {STATUS.map((s) => (
              <button key={s.k} className="btn" disabled={busy} style={{ padding: "3px 10px" }}
                onClick={() => bulkStatus(s.k)}>{s.l}</button>
            ))}
            <span style={{ width: 1, height: 20, background: "var(--line)" }} />
            <input placeholder="Responsável" value={bulkAssignee} onChange={(e) => setBulkAssignee(e.target.value)}
              style={{ maxWidth: 160, padding: "4px 8px", fontSize: 13 }} />
            <button className="btn" disabled={busy} onClick={bulkAssign}>Atribuir</button>
            <button className="btn" disabled={busy} onClick={() => apply(Array.from(sel), { assignee: "" })}>Limpar dono</button>
            <button className="btn" onClick={() => setSel(new Set())}>Limpar seleção</button>
          </div>
        </div>
      )}

      {/* Fila */}
      <div className="card2" style={{ marginTop: 12 }}>
        <table className="t">
          <thead><tr>
            <th style={{ width: 28 }}><input type="checkbox" checked={allSel} onChange={toggleAll} /></th>
            <th>#</th><th>Risco</th><th>Alvo</th><th>Sev</th><th>CVSS</th><th>EPSS</th><th>KEV</th>
            <th>Status</th><th>Responsável</th>
          </tr></thead>
          <tbody>
            {filtered.map((f, i) => (
              <tr key={f.id}>
                <td onClick={(e) => e.stopPropagation()}>
                  <input type="checkbox" checked={sel.has(f.id)} onChange={() => toggle(f.id)} />
                </td>
                <td className="mono">{i + 1}</td>
                <td><b>{f.title}</b>
                  {(f.cve_ids || []).length > 0 && (
                    <div className="muted" style={{ fontSize: 11 }}>{f.cve_ids.slice(0, 2).join(", ")}{f.cve_ids.length > 2 ? ` +${f.cve_ids.length - 2}` : ""}</div>
                  )}
                </td>
                <td className="muted">{f.target}{f.port ? `:${f.port}` : ""}</td>
                <td><span className="sevpill" style={{ background: (SEVC[f.severity] || {}).c || "#64748b", fontSize: 10 }}>{(SEVC[f.severity] || {}).l || f.severity}</span></td>
                <td className="mono">{f.cvss != null ? f.cvss.toFixed(1) : "—"}</td>
                <td className="mono">{f.epss != null ? f.epss.toFixed(2) : "—"}</td>
                <td>{f.in_kev ? <span className="kevb">⚡ KEV</span> : <span className="muted">—</span>}</td>
                <td>
                  <select value={f.status || "open"} disabled={busy}
                    onChange={(e) => setRowStatus(f, e.target.value)}
                    style={{ width: "auto", padding: "3px 6px", fontSize: 12, borderColor: (ST[f.status] || ST.open).c }}>
                    {STATUS.map((s) => <option key={s.k} value={s.k}>{s.l}</option>)}
                  </select>
                </td>
                <td>
                  <input defaultValue={f.assignee || ""} placeholder="—" key={f.id + (f.assignee || "")}
                    onBlur={(e) => { const v = e.target.value.trim(); if (v !== (f.assignee || "")) apply([f.id], { assignee: v }); }}
                    onKeyDown={(e) => { if (e.key === "Enter") e.target.blur(); }}
                    style={{ maxWidth: 130, padding: "3px 7px", fontSize: 12 }} />
                </td>
              </tr>
            ))}
            {filtered.length === 0 && <tr><td colSpan={10} className="muted">Nenhum achado com esses filtros.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
