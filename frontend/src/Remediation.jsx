import React, { useEffect, useState, useCallback } from "react";
import { tr } from "./i18n.js";
import Icon from "./Icon.jsx";
import { api } from "./api.js";
import { confirmDialog, alertDialog } from "./dialogs.jsx";
import { downloadXlsx } from "./xlsx.js";

// Ciclo de vida (espelha FINDING_STATUS do App.jsx / do backend).
const STATUS = [
  { k: "open", l: tr("Aberto"), c: "#c2410c" },
  { k: "confirmed", l: tr("Confirmado"), c: "#b91c1c" },
  { k: "in_progress", l: tr("Em correção"), c: "#475569" },
  { k: "mitigated", l: tr("Mitigado"), c: "#0d9488" },
  { k: "fixed", l: tr("Corrigido"), c: "#15803d" },
  { k: "accepted", l: tr("Risco aceito"), c: "#6b7280" },
  { k: "false_positive", l: tr("Falso-positivo"), c: "#94a3b8" },
];
const ST = Object.fromEntries(STATUS.map((s) => [s.k, s]));
const OPEN_STATES = ["open", "confirmed", "in_progress"];

const SEV = [
  { k: "critical", l: tr("Crítico"), c: "#7f1d1d" },
  { k: "high", l: tr("Alto"), c: "#b91c1c" },
  { k: "medium", l: tr("Médio"), c: "#c2410c" },
  { k: "low", l: tr("Baixo"), c: "#a16207" },
  { k: "info", l: "Info", c: "#64748b" },
];
const SEVC = Object.fromEntries(SEV.map((s) => [s.k, s]));
const SEV_RANK = Object.fromEntries(SEV.map((s, i) => [s.k, i]));

function priorityScore(f) {
  // Ordena a fila: severidade, depois KEV, EPSS, CVSS.
  const sev = 5 - (SEV_RANK[f.severity] ?? 5);
  return sev * 100 + (f.in_kev ? 50 : 0) + (f.epss || 0) * 20 + (f.cvss || 0);
}

// SLA por severidade (dias). Espelha app/sla.py::DEFAULT_SLA.
const SLA_DEFAULT = { critical: 7, high: 15, medium: 30, low: 60, info: 0 };
const DAY = 86400000;
function slaDays(policy, sev) {
  const v = (policy || {})[sev];
  const n = v == null ? SLA_DEFAULT[sev] : v;
  return Math.max(0, parseInt(n, 10) || 0);
}
function dueFor(f, policy) {
  const d = slaDays(policy, f.severity);
  // Prazo conta do evento mais recente: reabertura (REQ-01) ou subida de
  // severidade (REQ-36), senão da criação.
  const times = [f.reopened_at, f.severity_raised_at, f.created_at]
    .filter(Boolean).map((t) => new Date(t).getTime());
  if (!times.length || d <= 0) return null;
  return new Date(Math.max(...times) + d * DAY);
}
const daysUntil = (dt, now) => Math.round((dt - now) / DAY);
function slaStateOf(f, policy, now) {
  if (OPEN_STATES.includes(f.status || "open")) {
    const due = dueFor(f, policy);
    if (!due) return { k: "none" };
    const dd = daysUntil(due, now);
    if (dd < 0) return { k: "overdue", d: -dd };
    if (dd <= 3) return { k: "soon", d: dd };
    return { k: "ok", d: dd };
  }
  if ((f.status || "") === "accepted") {
    if (!f.accepted_until) return { k: "noreview" };
    const dd = daysUntil(new Date(f.accepted_until), now);
    return dd < 0 ? { k: "expired", d: -dd } : { k: "review", d: dd };
  }
  return { k: "none" };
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
  const [fSla, setFSla] = useState("");              // "" | overdue | soon | expired
  const [q, setQ] = useState("");
  const [bulkAssignee, setBulkAssignee] = useState("");
  const [slaPolicy, setSlaPolicy] = useState(SLA_DEFAULT);
  const now = new Date();

  const load = useCallback(async () => {
    setLoading(true);
    try { setFindings(await api.listFindings(engagement.id)); setErr(""); }
    catch (e) { setErr(e.message); }
    finally { setLoading(false); }
  }, [engagement.id]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    api.getConfig().then((c) => { if (c?.sla_days) setSlaPolicy(c.sla_days); }).catch(() => {});
  }, []);

  const assignees = Array.from(new Set(findings.map((f) => (f.assignee || "").trim()).filter(Boolean))).sort();
  const counts = STATUS.reduce((a, s) => { a[s.k] = 0; return a; }, {});
  for (const f of findings) counts[f.status || "open"] = (counts[f.status || "open"] || 0) + 1;
  const unassigned = findings.filter((f) => OPEN_STATES.includes(f.status || "open") && !(f.assignee || "").trim()).length;
  const slaOverdue = findings.filter((f) => slaStateOf(f, slaPolicy, now).k === "overdue").length;
  const slaSoon = findings.filter((f) => slaStateOf(f, slaPolicy, now).k === "soon").length;
  const acceptExpired = findings.filter((f) => slaStateOf(f, slaPolicy, now).k === "expired").length;

  const filtered = findings
    .filter((f) => !fStatus || (f.status || "open") === fStatus)
    .filter((f) => !fSev || f.severity === fSev)
    .filter((f) => fAssignee === "" ? true : fAssignee === "__none__" ? !(f.assignee || "").trim() : (f.assignee || "").trim() === fAssignee)
    .filter((f) => !fSla || slaStateOf(f, slaPolicy, now).k === fSla)
    .filter((f) => !q || `${f.title} ${f.target} ${(f.cve_ids || []).join(" ")}`.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => priorityScore(b) - priorityScore(a));

  const allSel = filtered.length > 0 && filtered.every((f) => sel.has(f.id));
  const toggle = (id) => setSel((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n; });
  const toggleAll = () => setSel(allSel ? new Set() : new Set(filtered.map((f) => f.id)));

  async function apply(ids, patch) {
    if (!ids.length) return;
    setBusy(true);
    try { await api.bulkUpdateFindings(engagement.id, { ids, ...patch }); await load(); }
    catch (e) { alertDialog(e.message); }
    finally { setBusy(false); }
  }
  function exportXlsx() {
    const rows = [[tr("Risco"), tr("Alvo"), tr("Severidade"), tr("CVSS"), tr("EPSS"), tr("KEV"),
      tr("Status"), tr("Responsável"), tr("CVEs"), tr("SLA"), tr("Prazo")]];
    for (const f of filtered) {
      const s = slaStateOf(f, slaPolicy, now);
      const acc = (f.status || "") === "accepted";
      let slaTxt = "", prazo = "";
      if (acc) {
        if (s.k === "expired") slaTxt = `${tr("aceite a revisar — vencido há")} ${s.d}${tr("d")}`;
        else if (s.k === "review") slaTxt = `${tr("revisar em")} ${s.d}${tr("d")}`;
        else if (s.k === "noreview") slaTxt = tr("aceite sem data de revisão");
        prazo = f.accepted_until ? f.accepted_until.slice(0, 10) : "";
      } else {
        if (s.k === "overdue") slaTxt = `${tr("vencido há")} ${s.d}${tr("d")}`;
        else if (s.k === "soon") slaTxt = `${tr("vence em")} ${s.d}${tr("d")}`;
        else if (s.k === "ok") slaTxt = `${s.d}${tr("d restantes")}`;
        const due = dueFor(f, slaPolicy);
        prazo = due ? due.toISOString().slice(0, 10) : "";
      }
      rows.push([
        f.title,
        `${f.target || ""}${f.port ? `:${f.port}` : ""}`,
        (SEVC[f.severity] || {}).l || f.severity || "",
        f.cvss != null ? f.cvss : "",
        f.epss != null ? f.epss : "",
        f.in_kev ? tr("Sim") : "",
        (ST[f.status] || ST.open).l,
        f.assignee || "",
        (f.cve_ids || []).join(", "),
        slaTxt, prazo,
      ]);
    }
    const slug = String(engagement.name || `eng-${engagement.id}`).replace(/[^\w.-]+/g, "_");
    downloadXlsx(`remediacao-${slug}`, [{ name: tr("Remediação"), rows, cols: [40, 26, 12, 8, 8, 8, 14, 18, 24, 26, 12] }]);
  }

  const setRowStatus = (f, status) => apply([f.id], { status });
  const bulkStatus = (status) => { apply(Array.from(sel), { status }); };
  const bulkAssign = () => { apply(Array.from(sel), { assignee: bulkAssignee }); setBulkAssignee(""); };

  if (loading) return <div className="muted">{tr("Carregando fila de remediação…")}</div>;
  if (err) return <div className="err">{err}</div>;

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 10, marginBottom: 12 }}>
        <div>
          <h2 style={{ margin: 0 }}>{tr("Fila de remediação")}</h2>
          <p className="muted" style={{ margin: "3px 0 0", fontSize: 13 }}>
            {tr("Ciclo de vida de cada achado — atribua responsável, mova o status e priorize a correção.")}
          </p>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <button className="btn" onClick={exportXlsx} disabled={filtered.length === 0}
            title={tr("Exporta os achados filtrados em planilha (.xlsx)")}>
            {tr("Exportar XLSX")} {filtered.length > 0 ? `(${filtered.length})` : ""}</button>
          <button className="btn" onClick={load}>{tr("Atualizar")}</button>
        </div>
      </div>

      {/* Resumo por status (clicável = filtra) */}
      <div className="dgrid" style={{ gridTemplateColumns: "repeat(8, 1fr)" }}>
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
          <div className="kl" style={{ color: "#c2410c" }}>{tr("Sem responsável")}</div>
          <div className="kn" style={{ fontSize: 22 }}>{unassigned}</div>
        </button>
      </div>

      {/* Alertas de SLA */}
      {(slaOverdue > 0 || acceptExpired > 0) && (
        <div className="info" style={{ marginTop: 12, borderColor: "#fca5a5", background: "#fef2f2",
          display: "flex", gap: 16, flexWrap: "wrap", alignItems: "center" }}>
          {slaOverdue > 0 && (
            <button className="btn" style={{ padding: "3px 10px", borderColor: "#dc2626", color: "#b91c1c" }}
              onClick={() => { setFSla("overdue"); setFStatus(""); }}>
              <Icon name="target" size={13} /> {slaOverdue} {tr("com SLA vencido")}</button>
          )}
          {slaSoon > 0 && <span className="muted" style={{ fontSize: 13 }}>· {slaSoon} {tr("vencendo em breve")}</span>}
          {acceptExpired > 0 && (
            <button className="btn" style={{ padding: "3px 10px", borderColor: "#d97706", color: "#b45309" }}
              onClick={() => { setFSla("expired"); setFStatus(""); }}>
              <Icon name="refresh" size={13} /> {acceptExpired} {tr("aceite(s) de risco a revisar")}</button>
          )}
        </div>
      )}

      {/* Filtros */}
      <div className="card2" style={{ marginTop: 12, padding: "12px 14px" }}>
        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <select value={fStatus} onChange={(e) => setFStatus(e.target.value)} style={{ width: "auto", padding: "5px 9px", fontSize: 13 }}>
            <option value="">{tr("Status: todos")}</option>
            {STATUS.map((s) => <option key={s.k} value={s.k}>{s.l}</option>)}
          </select>
          <select value={fSev} onChange={(e) => setFSev(e.target.value)} style={{ width: "auto", padding: "5px 9px", fontSize: 13 }}>
            <option value="">{tr("Severidade: todas")}</option>
            {SEV.map((s) => <option key={s.k} value={s.k}>{s.l}</option>)}
          </select>
          <select value={fAssignee} onChange={(e) => setFAssignee(e.target.value)} style={{ width: "auto", padding: "5px 9px", fontSize: 13 }}>
            <option value="">{tr("Responsável: todos")}</option>
            <option value="__none__">{tr("— sem responsável —")}</option>
            {assignees.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
          <select value={fSla} onChange={(e) => setFSla(e.target.value)} style={{ width: "auto", padding: "5px 9px", fontSize: 13 }}>
            <option value="">{tr("SLA: todos")}</option>
            <option value="overdue">{tr("Vencidos")}</option>
            <option value="soon">{tr("Vencendo")}</option>
            <option value="expired">{tr("Aceites a revisar")}</option>
          </select>
          <input placeholder={tr("Buscar risco, alvo ou CVE…")} value={q} onChange={(e) => setQ(e.target.value)}
            style={{ flex: 1, minWidth: 180, padding: "5px 9px", fontSize: 13 }} />
          <span className="muted" style={{ fontSize: 12 }}>{filtered.length} {tr("de")} {findings.length}</span>
        </div>
      </div>

      {/* Ações em lote */}
      {sel.size > 0 && (
        <div className="selbar" style={{ marginTop: 10 }}>
          <span><b>{sel.size}</b> {tr("selecionado(s)")}</span>
          <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <span className="muted" style={{ fontSize: 12 }}>{tr("Mover para:")}</span>
            {STATUS.map((s) => (
              <button key={s.k} className="btn" disabled={busy} style={{ padding: "3px 10px" }}
                onClick={() => bulkStatus(s.k)}>{s.l}</button>
            ))}
            <span style={{ width: 1, height: 20, background: "var(--line)" }} />
            <input placeholder={tr("Responsável")} value={bulkAssignee} onChange={(e) => setBulkAssignee(e.target.value)}
              style={{ maxWidth: 160, padding: "4px 8px", fontSize: 13 }} />
            <button className="btn" disabled={busy} onClick={bulkAssign}>{tr("Atribuir")}</button>
            <button className="btn" disabled={busy} onClick={() => apply(Array.from(sel), { assignee: "" })}>{tr("Limpar dono")}</button>
            <button className="btn" onClick={() => setSel(new Set())}>{tr("Limpar seleção")}</button>
          </div>
        </div>
      )}

      {/* Fila */}
      <div className="card2" style={{ marginTop: 12 }}>
        <table className="t">
          <thead><tr>
            <th style={{ width: 28 }}><input type="checkbox" checked={allSel} onChange={toggleAll} /></th>
            <th>#</th><th>{tr("Risco")}</th><th>{tr("Alvo")}</th><th>{tr("Sev")}</th><th>{tr("CVSS")}</th><th>{tr("EPSS")}</th><th>{tr("KEV")}</th>
            <th>{tr("Status")}</th><th>{tr("Responsável")}</th><th>{tr("SLA / prazo")}</th>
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
                  {/* REQ-01/REQ-06: destaque de achado reaberto (regressão ou aceite vencido). */}
                  {f.reopen_count > 0 && (
                    <div style={{ fontSize: 10, marginTop: 2 }}>
                      <span title={tr("Reaberto após regressão ou aceite vencido")}
                        style={{ color: "#b45309", fontWeight: 700 }}>
                        🔁 {tr("reaberto")}{f.reopen_count > 1 ? ` ${f.reopen_count}×` : ""}
                      </span>
                    </div>
                  )}
                </td>
                <td className="muted">{f.target}{f.port ? `:${f.port}` : ""}</td>
                <td><span className="sevpill" style={{ background: (SEVC[f.severity] || {}).c || "#64748b", fontSize: 10 }}>{(SEVC[f.severity] || {}).l || f.severity}</span></td>
                <td className="mono">{f.cvss != null ? f.cvss.toFixed(1) : "—"}</td>
                <td className="mono">{f.epss != null ? f.epss.toFixed(2) : "—"}</td>
                <td>{f.in_kev ? <span className="kevb"><Icon name="zap" size={11} /> {tr("KEV")}</span> : <span className="muted">—</span>}</td>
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
                <td>{(() => {
                  const s = slaStateOf(f, slaPolicy, now);
                  if ((f.status || "") === "accepted") {
                    return (
                      <div className="row" style={{ gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                        <input type="date" key={f.id + (f.accepted_until || "")}
                          defaultValue={f.accepted_until ? f.accepted_until.slice(0, 10) : ""}
                          title={tr("Data de revisão do aceite de risco")}
                          onChange={(e) => apply([f.id], { accepted_until: e.target.value ? new Date(e.target.value + "T12:00:00").toISOString() : null })}
                          style={{ padding: "2px 6px", fontSize: 12 }} />
                        {s.k === "expired" && <span className="sevpill" style={{ background: "#b45309", fontSize: 10 }}>{tr("revisar")}</span>}
                      </div>
                    );
                  }
                  if ((f.status || "") === "mitigated") {
                    return (
                      <input defaultValue={f.mitigation || ""} placeholder={tr("Controle compensatório…")}
                        key={f.id + "mit" + (f.mitigation || "")}
                        title={tr("Controle compensatório (WAF, segmentação, autenticação…)")}
                        onBlur={(e) => { const v = e.target.value.trim(); if (v !== (f.mitigation || "")) apply([f.id], { mitigation: v }); }}
                        onKeyDown={(e) => { if (e.key === "Enter") e.target.blur(); }}
                        style={{ width: "100%", minWidth: 150, padding: "3px 7px", fontSize: 12 }} />
                    );
                  }
                  if (s.k === "overdue") return <span className="sevpill" style={{ background: "#dc2626", fontSize: 10 }}>{tr("vencido há")} {s.d}{tr("d")}</span>;
                  if (s.k === "soon") return <span className="sevpill" style={{ background: "#d97706", fontSize: 10 }}>{tr("vence em")} {s.d}{tr("d")}</span>;
                  if (s.k === "ok") return <span className="muted" style={{ fontSize: 12 }}>{s.d}{tr("d restantes")}</span>;
                  return <span className="muted">—</span>;
                })()}</td>
              </tr>
            ))}
            {filtered.length === 0 && <tr><td colSpan={11} className="muted">{tr("Nenhum achado com esses filtros.")}</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
