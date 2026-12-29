import React, { useEffect, useState, useCallback } from "react";
import { tr } from "./i18n.js";
import Icon from "./Icon.jsx";
import { api } from "./api.js";
import { terms } from "./terms.js";
import { downloadCsv } from "./csv.js";
import { fmtDateTime } from "./branding.js";

// Tela de Relatórios:
//  - Relatório consolidado (PDF/preview) — reúne TUDO da carteira/portfolio.
//  - Benchmarking (PDF/preview/CSV) — anonimizado, SÓ no modo consultoria.
//  - Exportações CSV (achados, unidades/clientes, base de CVEs).
export default function Reports({ me, mode, onBack }) {
  const T = terms(mode);
  const isAdmin = me?.role === "admin";
  // Alvo do consolidado: empresa = todas as unidades; consultoria admin = todos
  // os clientes; consultor = só os seus.
  const scopeLabel = T.empresa
    ? tr("todas as unidades")
    : (isAdmin ? tr("todos os clientes") : tr("meus clientes"));
  const [d, setD] = useState(null);
  const [engs, setEngs] = useState([]);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(async () => {
    try {
      const [ov, es] = await Promise.all([api.overview(), api.listEngagements()]);
      setD(ov); setEngs(es);
    } catch (e) { setErr(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  if (err) return <div className="err">{err}</div>;
  if (!d) return <div className="muted">{tr("Carregando…")}</div>;

  function exportClients() {
    downloadCsv(T.empresa ? "unidades_resumo.csv" : "clientes_resumo.csv", d.top_clients || [], [
      { label: T.Unit, key: "client" },
      { label: tr("Achados"), key: "total" },
      { label: tr("Crítico/Alto"), key: "crit_high" },
      { label: tr("Score médio"), key: "avg_score" },
    ]);
  }
  function exportBenchmark() {
    downloadCsv("benchmarking.csv", d.benchmark || [], [
      { label: tr("Categoria"), key: "category" },
      { label: tr("Clientes"), key: "clients" },
      { label: tr("Prevalência (%)"), key: "prevalence" },
      { label: tr("Ocorrências"), key: "occurrences" },
      { label: tr("Pior severidade"), key: "worst_severity" },
    ]);
  }
  function exportCves() {
    downloadCsv("base_cves.csv", (d.cve_stats || {}).top || [], [
      { label: tr("CVE"), key: "cve_id" },
      { label: T.Units, key: "clients" },
      { label: tr("Prevalência (%)"), key: "prevalence" },
      { label: tr("CVSS"), key: "cvss" },
      { label: tr("EPSS"), get: (c) => (c.epss != null ? Math.round(c.epss * 100) + "%" : "") },
      { label: tr("KEV"), get: (c) => (c.in_kev ? "SIM" : "") },
    ]);
  }
  async function exportAllFindings() {
    setBusy(T.empresa ? tr("Reunindo achados de todas as unidades…") : tr("Reunindo achados de todos os clientes…"));
    try {
      const rows = [];
      for (const e of engs) {
        let fs = [];
        try { fs = await api.listFindings(e.id); } catch { fs = []; }
        for (const f of fs) {
          rows.push({
            cliente: e.client_name, engajamento: e.name,
            severity: f.severity, target: f.target + (f.port ? `:${f.port}` : ""),
            service: f.service, title: f.title, cvss: f.cvss, epss: f.epss,
            kev: f.in_kev ? "SIM" : "", cves: (f.cve_ids || []).join(" "),
            confianca: Math.round((f.confidence || 0) * 100) + "%",
            recomendacao: (f.ai_assessment || {}).recommendation || "",
            data: f.created_at ? fmtDateTime(f.created_at) : "",
          });
        }
      }
      downloadCsv(T.empresa ? "achados_todas_unidades.csv" : "achados_todos_clientes.csv", rows, [
        { label: T.Unit, key: "cliente" }, { label: tr("Trabalho"), key: "engajamento" },
        { label: tr("Severidade"), key: "severity" }, { label: tr("Alvo"), key: "target" },
        { label: tr("Serviço"), key: "service" }, { label: tr("Achado"), key: "title" },
        { label: tr("CVSS"), key: "cvss" }, { label: tr("EPSS"), key: "epss" },
        { label: tr("KEV"), key: "kev" }, { label: tr("CVEs"), key: "cves" },
        { label: tr("Confiança"), key: "confianca" }, { label: tr("Recomendação"), key: "recomendacao" },
        { label: tr("Data"), key: "data" },
      ]);
      setBusy("");
    } catch (e) { setErr(e.message); setBusy(""); }
  }

  return (
    <div>
      <div className="head">
        <div>
          {onBack && <button className="btn" style={{ marginBottom: 8, padding: "3px 10px" }} onClick={onBack}>{tr("← Visão geral")}</button>}
          <h2>{tr("Relatórios")}</h2>
          <p className="muted">
            {tr("Consolidação e exportação de dados —")} {T.empresa
              ? tr("de todas as unidades de negócio.")
              : (isAdmin ? tr("de todos os clientes da plataforma.") : tr("dos clientes que você cadastrou."))}
          </p>
        </div>
      </div>

      {/* 1) Relatório consolidado — reúne TUDO (panorama, programa, risco, CVEs). */}
      <div className="card" style={{ maxWidth: 680 }}>
        <h3>{tr("Relatório consolidado")} ({scopeLabel})</h3>
        <p className="muted" style={{ fontSize: 13 }}>
          {T.empresa
            ? tr("Panorama executivo do risco corporativo: KPIs, saúde do programa (SLA, MTTR), matriz de risco, severidade, exposição validada, ranking por unidade, base de CVEs e insights.")
            : tr("Panorama executivo da carteira: KPIs, saúde do programa (SLA, MTTR), matriz de risco, severidade, exposição validada, ranking por cliente, base de CVEs e insights.")}
        </p>
        <div className="row" style={{ gap: 8 }}>
          <a className="btn" href={api.overviewReportHtmlUrl()} target="_blank" rel="noreferrer"><Icon name="eye" size={14} /> {tr("Preview")}</a>
          <a className="btn primary" href={api.overviewReportPdfUrl()}><Icon name="report" size={14} /> {tr("Relatório PDF")}</a>
        </div>
      </div>

      {/* 2) Benchmarking — anonimizado, só faz sentido entre clientes (consultoria). */}
      {!T.empresa && (
        <div className="card" style={{ maxWidth: 680 }}>
          <h3>{tr("Benchmarking entre clientes")}</h3>
          <p className="muted" style={{ fontSize: 13 }}>
            {tr("Inteligência anônima de vulnerabilidades — matriz de risco comum e prevalência das falhas mais frequentes, sem expor nomes de clientes. Uso interno.")}
          </p>
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <a className="btn" href={api.overviewBenchmarkHtmlUrl()} target="_blank" rel="noreferrer"><Icon name="eye" size={14} /> {tr("Preview")}</a>
            <a className="btn" href={api.overviewBenchmarkPdfUrl()}><Icon name="report" size={14} /> {tr("Benchmarking PDF")}</a>
            <button className="btn" onClick={exportBenchmark}><Icon name="download" size={14} /> {tr("Benchmarking CSV")}</button>
          </div>
        </div>
      )}

      {/* 3) Exportações CSV. */}
      <div className="card" style={{ maxWidth: 680 }}>
        <h3>{tr("Exportar dados (CSV)")}</h3>
        <p className="muted" style={{ fontSize: 13 }}>{tr("Baixe os dados para planilha (abre no Excel).")}</p>
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <button className="btn primary" onClick={exportAllFindings} disabled={!!busy}>
            <Icon name="download" size={14} /> {tr("Achados")} ({scopeLabel})
          </button>
          <button className="btn" onClick={exportClients}><Icon name="download" size={14} /> {T.Units} ({tr("resumo")})</button>
          <button className="btn" onClick={exportCves}><Icon name="download" size={14} /> {tr("Base de CVEs")}</button>
        </div>
        {busy && <div className="info" style={{ marginTop: 8 }}>{busy}</div>}
      </div>
    </div>
  );
}
