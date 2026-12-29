import React, { useEffect, useState, useCallback, useRef } from "react";
import { tr } from "./i18n.js";
import Icon from "./Icon.jsx";
import { api } from "./api.js";
import { fmtDateTime } from "./branding.js";

const STATE_LABEL = {
  idle: "ocioso", connecting: "conectando…", downloading: "baixando",
  done: tr("concluído"), error: "erro", cancelled: tr("cancelado"),
};
const STATE_COLOR = {
  connecting: "#a16207", downloading: "var(--accent)", done: "#15803d",
  error: "#b91c1c", cancelled: "#334155", idle: "var(--muted)",
};

export default function CveBase() {
  const [st, setSt] = useState(null);
  const [sched, setSched] = useState(null);
  const [msg, setMsg] = useState("");
  const [showLog, setShowLog] = useState(false);
  const timer = useRef(null);
  const logRef = useRef(null);
  const logLen = st?.import?.log?.length || 0;
  useEffect(() => {
    if (showLog && logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [logLen, showLog]);

  const load = useCallback(async () => {
    try {
      const s = await api.cveStatus();
      setSt(s);
      if (s.schedule) setSched((prev) => prev || s.schedule);
    } catch (e) { setMsg(e.message); }
  }, []);

  useEffect(() => {
    load();
    // Poll contínuo enquanto o download estiver rodando.
    timer.current = setInterval(load, 2500);
    return () => clearInterval(timer.current);
  }, [load]);

  async function update(full, resume = false) {
    setMsg(resume ? tr("Retomando o download…")
      : full ? tr("Iniciando download da base completa…") : tr("Atualizando CVEs vistos…"));
    try {
      const r = await api.cveUpdate(full, resume);
      setMsg(r.mensagem || tr("Atualização iniciada."));
      setTimeout(load, 1200);
    } catch (e) { setMsg(`Falha: ${e.message}`); }
  }
  async function doIncremental() {
    setMsg(tr("Verificando atualizações na NVD…"));
    try {
      const r = await api.cveIncremental();
      setMsg(r.mensagem || tr("Atualização incremental iniciada."));
      setTimeout(load, 1200);
    } catch (e) { setMsg(`Falha: ${e.message}`); }
  }
  async function cancelImport() {
    try { await api.cveImportCancel(); setMsg(tr("Cancelamento solicitado…")); setTimeout(load, 1000); }
    catch (e) { setMsg(`Falha: ${e.message}`); }
  }
  async function saveSchedule() {
    try {
      const saved = await api.cveScheduleSet({
        enabled: sched.enabled,
        interval_hours: Number(sched.interval_hours) || 24,
        full: sched.full,
      });
      setSched(saved);
      setMsg(saved.enabled
        ? (tr("Rotina salva: a cada ") + (saved.interval_hours) + "h (" + (saved.full ? tr("base completa") : tr("CVEs vistos")) + ").")
        : tr("Rotina desativada."));
    } catch (e) { setMsg((tr("Falha ao salvar rotina: ") + (e.message))); }
  }

  if (!st) return <div className="muted">{tr("Carregando…")}</div>;
  const imp = st.import || { state: "idle", percent: 0 };
  const running = imp.running;
  const stale = !!imp.stale;  // "baixando" mas sem avanco ha muito tempo = travado

  return (
    <div className="card" style={{ maxWidth: 680 }}>
      <h3>{tr("Base de CVEs")}</h3>
      <div className="muted" style={{ fontSize: 13, marginBottom: 6 }}>
        {tr("Local:")} <b>{st.count}</b> {tr("CVEs")}
        {" · "}{tr("última atualização:")} <b>{st.last_updated ? fmtDateTime(st.last_updated) : "nunca"}</b>
      </div>
      {/* Prontidão para ASSOCIAR aos achados (precisa dos dados de versão/CPE) */}
      {st.count > 0 && (
        st.with_cpe > 0 ? (
          <div style={{ fontSize: 12, marginBottom: 10, color: "#15803d" }}>
            <Icon name="okcircle" size={13} style={{ verticalAlign: "-2px" }} /> {tr("Pronta para associar aos achados —")} <b>{st.with_cpe}</b> {tr("CVE(s) com dados de produto/versão (")}{st.cpe_pct}%).
          </div>
        ) : (
          <div className="err" style={{ fontSize: 12, marginBottom: 10 }}>
            <Icon name="warn" size={13} style={{ verticalAlign: "-2px" }} /> {tr("A base")} <b>{tr("não tem os dados de produto/versão")}</b> {tr("(0 CVEs com CPE) — ela foi baixada antes dessa função.")} <b>{tr("Re-baixe a base completa")}</b> {tr("para habilitar a associação de CVE aos achados.")}
          </div>
        )
      )}

      {/* ---- Monitor do download ---- */}
      <div className="cveopt">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <b style={{ fontSize: 13 }}>{tr("Status do download")}</b>
          <span className="status" style={{ background: STATE_COLOR[imp.state] || "#334155", color: "#fff" }}>
            {STATE_LABEL[imp.state] || imp.state}
          </span>
        </div>
        {(running || imp.state === "done" || imp.state === "cancelled" || imp.state === "error") && (
          <>
            <div className="progwrap" style={{ marginTop: 8 }}>
              <div className="bartrack" style={{ flex: 1 }}>
                <div className="barfill" style={{
                  width: `${imp.percent || 0}%`,
                  background: STATE_COLOR[imp.state] || "var(--accent)" }} />
              </div>
              <span className="muted" style={{ fontSize: 11, whiteSpace: "nowrap" }}>{imp.percent || 0}%</span>
            </div>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              {imp.phase || STATE_LABEL[imp.state]}
              {imp.total ? ` · ${imp.processed}/${imp.total} CVEs` : ""}
              {imp.source ? ` · ${imp.source}` : ""}
            </div>
            {imp.updated_at && (
              <div className="muted" style={{ fontSize: 11 }}>
                {running ? "atualizado" : "finalizado"} {fmtDateTime(imp.finished_at || imp.updated_at)}
              </div>
            )}
          </>
        )}
        {imp.state === "error" && imp.error && (
          <div className="err" style={{ marginTop: 6, fontSize: 12 }}><Icon name="warn" size={13} style={{ verticalAlign: "-2px" }} /> {imp.error}</div>
        )}
        {stale && (
          <div style={{ marginTop: 6, fontSize: 12, color: "#a16207" }}>
            <Icon name="warn" size={13} style={{ verticalAlign: "-2px" }} /> {tr("Sem avanço há")} {imp.stale_seconds}{tr("s — o download parece")} <b>{tr("travado")}</b>
            {" "}{tr("(o worker pode ter sido reiniciado). Ele retoma sozinho quando o worker voltar; se não voltar, use")} <b>{tr("Forçar parada")}</b> {tr("e baixe de novo (continua de onde parou).")}
          </div>
        )}
        <div className="row" style={{ marginTop: 8, gap: 8 }}>
          {running && (
            <button className="btn danger" style={{ padding: "3px 12px" }} onClick={cancelImport}>
              {stale ? <><Icon name="stop" size={14} /> {tr("Forçar parada (travado)")}</> : <><Icon name="stop" size={14} /> {tr("Parar download")}</>}
            </button>
          )}
          {(imp.log || []).length > 0 && (
            <button className="btn" style={{ padding: "3px 12px" }}
              onClick={() => setShowLog((v) => !v)}>
              {showLog ? tr("− log") : tr("+ log (execução ao vivo)")}
            </button>
          )}
        </div>
        {showLog && (imp.log || []).length > 0 && (
          <div ref={logRef} style={{
            background: "#0a0e14", border: "1px solid #1f2937", borderRadius: 6,
            marginTop: 8, padding: "8px 10px", maxHeight: 280, overflow: "auto",
            fontFamily: "ui-monospace, Menlo, Consolas, monospace", fontSize: 12,
          }}>
            {(imp.log || []).map((l, i) => (
              <div key={i} style={{
                color: l.level === "error" ? "#f87171" : l.level === "warn" ? "#fbbf24" : "#d1d5db",
                whiteSpace: "pre-wrap", wordBreak: "break-all", lineHeight: 1.5,
              }}>
                <span style={{ color: "#4b5563" }}>
                  {l.ts ? new Date(l.ts).toLocaleTimeString() : ""}{" "}
                </span>{l.msg}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* ---- Ações manuais ---- */}
      <div className="cveopt">
        <b style={{ fontSize: 13 }}>{tr("Atualização manual")}</b>
        <div className="row" style={{ gap: 8, marginTop: 6, flexWrap: "wrap" }}>
          <button className="btn primary" onClick={() => update(true, stale)} disabled={running && !stale}
            title={tr("Baixa a base completa pela API oficial da NVD (paginada, com progresso).")}>
            {stale ? <><Icon name="download" size={14} /> {tr("Retomar download (de onde parou)")}</> : <><Icon name="download" size={14} /> {tr("Baixar base completa (NVD)")}</>}
          </button>
          <button className="btn" onClick={doIncremental} disabled={(running && !stale) || st.count === 0}
            title={tr("Baixa só os CVEs modificados na NVD desde a última atualização (rápido).")}>
            <><Icon name="refresh" size={14} /> {tr("Verificar atualizações (incremental)")}</>
          </button>
        </div>
        <p className="muted" style={{ fontSize: 11, marginTop: 4 }}>
          {tr("O")} <b>{tr("incremental")}</b> {tr("pega só o que mudou na NVD desde a última atualização — use no dia a dia depois da base completa. Sem")} <b>{tr("NVD_API_KEY")}</b> {tr("o download é lento (5 req/30s); configure no .env para acelerar (gratuita).")}
        </p>
      </div>

      {/* ---- Rotina programada ---- */}
      <div className="cveopt">
        <b style={{ fontSize: 13 }}>{tr("Atualização programada")}</b>
        {sched ? (
          <div className="row" style={{ gap: 10, marginTop: 6, flexWrap: "wrap", alignItems: "center" }}>
            <label className="check">
              <input type="checkbox" checked={sched.enabled}
                onChange={(e) => setSched({ ...sched, enabled: e.target.checked })} /> {tr("Ativar rotina")}
            </label>
            <span className="muted" style={{ fontSize: 12 }}>{tr("a cada")}</span>
            <input type="number" min="1" value={sched.interval_hours} style={{ width: 70 }}
              onChange={(e) => setSched({ ...sched, interval_hours: e.target.value })} />
            <span className="muted" style={{ fontSize: 12 }}>{tr("horas")}</span>
            <select value={sched.full ? "full" : "seen"} style={{ width: "auto" }}
              onChange={(e) => setSched({ ...sched, full: e.target.value === "full" })}>
              <option value="seen">{tr("CVEs vistos (leve)")}</option>
              <option value="full">{tr("Base completa (NVD)")}</option>
            </select>
            <button className="btn primary" onClick={saveSchedule}>{tr("Salvar rotina")}</button>
          </div>
        ) : <div className="muted">{tr("carregando…")}</div>}
        {sched?.last_run && (
          <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
            {tr("Última execução automática:")} {fmtDateTime(sched.last_run)}
            {sched.last_result && ` — ${sched.last_result}`}
          </div>
        )}
      </div>

      {msg && <div className="info" style={{ fontSize: 12, marginTop: 8 }}>{msg}</div>}
    </div>
  );
}
