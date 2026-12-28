import React from "react";

// Ciclo de gestão de vulnerabilidades (Gartner VM) mapeado às capacidades da
// ferramenta. status: ok (coberto) | part (parcial) | no (pendente).
const PREWORK = [
  { l: "Escopo do programa", hint: "escopo do engajamento", s: "ok" },
  { l: "Papéis e responsabilidades", hint: "usuários + responsável", s: "ok" },
  { l: "Seleção de ferramentas", hint: "catálogo de varreduras", s: "ok" },
  { l: "Política e SLAs", hint: "política de SLA", s: "ok" },
  { l: "Fontes de contexto do ativo", hint: "OSINT, tecnologias", s: "part" },
];
const STAGES = [
  { k: "Assess", items: [
    { l: "Identificar ativos", s: "ok" },
    { l: "Scan", s: "ok" },
    { l: "Relatório", s: "ok" },
  ] },
  { k: "Prioritize", items: [
    { l: "Valor do ativo", hint: "valor de negócio", s: "ok" },
    { l: "Medir exposição", hint: "AEV", s: "ok" },
    { l: "Contexto de ameaça", hint: "CVSS·EPSS·KEV", s: "ok" },
  ] },
  { k: "Act", items: [
    { l: "Remediar", s: "ok" },
    { l: "Mitigar", s: "part" },
    { l: "Aceitar risco", hint: "c/ revisão", s: "ok" },
  ] },
  { k: "Re-assess", items: [
    { l: "Rescan", s: "ok" },
    { l: "Validar", hint: "AEV/recheck", s: "ok" },
  ] },
  { k: "Improve", items: [
    { l: "Eliminar causa", s: "part" },
    { l: "Evoluir processo/SLA", s: "ok" },
    { l: "Avaliar métricas", hint: "MTTR·tendência", s: "ok" },
  ] },
];
const IC = { ok: "✓", part: "◐", no: "○" };
const score = (items) => {
  const v = items.reduce((a, i) => a + (i.s === "ok" ? 1 : i.s === "part" ? 0.5 : 0), 0);
  return Math.round((v / items.length) * 100);
};
const ringColor = (pct) => (pct >= 90 ? "#15803d" : pct >= 50 ? "#d97706" : "#9ca3af");

function Item({ i }) {
  return (
    <div className="si">
      <span className={`cyic ${i.s}`}>{IC[i.s]}</span>
      <span>{i.l}{i.hint && <span className="muted" style={{ fontSize: 11 }}> {i.hint}</span>}</span>
    </div>
  );
}

export default function Cycle() {
  const all = [...PREWORK, ...STAGES.flatMap((s) => s.items)];
  const totalPct = score(all);
  const ok = all.filter((i) => i.s === "ok").length;
  const part = all.filter((i) => i.s === "part").length;

  return (
    <div className="dashwrap">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 23 }}>Ciclo de gestão de vulnerabilidades</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>
            Onde a operação está em cada etapa — modelo Gartner (Assess · Prioritize · Act · Re-assess · Improve)
          </div>
        </div>
        <div style={{ textAlign: "right" }}>
          <span className="vbadge" style={{ background: totalPct >= 90 ? "#dcfce7" : "#fef3c7",
            color: totalPct >= 90 ? "#15803d" : "#b45309", fontSize: 13 }}>
            ● Cobertura do ciclo: {totalPct}%
          </span>
          <div className="muted" style={{ fontSize: 11, marginTop: 5 }}>
            {ok} cobertas · {part} parciais de {all.length} capacidades
          </div>
        </div>
      </div>

      <div className="cyclanes">
        <div className="prework">
          <h3>Prework</h3>
          {PREWORK.map((i, n) => <Item key={n} i={i} />)}
        </div>
        <div>
          <div className="cystages">
            {STAGES.map((st) => {
              const pct = score(st.items);
              return (
                <div key={st.k} className="cystage">
                  <div className="sh">{st.k}
                    <span className="cyring" style={{ background: ringColor(pct) }}>{pct}</span>
                  </div>
                  <div className="sb">{st.items.map((i, n) => <Item key={n} i={i} />)}</div>
                </div>
              );
            })}
          </div>
          <div className="cyhub"><span>→</span><span className="cyhubv">VM</span><span>ciclo contínuo</span><span>↩</span></div>
        </div>
      </div>

      <div className="cylegend">
        <span className="li"><span className="cyic ok" style={{ width: 16, height: 16 }}>✓</span> Coberto</span>
        <span className="li"><span className="cyic part" style={{ width: 16, height: 16 }}>◐</span> Parcial</span>
        <span className="li"><span className="cyic no" style={{ width: 16, height: 16 }}>○</span> Pendente</span>
        <span className="muted">Mapa do programa — abra um cliente para operar cada etapa no Dashboard e na Remediação.</span>
      </div>
    </div>
  );
}
