import React from "react";
import { tr } from "./i18n.js";
import Icon from "./Icon.jsx";

// Ficha técnica de uma capacidade: resumo, como funciona, fluxo visual, motor e
// limites. Transparência — o operador consulta no próprio botão da ferramenta.
export function FlowDiagram({ steps }) {
  if (!steps || !steps.length) return null;
  return (
    <div style={{ display: "flex", alignItems: "stretch", flexWrap: "wrap", gap: 0, marginTop: 6 }}>
      {steps.map((s, i) => (
        <React.Fragment key={i}>
          <div style={{
            background: i === 0 ? "var(--accent)" : "var(--card)",
            color: i === 0 ? "#0b0f0b" : "var(--text)",
            border: "1px solid var(--line)", borderRadius: 8,
            padding: "6px 10px", fontSize: 12, fontWeight: 600,
            display: "flex", alignItems: "center", whiteSpace: "nowrap" }}>
            {s}
          </div>
          {i < steps.length - 1 && (
            <div style={{ display: "flex", alignItems: "center", color: "var(--accent)",
              padding: "0 4px", fontSize: 16, fontWeight: 700 }}>→</div>
          )}
        </React.Fragment>
      ))}
    </div>
  );
}

export function FichaConteudo({ tool }) {
  const d = tool.doc || {};
  return (
    <div>
      <p style={{ marginTop: 0 }}>{tool.desc}</p>

      {d.como && (
        <>
          <h4 style={{ margin: "14px 0 4px" }}>{tr("Como funciona")}</h4>
          <p style={{ margin: 0 }}>{d.como}</p>
        </>
      )}

      {d.fluxo && (
        <>
          <h4 style={{ margin: "14px 0 4px" }}>{tr("Fluxo")}</h4>
          <FlowDiagram steps={d.fluxo} />
        </>
      )}

      <div className="row" style={{ gap: 18, flexWrap: "wrap", marginTop: 14 }}>
        {d.motor && (
          <div style={{ flex: "1 1 220px" }}>
            <h4 style={{ margin: "0 0 4px" }}>{tr("Motor e técnica")}</h4>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>{d.motor}</p>
          </div>
        )}
        {d.limites && (
          <div style={{ flex: "1 1 220px" }}>
            <h4 style={{ margin: "0 0 4px" }}>{tr("Limites")}</h4>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>{d.limites}</p>
          </div>
        )}
      </div>
    </div>
  );
}

// Modal completo, para abrir a partir do card da ferramenta.
export default function FichaTecnica({ tool, onClose }) {
  return (
    <div className="modalOverlay" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modalHead">
          <h2><span className="hicon"><Icon name={tool.icon} size={20} /></span> {tr(tool.name)}</h2>
          <button className="iconbtn" onClick={onClose} aria-label={tr("Fechar")}><Icon name="close" size={18} /></button>
        </div>
        <FichaConteudo tool={tool} />
      </div>
    </div>
  );
}
