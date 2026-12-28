import React, { useState } from "react";
import { tr } from "./i18n.js";
import ToolForm from "./ToolForm.jsx";
import FichaTecnica from "./FichaTecnica.jsx";
import Icon from "./Icon.jsx";
import { CATEGORIES } from "./tools.js";

export default function ToolCatalog({ engagement, onRan, onUpdated }) {
  const [openTool, setOpenTool] = useState(null);
  const [ficha, setFicha] = useState(null);
  const [msg, setMsg] = useState("");

  return (
    <div>
      <div className="head"><div>
        <h2>{tr("Nova varredura")}</h2>
        <p className="muted">{tr("Escolha uma ferramenta, informe o alvo e inicie o scan.")}</p>
      </div></div>

      {msg && <div className="info">{msg}</div>}

      {CATEGORIES.map((c) => (
        <div key={c.cat} style={{ marginTop: 16 }}>
          <h3>{tr(c.cat)}</h3>
          <div className="toolGrid">
            {c.items.map((t) => {
              const lockInt = t.needsIntrusive && !engagement.allow_intrusive;
              const lockExp = t.needsExploit
                && !(engagement.allow_exploitation || engagement.allow_intrusive);
              const locked = lockInt || lockExp;
              return (
                <div key={t.name} className={`toolCard ${locked ? "locked" : ""}`}
                  onClick={() => { if (!locked) setOpenTool(t); }}
                  style={{ cursor: locked ? "not-allowed" : "pointer", opacity: locked ? 0.6 : 1 }}>
                  <div className="toolIcon"><Icon name={t.icon} size={22} /></div>
                  <div style={{ flex: 1 }}>
                    <div className="toolName">{tr(t.name)}</div>
                    <div className="muted" style={{ fontSize: 12 }}>{tr(t.desc)}</div>
                    {lockInt && (
                      <div style={{ fontSize: 11, color: "#a16207" }}>
                        {tr("ative sondas intrusivas em Editar escopo")}
                      </div>
                    )}
                    {lockExp && !lockInt && (
                      <div style={{ fontSize: 11, color: "#a16207" }}>
                        {tr("ative exploração em Editar escopo")}
                      </div>
                    )}
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, alignItems: "flex-end" }}>
                    {t.doc && (
                      <button className="btn" style={{ padding: "2px 8px", fontSize: 11 }}
                        onClick={(e) => { e.stopPropagation(); setFicha(t); }}>{tr("Como funciona")}</button>
                    )}
                    <span className="muted" style={{ fontSize: 12 }}>{tr("Configurar ▸")}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      ))}

      {openTool && (
        <ToolForm engagement={engagement} tool={openTool}
          onClose={() => setOpenTool(null)}
          onUpdated={onUpdated}
          onRan={(m) => { setMsg(m); onRan && onRan(); }} />
      )}
      {ficha && <FichaTecnica tool={ficha} onClose={() => setFicha(null)} />}
    </div>
  );
}
