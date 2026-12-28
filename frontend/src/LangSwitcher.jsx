import React, { useState, useEffect, useRef } from "react";
import Icon from "./Icon.jsx";
import { LANGS, setLang, useLang } from "./i18n.js";

// Bandeira do Brasil (SVG) para pt-BR; globo (ícone) para o inglês "global".
// SVG porque emoji de bandeira não renderiza no Windows.
export function Flag({ kind, size = 16 }) {
  if (kind === "flag-br") {
    return (
      <svg width={Math.round(size * 1.4)} height={size} viewBox="0 0 28 20"
        aria-hidden="true" style={{ borderRadius: 3, display: "block", flex: "0 0 auto" }}>
        <rect width="28" height="20" fill="#009b3a" />
        <path d="M14 2.5 26 10 14 17.5 2 10Z" fill="#fedf00" />
        <circle cx="14" cy="10" r="4" fill="#002776" />
      </svg>
    );
  }
  return <Icon name="globe" size={size} />;
}

export default function LangSwitcher({ compact = false }) {
  const cur = useLang();
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

  useEffect(() => {
    function onDoc(e) { if (ref.current && !ref.current.contains(e.target)) setOpen(false); }
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, []);

  const active = LANGS.find((l) => l.code === cur) || LANGS[0];
  return (
    <div className="langsw" ref={ref}>
      <button type="button" className="langbtn" onClick={() => setOpen((o) => !o)}
        title="Idioma / Language" aria-haspopup="true" aria-expanded={open}>
        <Flag kind={active.kind} size={16} />
        {!compact && <span className="langlbl">{active.label}</span>}
        <span className="langchev">▾</span>
      </button>
      {open && (
        <div className="langmenu">
          {LANGS.map((l) => (
            <button key={l.code} type="button" className={l.code === cur ? "active" : ""}
              onClick={() => { setLang(l.code); setOpen(false); }}>
              <Flag kind={l.kind} size={16} /> {l.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
