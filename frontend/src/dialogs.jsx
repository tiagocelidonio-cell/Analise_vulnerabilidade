// Modais profissionais do próprio sistema, em substituição aos
// window.confirm / window.prompt / window.alert nativos do navegador.
//
// API imperativa (retorna Promise), para usar dentro de handlers:
//   await confirmDialog({ title, message, danger, confirmLabel })   -> boolean
//   await promptDialog({ title, message, password, confirmField, minLength }) -> string | null
//   await alertDialog({ title, message })                            -> void
// Também aceitam uma string simples como atalho: confirmDialog("Tem certeza?").
import React, { useEffect, useRef, useState, useCallback } from "react";
import { tr } from "./i18n.js";

let _emit = null;
let _seq = 0;

function normalize(opts) {
  return typeof opts === "string" ? { message: opts } : (opts || {});
}

function request(req) {
  return new Promise((resolve) => {
    if (!_emit) {
      // Fallback de segurança caso o host ainda não esteja montado.
      if (req.type === "confirm") return resolve(window.confirm(req.message || ""));
      if (req.type === "prompt") return resolve(window.prompt(req.message || "", req.defaultValue || ""));
      window.alert(req.message || "");
      return resolve(undefined);
    }
    _emit({ ...req, id: ++_seq, resolve });
  });
}

export const confirmDialog = (opts) => request({ type: "confirm", ...normalize(opts) });
export const promptDialog = (opts) => request({ type: "prompt", ...normalize(opts) });
export const alertDialog = (opts) => request({ type: "alert", ...normalize(opts) });

// Monte UMA vez, no topo da aplicação.
export function DialogHost() {
  const [queue, setQueue] = useState([]);
  useEffect(() => {
    _emit = (req) => setQueue((q) => [...q, req]);
    return () => { _emit = null; };
  }, []);
  const top = queue[0];
  const close = useCallback((result) => {
    setQueue((q) => q.slice(1));
    if (top) top.resolve(result);
  }, [top]);
  if (!top) return null;
  return <Dialog key={top.id} req={top} onClose={close} />;
}

function Dialog({ req, onClose }) {
  const isPrompt = req.type === "prompt";
  const isAlert = req.type === "alert";
  const [val, setVal] = useState(req.defaultValue || "");
  const [val2, setVal2] = useState("");
  const [err, setErr] = useState("");
  const inputRef = useRef(null);
  const okRef = useRef(null);

  useEffect(() => {
    const t = setTimeout(() => {
      if (isPrompt) inputRef.current?.focus();
      else okRef.current?.focus();
    }, 30);
    return () => clearTimeout(t);
  }, [isPrompt]);

  const cancel = useCallback(() => onClose(isPrompt ? null : false), [isPrompt, onClose]);

  const submit = useCallback(() => {
    if (isPrompt) {
      const v = val;
      if (req.required !== false && !v.trim()) { setErr(tr("Campo obrigatório.")); return; }
      if (req.minLength && v.length < req.minLength) {
        setErr(tr("Mínimo de ") + req.minLength + tr(" caracteres.")); return;
      }
      if (req.confirmField && v !== val2) { setErr(tr("Os valores não conferem.")); return; }
      onClose(v);
    } else {
      onClose(true);
    }
  }, [isPrompt, val, val2, req, onClose]);

  const onKeyDown = (e) => {
    if (e.key === "Escape") { e.preventDefault(); cancel(); }
    else if (e.key === "Enter" && e.target.tagName !== "TEXTAREA") { e.preventDefault(); submit(); }
  };

  const okLabel = req.confirmLabel || (isAlert ? tr("OK") : isPrompt ? tr("Salvar") : tr("Confirmar"));

  return (
    <div className="modalOverlay" style={{ zIndex: 70, alignItems: "center" }}
         onMouseDown={(e) => { if (e.target === e.currentTarget) cancel(); }}>
      <div className="modal dlg" role="dialog" aria-modal="true" onKeyDown={onKeyDown}
           style={{ maxWidth: 440, gap: 10 }}>
        {req.title && <h3 className="dlg-title">{req.title}</h3>}
        {req.message && <div className="dlg-msg">{req.message}</div>}

        {isPrompt && (
          <div className="dlg-fields">
            <input ref={inputRef} className="dlg-input"
                   type={req.password ? "password" : (req.inputType || "text")}
                   value={val} placeholder={req.placeholder || ""}
                   autoComplete={req.password ? "new-password" : "off"}
                   onChange={(e) => { setVal(e.target.value); setErr(""); }} />
            {req.confirmField && (
              <input className="dlg-input" type={req.password ? "password" : "text"}
                     value={val2} placeholder={req.confirmPlaceholder || tr("Repita para confirmar")}
                     autoComplete="new-password"
                     onChange={(e) => { setVal2(e.target.value); setErr(""); }} />
            )}
            {err && <div className="dlg-err">{err}</div>}
          </div>
        )}

        <div className="modalFoot" style={{ marginTop: 6 }}>
          {!isAlert && (
            <button className="btn" onClick={cancel}>{req.cancelLabel || tr("Cancelar")}</button>
          )}
          <button ref={okRef} className={`btn ${req.danger ? "danger" : "primary"}`} onClick={submit}>
            {okLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
