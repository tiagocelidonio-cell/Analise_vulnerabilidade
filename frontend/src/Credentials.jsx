import React, { useCallback, useEffect, useState } from "react";
import { tr } from "./i18n.js";
import { api } from "./api.js";
import Icon from "./Icon.jsx";
import { confirmDialog, alertDialog } from "./dialogs.jsx";

// Biblioteca de credenciais para o ataque de credenciais (gated).
export default function Credentials() {
  const [lists, setLists] = useState([]);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [editing, setEditing] = useState(null); // {id?,name,kind,content}

  const load = useCallback(async () => {
    try { setLists(await api.listWordlists()); } catch (e) { setErr(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  function newList() { setEditing({ name: "", kind: "passwords", content: "" }); }
  async function edit(l) {
    try { setEditing(await api.getWordlist(l.id)); } catch (e) { setErr(e.message); }
  }
  async function save() {
    setErr(""); setMsg("");
    try {
      const body = { name: editing.name, kind: editing.kind, content: editing.content };
      if (editing.id) await api.updateWordlist(editing.id, body);
      else await api.createWordlist(body);
      setEditing(null); setMsg(tr("Lista salva.")); await load();
    } catch (e) { setErr(e.message); }
  }
  async function remove(l) {
    if (!await confirmDialog({ message: (tr("Excluir a lista \"") + (l.name) + "\"?"), danger: true, confirmLabel: tr("Excluir") })) return;
    try { await api.deleteWordlist(l.id); await load(); } catch (e) { setErr(e.message); }
  }
  function dup(l) {
    api.getWordlist(l.id).then((full) =>
      setEditing({ name: full.name + tr(" (cópia)"), kind: full.kind, content: full.content }))
      .catch((e) => setErr(e.message));
  }

  return (
    <div>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
        <p className="muted" style={{ fontSize: 13 }}>
          {tr("Listas de credenciais usadas no")} <b>{tr("Ataque de Credenciais")}</b> {tr("(senhas, usuários ou pares")} <code>{tr("user:pass")}</code>{tr("). Escolhidas na hora do scan.")}
        </p>
        <button className="btn primary" onClick={newList}>{tr("+ Nova lista")}</button>
      </div>
      {err && <div className="err">{err}</div>}
      {msg && <div className="info">{msg}</div>}

      <table className="t">
        <thead><tr><th>{tr("Nome")}</th><th>{tr("Tipo")}</th><th>{tr("Itens")}</th><th>{tr("Origem")}</th><th></th></tr></thead>
        <tbody>
          {lists.map((l) => (
            <tr key={l.id}>
              <td>{l.name}</td>
              <td><span className="pill" style={{ background: "#334155", fontSize: 10 }}>{l.kind}</span></td>
              <td>{l.count}</td>
              <td>{l.builtin ? <span className="pill" style={{ background: "#475569", fontSize: 10 }}>{tr("público")}</span> : tr("própria")}</td>
              <td className="row">
                <button className="btn" onClick={() => dup(l)} title={tr("Duplicar")}>{tr("Duplicar")}</button>
                {!l.builtin && <button className="btn" onClick={() => edit(l)}>{tr("Editar")}</button>}
                {!l.builtin && <button className="btn danger" onClick={() => remove(l)}>{tr("Excluir")}</button>}
                {l.builtin && <button className="btn" onClick={() => edit(l)}>{tr("Ver")}</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {editing && (
        <div className="modalOverlay" onClick={() => setEditing(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modalHead">
              <h2 style={{ margin: 0 }}>{editing.id ? (editing.builtin ? tr("Lista pública") : tr("Editar lista")) : tr("Nova lista")}</h2>
              <button className="iconbtn" onClick={() => setEditing(null)} aria-label={tr("Fechar")}><Icon name="close" size={18} /></button>
            </div>
            <div className="row">
              <input placeholder={tr("Nome")} value={editing.name} disabled={editing.builtin}
                onChange={(e) => setEditing({ ...editing, name: e.target.value })} />
              <select value={editing.kind} disabled={editing.builtin}
                onChange={(e) => setEditing({ ...editing, kind: e.target.value })}>
                <option value="passwords">{tr("senhas (uma por linha)")}</option>
                <option value="users">{tr("usuários (um por linha)")}</option>
                <option value="pairs">{tr("pares (user:pass por linha)")}</option>
              </select>
            </div>
            <label className="muted" style={{ fontSize: 12, marginTop: 8, display: "block" }}>
              {tr("Conteúdo (uma entrada por linha):")}
            </label>
            <textarea value={editing.content} disabled={editing.builtin}
              onChange={(e) => setEditing({ ...editing, content: e.target.value })}
              style={{ minHeight: 220, fontFamily: "monospace", fontSize: 12 }} />
            {!editing.builtin && (
              <label className="btn" style={{ cursor: "pointer", marginTop: 6, display: "inline-block", padding: "3px 10px" }}>
                {tr("Importar .txt")}
                <input type="file" accept=".txt,text/plain" style={{ display: "none" }}
                  onChange={(e) => { const f = e.target.files?.[0]; if (!f) return;
                    const rd = new FileReader(); rd.onload = () => setEditing((p) => ({ ...p, content: (p.content ? p.content + "\n" : "") + String(rd.result || "") })); rd.readAsText(f); }} />
              </label>
            )}
            <div className="modalFoot">
              <button className="btn" onClick={() => setEditing(null)}>{tr("Fechar")}</button>
              {!editing.builtin && <button className="btn primary" onClick={save}>{tr("Salvar")}</button>}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
