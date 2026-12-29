import React, { useEffect, useState, useCallback } from "react";
import { tr } from "./i18n.js";
import Icon from "./Icon.jsx";
import { api } from "./api.js";
import { confirmDialog, alertDialog } from "./dialogs.jsx";

// Campo de segredo que NÃO aceita preenchimento automático do navegador.
// Sem isto, o gerenciador de senhas injeta uma senha no campo type=password
// (aparecem "pontinhos" mesmo sem chave configurada) e, pior, um Salvar
// gravaria esse lixo como chave. Truque: readOnly até receber foco + atributos
// que os gerenciadores respeitam. Mantém o mascaramento, com botão mostrar/ocultar.
function SecretInput({ value, onChange, placeholder, name, style }) {
  const [ro, setRo] = useState(true);
  const [show, setShow] = useState(false);
  return (
    <div className="row" style={{ gap: 6, flex: 1, minWidth: 0, ...style }}>
      <input type={show ? "text" : "password"} name={name}
        readOnly={ro} onFocus={() => setRo(false)}
        autoComplete="off" data-lpignore="true" data-1p-ignore=""
        data-form-type="other" spellCheck={false}
        placeholder={placeholder} value={value} onChange={onChange}
        style={{ flex: 1, minWidth: 0 }} />
      <button type="button" className="btn" tabIndex={-1}
        title={show ? tr("Ocultar") : tr("Mostrar")} onClick={() => setShow((s) => !s)}>
        {show ? <Icon name="eyeoff" size={15} /> : <Icon name="eye" size={15} />}
      </button>
    </div>
  );
}

function StatusCell({ ok, labelOn = tr("Configurada"), labelOff = tr("Não configurada") }) {
  return <span className={`sdot ${ok ? "on" : ""}`}>{ok ? labelOn : labelOff}</span>;
}

// Chaves de API / integrações: status, edição e ajuda de como obter cada uma.
export default function Integrations() {
  const [items, setItems] = useState(null);
  const [custom, setCustom] = useState([]);
  const [vals, setVals] = useState({});   // {field: novo valor digitado}
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [editIt, setEditIt] = useState(null);   // integração aberta no modal
  const [helpShow, setHelpShow] = useState(false);
  const [openMenu, setOpenMenu] = useState(null);

  const load = useCallback(async () => {
    try {
      const resp = await api.getIntegrations();
      setItems(resp.integrations);
      setCustom(resp.custom || []);
    } catch (e) { setErr(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  function openEdit(it) {
    setVals((v) => { const n = { ...v }; it.fields.forEach((f) => delete n[f.name]); return n; });
    setHelpShow(false); setMsg(""); setErr(""); setEditIt(it);
  }

  async function saveEdit() {
    setMsg(""); setErr("");
    const updates = {};
    for (const f of editIt.fields) {
      if (vals[f.name] !== undefined) updates[f.name] = vals[f.name];
    }
    if (!Object.keys(updates).length) { setMsg(tr("Nada para salvar.")); return; }
    try {
      const r = await api.updateIntegrations(updates);
      setItems(r.integrations);
      setVals((v) => { const n = { ...v }; for (const k of Object.keys(updates)) delete n[k]; return n; });
      setEditIt(null);
      setMsg(((editIt.label) + tr(": salvo.")));
    } catch (e) { setErr(e.message); }
  }
  async function clearField(name, label) {
    if (!await confirmDialog({ message: (tr("Remover a chave \"") + (label) + "\"?"), danger: true, confirmLabel: tr("Remover") })) return;
    try {
      const r = await api.updateIntegrations({ [name]: "" });
      setItems(r.integrations);
      // atualiza o modal aberto para refletir o novo estado
      setEditIt((cur) => cur && (r.integrations.find((x) => x.id === cur.id) || null));
      setMsg(tr("Chave removida."));
    } catch (e) { setErr(e.message); }
  }
  async function removeAll(it) {
    if (!await confirmDialog({ message: (tr("Remover a(s) chave(s) de ") + (it.label) + "?"), danger: true, confirmLabel: tr("Remover") })) return;
    const updates = {}; it.fields.forEach((f) => { updates[f.name] = ""; });
    try {
      const r = await api.updateIntegrations(updates);
      setItems(r.integrations); setMsg(((it.label) + tr(": chave removida.")));
    } catch (e) { setErr(e.message); }
  }

  if (err && !items) return <div className="err">{err}</div>;
  if (!items) return <div className="muted">{tr("Carregando…")}</div>;

  return (
    <div onClick={() => setOpenMenu(null)}>
      <p className="muted" style={{ marginTop: 0 }}>
        {tr("Chaves de API das integrações. Todas são")} <b>{tr("opcionais")}</b> {tr("— o sistema funciona sem elas (com recursos reduzidos). O valor nunca é exibido depois de salvo.")}
      </p>

      {msg && <div className="info">{msg}</div>}
      {err && <div className="err">{err}</div>}

      <table className="t tusers">
        <thead><tr>
          <th>{tr("Integração")}</th><th>{tr("Status")}</th>
          <th style={{ textAlign: "right", width: 60 }}>{tr("Ações")}</th>
        </tr></thead>
        <tbody>
          {items.map((it) => (
            <tr key={it.id}>
              <td>
                <div className="un">{it.label}</div>
                <div className="ue">{it.fields.map((f) => f.label).join(" · ")}</div>
              </td>
              <td><StatusCell ok={it.configured} /></td>
              <td style={{ textAlign: "right", position: "relative" }}>
                <button className="kebab" title={tr("Ações")}
                  onClick={(e) => { e.stopPropagation(); setOpenMenu(openMenu === it.id ? null : it.id); }}>
                  <Icon name="kebab" size={18} />
                </button>
                {openMenu === it.id && (
                  <div className="kmenu" onClick={(e) => e.stopPropagation()}>
                    <button onClick={() => { setOpenMenu(null); openEdit(it); }}>
                      <Icon name="key" size={15} /> {tr("Editar chave")}{it.fields.length > 1 ? "s" : ""}</button>
                    {it.link && (
                      <button onClick={() => { setOpenMenu(null); window.open(it.link, "_blank", "noreferrer"); }}>
                        <Icon name="info" size={15} /> {tr("Como obter")}</button>
                    )}
                    {it.configured && (
                      <button className="danger" onClick={() => { setOpenMenu(null); removeAll(it); }}>
                        <Icon name="trash" size={15} /> {tr("Remover")}</button>
                    )}
                  </div>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <CustomSection custom={custom} onReload={load} />

      {editIt && (
        <div className="modalOverlay" onClick={() => setEditIt(null)}>
          <div className="modal" style={{ maxWidth: 480 }} onClick={(e) => e.stopPropagation()}>
            <div className="modalHead">
              <h3 style={{ margin: 0 }}>{editIt.label}</h3>
              <button className="btn" onClick={() => setEditIt(null)}><Icon name="close" size={16} /></button>
            </div>
            <div style={{ marginTop: 8 }}><StatusCell ok={editIt.configured} /></div>

            {editIt.fields.map((f) => (
              <div key={f.name} style={{ marginTop: 12 }}>
                <label className="fieldlbl">
                  {f.label}{f.configured && <span style={{ color: "#15803d" }}> {tr("• configurada")}</span>}
                </label>
                <div className="row" style={{ gap: 8 }}>
                  <SecretInput name={`sec-${f.name}`}
                    placeholder={f.configured ? tr("•••••••• (deixe em branco para manter)") : tr("colar a chave")}
                    value={vals[f.name] ?? ""}
                    onChange={(e) => setVals((v) => ({ ...v, [f.name]: e.target.value }))} />
                  {f.configured && (
                    <button className="btn" onClick={() => clearField(f.name, f.label)}>{tr("Remover")}</button>
                  )}
                </div>
              </div>
            ))}

            {editIt.help && (
              <div style={{ marginTop: 14 }}>
                <button className="btn" style={{ fontSize: 12 }} onClick={() => setHelpShow((s) => !s)}>
                  <Icon name="info" size={14} /> {tr("Como obter a chave")}</button>
                {helpShow && (
                  <div className="info" style={{ fontSize: 13, marginTop: 8 }}>
                    {editIt.help}
                    {editIt.link && <div style={{ marginTop: 6 }}>
                      <a href={editIt.link} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>
                        {tr("Obter chave / instruções ↗")}</a>
                    </div>}
                  </div>
                )}
              </div>
            )}

            <div className="modalFoot">
              <button className="btn" onClick={() => setEditIt(null)}>{tr("Cancelar")}</button>
              <button className="btn primary" onClick={saveEdit}>
                <Icon name="check" size={15} /> {tr("Salvar")}</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* ---------------- Integrações personalizadas (Fase 2) ---------------- */
const AUTH_LABELS = {
  header: tr("Header (ex.: X-Api-Key: chave)"),
  bearer: tr("Bearer token (Authorization)"),
  query: tr("Parâmetro de query (ex.: ?api_key=chave)"),
  basic: tr("Básica (usuário e senha)"),
};
const EMPTY = { name: "", description: "", base_url: "", auth_type: "header", auth_name: "", secret: "" };

function CustomSection({ custom, onReload }) {
  const [form, setForm] = useState(EMPTY);
  const [editId, setEditId] = useState(null);   // id em edição, ou null = novo
  const [open, setOpen] = useState(false);
  const [test, setTest] = useState(null);        // {ok, detail} do último teste
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [openMenu, setOpenMenu] = useState(null);

  const needsName = form.auth_type === "header" || form.auth_type === "query";
  const nameLabel = form.auth_type === "query" ? tr("Nome do parâmetro") : tr("Nome do header");
  const secretLabel = form.auth_type === "basic" ? tr("Usuário:senha") : tr("Valor da chave / token");

  function reset() { setForm(EMPTY); setEditId(null); setTest(null); setOpen(false); }
  function startNew() { setForm(EMPTY); setEditId(null); setTest(null); setMsg(""); setErr(""); setOpen(true); }
  function startEdit(ci) {
    setForm({ name: ci.name, description: ci.description || "", base_url: ci.base_url || "",
      auth_type: ci.auth_type, auth_name: ci.auth_name || "", secret: "" });
    setEditId(ci.id); setTest(null); setMsg(""); setErr(""); setOpen(true);
  }

  async function runTest() {
    setErr(""); setMsg(""); setTest(null); setBusy(true);
    try { setTest(await api.testCustomIntegration(form)); }
    catch (e) { setErr(e.message); }
    finally { setBusy(false); }
  }
  async function save() {
    setErr(""); setMsg(""); setBusy(true);
    try {
      if (editId) await api.updateCustomIntegration(editId, form);
      else await api.createCustomIntegration(form);
      setMsg(editId ? tr("Integração atualizada.") : tr("Integração criada."));
      reset(); await onReload();
    } catch (e) { setErr(e.message); }
    finally { setBusy(false); }
  }
  async function testSaved(ci) {
    setErr(""); setMsg(""); setTest(null); setBusy(true);
    try {
      const r = await api.testSavedCustomIntegration(ci.id);
      setMsg(`${ci.name}: ${r.ok ? tr("conexão OK") : tr("falhou")} — ${r.detail || ""}`);
    } catch (e) { setErr(e.message); }
    finally { setBusy(false); }
  }
  async function remove(ci) {
    if (!await confirmDialog({ message: (tr("Excluir a integração \"") + (ci.name) + "\"?"), danger: true, confirmLabel: tr("Excluir") })) return;
    setErr(""); setMsg("");
    try { await api.deleteCustomIntegration(ci.id); await onReload(); }
    catch (e) { setErr(e.message); }
  }

  return (
    <div style={{ marginTop: 26, borderTop: "1px solid var(--line)", paddingTop: 18 }}
      onClick={() => setOpenMenu(null)}>
      <div className="admtoolbar">
        <div>
          <h3 style={{ margin: 0 }}>{tr("Integrações personalizadas")}</h3>
          <p className="muted" style={{ margin: "3px 0 0" }}>
            {tr("Conecte qualquer serviço com chave própria. É")} <b>{tr("aditivo")}</b> {tr("— não afeta as integrações acima.")}
          </p>
        </div>
        <button className="btn primary" onClick={startNew}>
          <Icon name="plus" size={15} /> {tr("Nova integração")}</button>
      </div>

      {custom.length === 0 ? (
        <div className="muted" style={{ padding: "10px 2px" }}>{tr("Nenhuma integração personalizada ainda.")}</div>
      ) : (
        <table className="t tusers">
          <thead><tr>
            <th>{tr("Integração")}</th><th>{tr("Conexão")}</th><th>{tr("Status")}</th>
            <th style={{ textAlign: "right", width: 60 }}>{tr("Ações")}</th>
          </tr></thead>
          <tbody>
            {custom.map((ci) => (
              <tr key={ci.id}>
                <td>
                  <div className="un">{ci.name}</div>
                  {ci.description && <div className="ue">{ci.description}</div>}
                </td>
                <td style={{ fontSize: 12, color: "var(--muted)" }}>
                  <div>{ci.base_url || "—"}</div>
                  <div>{AUTH_LABELS[ci.auth_type] || ci.auth_type}{ci.auth_name ? ` · ${ci.auth_name}` : ""}</div>
                </td>
                <td><StatusCell ok={ci.configured} labelOff={tr("Sem chave")} /></td>
                <td style={{ textAlign: "right", position: "relative" }}>
                  <button className="kebab" title={tr("Ações")}
                    onClick={(e) => { e.stopPropagation(); setOpenMenu(openMenu === ci.id ? null : ci.id); }}>
                    <Icon name="kebab" size={18} />
                  </button>
                  {openMenu === ci.id && (
                    <div className="kmenu" onClick={(e) => e.stopPropagation()}>
                      <button disabled={busy} onClick={() => { setOpenMenu(null); testSaved(ci); }}>
                        <Icon name="flask" size={15} /> {tr("Testar conexão")}</button>
                      <button onClick={() => { setOpenMenu(null); startEdit(ci); }}>
                        <Icon name="settings" size={15} /> {tr("Editar")}</button>
                      <button className="danger" onClick={() => { setOpenMenu(null); remove(ci); }}>
                        <Icon name="trash" size={15} /> {tr("Excluir")}</button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {msg && <div className="info">{msg}</div>}
      {err && <div className="err">{err}</div>}

      {open && (
        <div className="modalOverlay" onClick={reset}>
          <div className="modal" style={{ maxWidth: 560 }} onClick={(e) => e.stopPropagation()}>
            <div className="modalHead">
              <h3 style={{ margin: 0 }}>{editId ? tr("Editar integração") : tr("Nova integração")}</h3>
              <button className="btn" onClick={reset}><Icon name="close" size={16} /></button>
            </div>
            <div style={{ marginTop: 10 }}>
              <label className="fieldlbl">{tr("Nome *")}</label>
              <input placeholder={tr("Ex.: Shodan, VirusTotal, API interna")} value={form.name} style={{ width: "100%" }}
                onChange={(e) => setForm({ ...form, name: e.target.value })} autoFocus />
            </div>
            <div style={{ marginTop: 8 }}>
              <label className="fieldlbl">{tr("Descrição")}</label>
              <input placeholder={tr("Para que serve (opcional)")} value={form.description} style={{ width: "100%" }}
                onChange={(e) => setForm({ ...form, description: e.target.value })} />
            </div>
            <div style={{ marginTop: 8 }}>
              <label className="fieldlbl">{tr("URL base *")}</label>
              <input placeholder={tr("https://api.servico.com/v1/endpoint")} value={form.base_url} style={{ width: "100%" }}
                onChange={(e) => setForm({ ...form, base_url: e.target.value })} />
            </div>
            <div className="row" style={{ marginTop: 8, gap: 8 }}>
              <div style={{ flex: 1, minWidth: 200 }}>
                <label className="fieldlbl">{tr("Autenticação")}</label>
                <select value={form.auth_type} style={{ width: "100%" }}
                  onChange={(e) => setForm({ ...form, auth_type: e.target.value })}>
                  {Object.entries(AUTH_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </select>
              </div>
              {needsName && (
                <div style={{ flex: 1, minWidth: 160 }}>
                  <label className="fieldlbl">{nameLabel} *</label>
                  <input placeholder={form.auth_type === "query" ? "api_key" : "X-Api-Key"} value={form.auth_name}
                    onChange={(e) => setForm({ ...form, auth_name: e.target.value })} style={{ width: "100%" }} />
                </div>
              )}
            </div>
            <div style={{ marginTop: 8 }}>
              <label className="fieldlbl">
                {secretLabel}{editId && <span> {tr("— deixe em branco para manter a atual")}</span>}
              </label>
              <SecretInput name="sec-custom"
                placeholder={form.auth_type === "basic" ? tr("usuario:senha") : tr("colar a chave")}
                value={form.secret} onChange={(e) => setForm({ ...form, secret: e.target.value })} />
            </div>

            {test && (
              <div className={test.ok ? "info" : "err"} style={{ marginTop: 10 }}>
                {test.ok ? tr("Conexão OK") : tr("Conexão falhou")} — {test.detail}
              </div>
            )}

            <div className="modalFoot">
              <button className="btn" onClick={reset}>{tr("Cancelar")}</button>
              <button className="btn" disabled={busy} onClick={runTest}>
                <Icon name="flask" size={15} /> {tr("Testar conexão")}</button>
              <button className="btn primary" disabled={busy} onClick={save}>
                {editId ? tr("Salvar alterações") : tr("Criar integração")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
