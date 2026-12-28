import React, { useEffect, useState, useCallback } from "react";
import Icon from "./Icon.jsx";
import { api } from "./api.js";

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
        title={show ? "Ocultar" : "Mostrar"} onClick={() => setShow((s) => !s)}>
        {show ? <Icon name="eyeoff" size={15} /> : <Icon name="eye" size={15} />}
      </button>
    </div>
  );
}

// Chaves de API / integrações: status, edição e ajuda de como obter cada uma.
export default function Integrations() {
  const [items, setItems] = useState(null);
  const [custom, setCustom] = useState([]);
  const [vals, setVals] = useState({});   // {field: novo valor digitado}
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [helpOpen, setHelpOpen] = useState({});

  const load = useCallback(async () => {
    try {
      const resp = await api.getIntegrations();
      setItems(resp.integrations);
      setCustom(resp.custom || []);
    } catch (e) { setErr(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  async function saveOne(it) {
    setMsg(""); setErr("");
    const updates = {};
    for (const f of it.fields) {
      if (vals[f.name] !== undefined) updates[f.name] = vals[f.name];
    }
    if (!Object.keys(updates).length) { setMsg("Nada para salvar."); return; }
    try {
      const r = await api.updateIntegrations(updates);
      setItems(r.integrations);
      setVals((v) => { const n = { ...v }; for (const k of Object.keys(updates)) delete n[k]; return n; });
      setMsg(`${it.label}: salvo.`);
    } catch (e) { setErr(e.message); }
  }
  async function clearField(name, label) {
    if (!window.confirm(`Remover a chave "${label}"?`)) return;
    try { const r = await api.updateIntegrations({ [name]: "" }); setItems(r.integrations); setMsg("Chave removida."); }
    catch (e) { setErr(e.message); }
  }

  if (err && !items) return <div className="err">{err}</div>;
  if (!items) return <div className="muted">Carregando…</div>;

  return (
    <div>
      <p className="muted" style={{ marginTop: 0 }}>
        Chaves de API das integrações. Todas são <b>opcionais</b> — o sistema funciona
        sem elas (com recursos reduzidos). O valor nunca é exibido depois de salvo.
      </p>

      {items.map((it) => (
        <div key={it.id} className="card" style={{ maxWidth: 680 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <h3 style={{ margin: 0 }}>
              {it.label}{" "}
              <span className="status" style={{ background: it.configured ? "#14532d" : "#334155",
                color: it.configured ? "#bbf7d0" : "#cbd5e1", marginLeft: 6 }}>
                {it.configured ? "configurada" : "não configurada"}
              </span>
            </h3>
            <button className="topbtn" title="Como obter" style={{ border: "1px solid var(--line)" }}
              onClick={() => setHelpOpen((h) => ({ ...h, [it.id]: !h[it.id] }))}>?</button>
          </div>

          {helpOpen[it.id] && (
            <div className="info" style={{ fontSize: 13 }}>
              {it.help}
              {it.link && <div style={{ marginTop: 6 }}>
                <a href={it.link} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>
                  Obter chave / instruções ↗
                </a>
              </div>}
            </div>
          )}

          {it.fields.map((f) => (
            <div key={f.name} style={{ marginTop: 8 }}>
              <label className="muted" style={{ fontSize: 12 }}>
                {f.label} {f.configured && <span style={{ color: "#15803d" }}>• configurada</span>}
              </label>
              <div className="row" style={{ gap: 8 }}>
                <SecretInput name={`sec-${f.name}`}
                  placeholder={f.configured ? "•••••••• (deixe em branco para manter)" : "colar a chave"}
                  value={vals[f.name] ?? ""}
                  onChange={(e) => setVals((v) => ({ ...v, [f.name]: e.target.value }))} />
                {f.configured && (
                  <button className="btn" onClick={() => clearField(f.name, f.label)}>Remover</button>
                )}
              </div>
            </div>
          ))}

          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn primary" onClick={() => saveOne(it)}>Salvar</button>
          </div>
        </div>
      ))}

      {msg && <div className="info">{msg}</div>}
      {err && <div className="err">{err}</div>}

      <CustomSection custom={custom} onReload={load} />
    </div>
  );
}

/* ---------------- Integrações personalizadas (Fase 2) ---------------- */
const AUTH_LABELS = {
  header: "Header (ex.: X-Api-Key: chave)",
  bearer: "Bearer token (Authorization)",
  query: "Parâmetro de query (ex.: ?api_key=chave)",
  basic: "Básica (usuário e senha)",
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

  const needsName = form.auth_type === "header" || form.auth_type === "query";
  const nameLabel = form.auth_type === "query" ? "Nome do parâmetro" : "Nome do header";
  const secretLabel = form.auth_type === "basic" ? "Usuário:senha" : "Valor da chave / token";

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
      setMsg(editId ? "Integração atualizada." : "Integração criada.");
      reset(); await onReload();
    } catch (e) { setErr(e.message); }
    finally { setBusy(false); }
  }
  async function testSaved(ci) {
    setErr(""); setMsg(""); setTest(null); setBusy(true);
    try {
      const r = await api.testSavedCustomIntegration(ci.id);
      setMsg(`${ci.name}: ${r.ok ? "conexão OK" : "falhou"} — ${r.detail || ""}`);
    } catch (e) { setErr(e.message); }
    finally { setBusy(false); }
  }
  async function remove(ci) {
    if (!window.confirm(`Excluir a integração "${ci.name}"?`)) return;
    setErr(""); setMsg("");
    try { await api.deleteCustomIntegration(ci.id); await onReload(); }
    catch (e) { setErr(e.message); }
  }

  return (
    <div style={{ marginTop: 26, borderTop: "1px solid var(--line)", paddingTop: 18 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
        <h3 style={{ margin: 0 }}>Integrações personalizadas</h3>
        {!open && <button className="btn primary" onClick={startNew}>+ Nova integração</button>}
      </div>
      <p className="muted" style={{ marginTop: 4 }}>
        Conecte qualquer serviço com chave própria. É <b>aditivo</b> — não afeta as integrações acima.
      </p>

      {custom.length === 0 && !open && (
        <div className="muted" style={{ padding: "10px 0" }}>Nenhuma integração personalizada ainda.</div>
      )}

      {custom.map((ci) => (
        <div key={ci.id} className="card" style={{ maxWidth: 680 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <h3 style={{ margin: 0 }}>
              {ci.name}{" "}
              <span className="status" style={{ background: ci.configured ? "#14532d" : "#334155",
                color: ci.configured ? "#bbf7d0" : "#cbd5e1", marginLeft: 6 }}>
                {ci.configured ? "configurada" : "sem chave"}
              </span>
            </h3>
            <div className="row" style={{ gap: 6 }}>
              <button className="btn" disabled={busy} onClick={() => testSaved(ci)}>Testar</button>
              <button className="btn" onClick={() => startEdit(ci)}>Editar</button>
              <button className="btn danger" onClick={() => remove(ci)}>Excluir</button>
            </div>
          </div>
          {ci.description && <p className="muted" style={{ margin: "6px 0 0", fontSize: 13 }}>{ci.description}</p>}
          <p className="muted" style={{ margin: "6px 0 0", fontSize: 12 }}>
            {ci.base_url || "—"} · {AUTH_LABELS[ci.auth_type] || ci.auth_type}
            {ci.auth_name ? ` · ${ci.auth_name}` : ""}
          </p>
        </div>
      ))}

      {open && (
        <div className="card" style={{ maxWidth: 680, borderColor: "var(--accent)" }}>
          <h3 style={{ marginTop: 0 }}>{editId ? "Editar integração" : "Nova integração"}</h3>
          <div style={{ marginTop: 6 }}>
            <label className="muted" style={{ fontSize: 12 }}>Nome *</label>
            <input placeholder="Ex.: Shodan, VirusTotal, API interna" value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </div>
          <div style={{ marginTop: 8 }}>
            <label className="muted" style={{ fontSize: 12 }}>Descrição</label>
            <input placeholder="Para que serve (opcional)" value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })} />
          </div>
          <div style={{ marginTop: 8 }}>
            <label className="muted" style={{ fontSize: 12 }}>URL base *</label>
            <input placeholder="https://api.servico.com/v1/endpoint" value={form.base_url}
              onChange={(e) => setForm({ ...form, base_url: e.target.value })} />
          </div>
          <div className="row" style={{ marginTop: 8, gap: 8 }}>
            <div style={{ flex: 1, minWidth: 200 }}>
              <label className="muted" style={{ fontSize: 12 }}>Autenticação</label>
              <select value={form.auth_type} style={{ width: "100%" }}
                onChange={(e) => setForm({ ...form, auth_type: e.target.value })}>
                {Object.entries(AUTH_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </div>
            {needsName && (
              <div style={{ flex: 1, minWidth: 160 }}>
                <label className="muted" style={{ fontSize: 12 }}>{nameLabel} *</label>
                <input placeholder={form.auth_type === "query" ? "api_key" : "X-Api-Key"} value={form.auth_name}
                  onChange={(e) => setForm({ ...form, auth_name: e.target.value })} style={{ width: "100%" }} />
              </div>
            )}
          </div>
          <div style={{ marginTop: 8 }}>
            <label className="muted" style={{ fontSize: 12 }}>
              {secretLabel}{editId && <span> — deixe em branco para manter a atual</span>}
            </label>
            <SecretInput name="sec-custom"
              placeholder={form.auth_type === "basic" ? "usuario:senha" : "colar a chave"}
              value={form.secret} onChange={(e) => setForm({ ...form, secret: e.target.value })} />
          </div>

          {test && (
            <div className={test.ok ? "info" : "err"} style={{ marginTop: 10 }}>
              {test.ok ? "✓ Conexão OK" : "✗ Conexão falhou"} — {test.detail}
            </div>
          )}

          <div className="row" style={{ marginTop: 12, gap: 8 }}>
            <button className="btn" disabled={busy} onClick={runTest}>Testar conexão</button>
            <button className="btn primary" disabled={busy} onClick={save}>
              {editId ? "Salvar alterações" : "Criar integração"}
            </button>
            <button className="btn" onClick={reset}>Cancelar</button>
          </div>
        </div>
      )}

      {msg && <div className="info">{msg}</div>}
      {err && <div className="err">{err}</div>}
    </div>
  );
}
