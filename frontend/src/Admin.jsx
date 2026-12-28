import React, { useEffect, useState, useCallback } from "react";
import { tr } from "./i18n.js";
import { api } from "./api.js";
import { applyConfig, branding, fmtDateTime, SKINS } from "./branding.js";
import Icon from "./Icon.jsx";
import CveBase from "./CveBase.jsx";
import CveBrowser from "./CveBrowser.jsx";
import Credentials from "./Credentials.jsx";
import Integrations from "./Integrations.jsx";

const METHOD_COLOR = { POST: "#15803d", PUT: "#1c476b", PATCH: "#b45309", DELETE: "#b91c1c" };

function Audit() {
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState("");
  const [cfg, setCfg] = useState(null);
  const [msg, setMsg] = useState("");
  const load = useCallback(async () => {
    try { setRows(await api.getAudit()); } catch (e) { setErr(e.message); }
    try { setCfg(await api.auditConfig()); } catch { /* ignore */ }
  }, []);
  useEffect(() => { load(); }, [load]);

  async function toggle() {
    try {
      const r = await api.auditSetEnabled(!cfg.enabled);
      setCfg({ ...cfg, enabled: r.enabled });
      setMsg(r.enabled ? tr("Auditoria habilitada.") : tr("Auditoria DESABILITADA — novas ações não serão registradas."));
    } catch (e) { setMsg(`Falha: ${e.message}`); }
  }
  async function purge() {
    if (!window.confirm(tr("Expurgar TODA a trilha de auditoria? Esta ação não pode ser desfeita."))) return;
    try {
      const r = await api.auditPurge();
      setMsg(("Expurgado: " + (r.deleted) + tr(" registro(s) removido(s).")));
      load();
    } catch (e) { setMsg(`Falha: ${e.message}`); }
  }

  if (err) return <div className="err">{err}</div>;
  if (!rows) return <div className="muted">{tr("Carregando…")}</div>;
  return (
    <div>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
        <p className="muted" style={{ marginTop: 0 }}>
          {tr("Últimas ações de alteração no sistema.")}
          {cfg && <> {tr("· estado:")} <b style={{ color: cfg.enabled ? "#15803d" : "#b91c1c" }}>
            {cfg.enabled ? "habilitada" : "desabilitada"}</b>
            {typeof cfg.count === "number" && ` · ${cfg.count} registro(s)`}</>}
        </p>
        <div className="row" style={{ gap: 6 }}>
          {cfg && <button className={`btn ${cfg.enabled ? "" : "primary"}`} onClick={toggle}>
            {cfg.enabled ? tr("Desabilitar auditoria") : tr("Habilitar auditoria")}</button>}
          <button className="btn danger" onClick={purge}>{tr("Expurgar log")}</button>
          <button className="btn" onClick={load}>{tr("Atualizar")}</button>
        </div>
      </div>
      {msg && <div className="info" style={{ fontSize: 12, marginBottom: 8 }}>{msg}</div>}
      <table className="t">
        <thead><tr><th>{tr("Quando")}</th><th>{tr("Usuário")}</th><th>{tr("Ação")}</th><th>{tr("Recurso")}</th><th>{tr("Resultado")}</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <td className="muted" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{fmtDateTime(r.created_at)}</td>
              <td>{r.user}</td>
              <td>{r.action
                ? <span className="pill" style={{ background: (r.detail && r.detail.gated) ? "#7f1d1d" : "#0f766e", fontSize: 10 }}>{r.action}</span>
                : <span className="pill" style={{ background: METHOD_COLOR[r.method] || "#334155", fontSize: 10 }}>{r.method}</span>}</td>
              <td className="muted" style={{ fontSize: 12, wordBreak: "break-all" }}>{r.path}</td>
              <td>{r.status}</td>
            </tr>
          ))}
          {rows.length === 0 && <tr><td colSpan={5} className="muted">{tr("Sem registros.")}</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

const TIMEZONES = [
  "America/Sao_Paulo", "America/Manaus", "America/Belem", "America/Fortaleza",
  "America/Recife", "America/Bahia", "America/Cuiaba", "America/Campo_Grande",
  "America/Noronha", "America/New_York", "America/Chicago", "America/Los_Angeles",
  "Europe/Lisbon", "Europe/London", "Europe/Madrid", "UTC",
];
const COLOR_FIELDS = [
  ["accent", tr("Destaque (verde/ação)")], ["bg", "Fundo"], ["panel", tr("Painel lateral")],
  ["card", tr("Cartão")], ["line", "Bordas"], ["text", "Texto"], ["muted", tr("Texto suave")],
  ["accent2", tr("Secundária")],
];
const FONT_SUGGESTIONS = [
  "'Plus Jakarta Sans', system-ui, sans-serif",
  "'Inter', system-ui, sans-serif",
  "system-ui, -apple-system, sans-serif",
  "Arial, Helvetica, sans-serif",
  "Georgia, 'Times New Roman', serif",
];
const HEADING_SUGGESTIONS = [
  "'IBM Plex Mono', ui-monospace, monospace",
  "'Plus Jakarta Sans', system-ui, sans-serif",
  "'Space Grotesk', system-ui, sans-serif",
  "Georgia, serif",
];

/* ---------------- Usuários ---------------- */
function Users({ me, appMode }) {
  const empresa = appMode === "empresa";
  const roleName = (role) => role === "admin"
    ? (empresa ? "Gestor" : "Admin")
    : (empresa ? "Analista" : "Consultor");
  const roleHelp = empresa
    ? tr("O gestor administra o sistema; os analistas gerenciam e atualizam tudo.")
    : tr("Admin enxerga todos os clientes; consultores veem apenas os que cadastraram.");
  const initials = (u) => {
    const s = (u.name || u.email || "?").trim();
    const p = s.split(/[\s@._-]+/).filter(Boolean);
    return ((p[0]?.[0] || "") + (p[1]?.[0] || "")).toUpperCase() || s[0].toUpperCase();
  };
  const [users, setUsers] = useState([]);
  const [q, setQ] = useState("");
  const [form, setForm] = useState({ email: "", name: "", password: "", role: "analyst" });
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [openMenu, setOpenMenu] = useState(null);

  const load = useCallback(async () => {
    try { setUsers(await api.listUsers()); } catch (e) { setErr(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  async function create(e) {
    e.preventDefault(); setErr(""); setMsg("");
    try {
      await api.createUser(form);
      setForm({ email: "", name: "", password: "", role: "analyst" });
      setShowCreate(false);
      setMsg(tr("Usuário criado.")); await load();
    } catch (e) { setErr(e.message); }
  }
  async function remove(u) {
    if (!window.confirm((tr("Excluir o usuário ") + (u.email) + "?"))) return;
    try { await api.deleteUser(u.id); await load(); } catch (e) { setErr(e.message); }
  }
  async function toggleRole(u) {
    const role = u.role === "admin" ? "analyst" : "admin";
    try { await api.updateUser(u.id, { email: u.email, password: "", role }); await load(); }
    catch (e) { setErr(e.message); }
  }
  async function resetPw(u) {
    setErr(""); setMsg("");
    const pw = window.prompt(
      (tr("Definir NOVA senha para ") + (u.email) + tr(" (mínimo 6 caracteres).\n"))
      + (tr("O usuário deve trocá-la depois no próprio perfil.")));
    if (pw == null) return;                 // cancelou
    if (pw.trim().length < 6) { setErr(tr("A nova senha deve ter ao menos 6 caracteres.")); return; }
    try {
      await api.resetUserPassword(u.id, pw.trim());
      setMsg((tr("Senha de ") + (u.email) + tr(" redefinida. Informe a nova senha ao usuário.")));
    } catch (e) { setErr(e.message); }
  }

  const filtered = users.filter((u) => {
    const t = q.trim().toLowerCase();
    return !t || (u.email + " " + (u.name || "")).toLowerCase().includes(t);
  });

  return (
    <div onClick={() => setOpenMenu(null)}>
      <div className="head"><div>
        <h3 style={{ margin: 0 }}>{tr("Usuários e acesso")}</h3>
        <p className="muted" style={{ margin: "3px 0 0" }}>{roleHelp}</p>
      </div></div>

      {err && <div className="err">{err}</div>}
      {msg && <div className="info">{msg}</div>}

      <div className="admtoolbar">
        <div className="searchwrap">
          <Icon name="search" size={15} className="si" />
          <input placeholder={tr("Buscar por nome ou e-mail…")} value={q}
            onChange={(e) => setQ(e.target.value)} />
        </div>
        <div className="toolbarright">
          <span className="muted" style={{ fontSize: 13 }}>
            <b>{filtered.length}</b> {tr("de")} {users.length} {tr("usuário(s)")}</span>
          <button className="btn primary" onClick={() => {
            setForm({ email: "", name: "", password: "", role: "analyst" });
            setErr(""); setShowCreate(true);
          }}><Icon name="useradd" size={15} /> {tr("Criar usuário")}</button>
        </div>
      </div>

      <table className="t tusers">
        <thead><tr>
          <th>{tr("Usuário")}</th><th>{tr("Papel")}</th><th>{tr("Status")}</th>
          <th style={{ textAlign: "right", width: 60 }}>{tr("Ações")}</th>
        </tr></thead>
        <tbody>
          {filtered.map((u) => {
            const target = u.role === "admin" ? "analyst" : "admin";
            const self = u.id === me.id;
            return (
              <tr key={u.id}>
                <td>
                  <div className="urow">
                    <span className="uav">{initials(u)}</span>
                    <span className="ustk">
                      <div className="un">{u.name || u.email.split("@")[0]}
                        {self && <span className="muted" style={{ fontWeight: 400 }}> {tr("· você")}</span>}</div>
                      <div className="ue">{u.email}</div>
                    </span>
                  </div>
                </td>
                <td>
                  <span className="rbadge" style={u.role === "admin"
                    ? { color: "var(--accent)", borderColor: "var(--accent)" }
                    : { color: "var(--muted)" }}>
                    <Icon name={u.role === "admin" ? "shield" : "user"} size={12}
                      style={{ verticalAlign: "-2px" }} /> {roleName(u.role)}
                  </span>
                </td>
                <td><span className={`sdot ${u.is_active ? "on" : ""}`}>{u.is_active ? "Ativo" : "Inativo"}</span></td>
                <td style={{ textAlign: "right", position: "relative" }}>
                  <button className="kebab" title={tr("Ações")} aria-haspopup="true"
                    aria-expanded={openMenu === u.id}
                    onClick={(e) => { e.stopPropagation(); setOpenMenu(openMenu === u.id ? null : u.id); }}>
                    <Icon name="kebab" size={18} />
                  </button>
                  {openMenu === u.id && (
                    <div className="kmenu" onClick={(e) => e.stopPropagation()}>
                      <button onClick={() => { setOpenMenu(null); resetPw(u); }}>
                        <Icon name="key" size={15} /> {tr("Resetar senha")}</button>
                      {!self && (
                        <button onClick={() => { setOpenMenu(null); toggleRole(u); }}>
                          <Icon name="userrole" size={15} /> {tr("Tornar")} {roleName(target).toLowerCase()}</button>
                      )}
                      {!self && (
                        <button className="danger" onClick={() => { setOpenMenu(null); remove(u); }}>
                          <Icon name="trash" size={15} /> {tr("Excluir")}</button>
                      )}
                    </div>
                  )}
                </td>
              </tr>
            );
          })}
          {!filtered.length && (
            <tr><td colSpan={4} className="muted" style={{ textAlign: "center", padding: 24 }}>
              {tr("Nenhum usuário encontrado.")}</td></tr>
          )}
        </tbody>
      </table>

      {showCreate && (
        <div className="modalOverlay" onClick={() => setShowCreate(false)}>
          <form className="modal" style={{ maxWidth: 440 }}
            onClick={(e) => e.stopPropagation()} onSubmit={create}>
            <div className="modalHead">
              <h3 style={{ margin: 0 }}>{tr("Criar usuário")}</h3>
              <button type="button" className="btn" onClick={() => setShowCreate(false)}>
                <Icon name="close" size={16} /></button>
            </div>
            <div style={{ marginTop: 14 }}>
              <label className="fieldlbl">{tr("E-mail de acesso")}</label>
              <input placeholder={tr("nome@empresa.com")} type="email" value={form.email} style={{ width: "100%" }}
                onChange={(e) => setForm({ ...form, email: e.target.value })} required autoFocus />
            </div>
            <div style={{ marginTop: 10 }}>
              <label className="fieldlbl">{tr("Nome")}</label>
              <input placeholder={tr("Nome e sobrenome")} value={form.name} style={{ width: "100%" }}
                onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>
            <div style={{ marginTop: 10 }}>
              <label className="fieldlbl">{tr("Senha inicial")}</label>
              <input placeholder={tr("mínimo 6 caracteres")} type="password" value={form.password} style={{ width: "100%" }}
                onChange={(e) => setForm({ ...form, password: e.target.value })} required />
            </div>
            <div style={{ marginTop: 10 }}>
              <label className="fieldlbl">{tr("Papel")}</label>
              <select value={form.role} style={{ width: "100%" }}
                onChange={(e) => setForm({ ...form, role: e.target.value })}>
                <option value="analyst">{roleName("analyst")}</option>
                <option value="admin">{roleName("admin")}</option>
              </select>
            </div>
            {err && <div className="err">{err}</div>}
            <div className="modalFoot">
              <button type="button" className="btn" onClick={() => setShowCreate(false)}>{tr("Cancelar")}</button>
              <button className="btn primary" type="submit">
                <Icon name="useradd" size={15} /> {tr("Criar usuário")}</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

/* ---------------- Config compartilhada ---------------- */
function useConfig() {
  const [cfg, setCfg] = useState(null);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  useEffect(() => { (async () => {
    try { setCfg(await api.getConfig()); } catch (e) { setErr(e.message); }
  })(); }, []);
  async function save(patch) {
    setMsg(""); setErr("");
    try {
      const saved = await api.updateConfig(patch);
      setCfg(saved); applyConfig(saved); setMsg("Salvo.");
    } catch (e) { setErr(e.message); }
  }
  return { cfg, setCfg, save, msg, err };
}

/* ---------------- Política de SLA por severidade ---------------- */
const SLA_SEV = [
  { k: "critical", l: tr("Crítico") }, { k: "high", l: tr("Alto") },
  { k: "medium", l: tr("Médio") }, { k: "low", l: tr("Baixo") }, { k: "info", l: "Info" },
];
function Sla() {
  const { cfg, setCfg, save, msg, err } = useConfig();
  if (!cfg) return <div className="muted">{tr("Carregando…")}</div>;
  const pol = cfg.sla_days || {};
  const setDay = (k, v) => setCfg({ ...cfg, sla_days: { ...pol, [k]: Math.max(0, parseInt(v, 10) || 0) } });
  return (
    <div className="card" style={{ maxWidth: 560 }}>
      <h3>{tr("Política de SLA")}</h3>
      <p className="muted" style={{ fontSize: 13, marginTop: 0 }}>
        {tr("Prazo de correção por severidade, em dias. O prazo de cada achado nasce da data em que foi encontrado. Use")} <b>0</b> {tr("para a severidade sem prazo. A fila de Remediação sinaliza o que está vencido ou vencendo.")}
      </p>
      {SLA_SEV.map((s) => (
        <div key={s.k} className="row" style={{ alignItems: "center", gap: 10, marginBottom: 8 }}>
          <span style={{ width: 90 }}>{s.l}</span>
          <input type="number" min="0" value={pol[s.k] ?? ""} onChange={(e) => setDay(s.k, e.target.value)}
            style={{ width: 90, padding: "5px 8px" }} />
          <span className="muted" style={{ fontSize: 12 }}>{tr("dias")}</span>
        </div>
      ))}
      <div className="row" style={{ marginTop: 12 }}>
        <button className="btn primary" onClick={() => save({ sla_days: cfg.sla_days })}>{tr("Salvar")}</button>
      </div>
      {msg && <div className="info">{msg}</div>}
      {err && <div className="err">{err}</div>}
    </div>
  );
}

/* ---------------- Plataforma (nome + logo) ---------------- */
function Platform() {
  const { cfg, setCfg, save, msg, err } = useConfig();
  if (!cfg) return <div className="muted">{tr("Carregando…")}</div>;
  function onLogo(e) {
    const f = e.target.files?.[0]; if (!f) return;
    if (f.size > 500 * 1024) { alert(tr("Logo muito grande (máx. 500 KB).")); return; }
    const reader = new FileReader();
    reader.onload = () => setCfg({ ...cfg, logo: reader.result });
    reader.readAsDataURL(f);
  }
  return (
    <div className="card" style={{ maxWidth: 560 }}>
      <h3>{tr("Nome e logotipo")}</h3>
      <label className="muted" style={{ fontSize: 12 }}>{tr("Nome da plataforma")}</label>
      <input value={cfg.platform_name || ""} onChange={(e) => setCfg({ ...cfg, platform_name: e.target.value })} />
      <label className="muted" style={{ fontSize: 12, marginTop: 10 }}>{tr("Logotipo")}</label>
      <div className="row" style={{ alignItems: "center", gap: 12 }}>
        <div style={{ width: 280, height: 64, background: "var(--panel)", border: "1px solid var(--line)",
          borderRadius: 6, display: "flex", alignItems: "center", justifyContent: "center", overflow: "hidden", padding: 6 }}>
          <img src={cfg.logo || "/logo.svg"} alt={tr("logo")}
            style={{ height: "100%", width: "auto", maxWidth: "100%", objectFit: "contain" }} />
        </div>
        <label className="btn" style={{ cursor: "pointer" }}>
          {tr("Enviar logo (PNG/SVG)")}
          <input type="file" accept="image/*" style={{ display: "none" }} onChange={onLogo} />
        </label>
        {cfg.logo && <button className="btn" onClick={() => setCfg({ ...cfg, logo: "" })}>{tr("Remover")}</button>}
      </div>
      <div className="row" style={{ marginTop: 12 }}>
        <button className="btn primary" onClick={() => save({ platform_name: cfg.platform_name, logo: cfg.logo || "" })}>{tr("Salvar")}</button>
      </div>
      {msg && <div className="info">{msg}</div>}
      {err && <div className="err">{err}</div>}
    </div>
  );
}

/* ---------------- Identidade visual (cores + fontes) ---------------- */
function Identity() {
  const { cfg, setCfg, save, msg, err } = useConfig();
  if (!cfg) return <div className="muted">{tr("Carregando…")}</div>;
  const colors = { ...branding.colors, ...(cfg.colors || {}) };
  const setColor = (k, v) => setCfg({ ...cfg, colors: { ...(cfg.colors || {}), [k]: v } });
  // Pre-visualiza ao vivo.
  const preview = () => applyConfig({ ...cfg, colors });
  const applySkin = (sk) => {
    const next = { ...cfg, colors: { ...SKINS[sk].colors } };
    setCfg(next);
    applyConfig(next);  // pré-visualiza na hora
  };
  return (
    <div className="card" style={{ maxWidth: 640 }}>
      <h3>{tr("Tema (skin)")}</h3>
      <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>
        {tr("Escolha um tema pronto (contraste texto/fundo garantido) e, se quiser, ajuste as cores abaixo.")}
      </p>
      <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 14 }}>
        {Object.entries(SKINS).map(([k, sk]) => (
          <button key={k} className="btn" style={{ padding: "6px 10px", display: "flex", gap: 8, alignItems: "center" }}
            onClick={() => applySkin(k)} title={sk.name}>
            <span style={{ display: "flex", gap: 2 }}>
              {["bg", "card", "text", "accent"].map((c) => (
                <span key={c} style={{ width: 12, height: 12, borderRadius: 3, background: sk.colors[c], border: "1px solid rgba(128,128,128,.4)" }} />
              ))}
            </span>
            {sk.name}
          </button>
        ))}
      </div>
      <h3>{tr("Cores")}</h3>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
        {COLOR_FIELDS.map(([k, label]) => (
          <div key={k} className="row" style={{ gap: 8, alignItems: "center" }}>
            <input type="color" value={colors[k] || "#000000"} style={{ width: 42, height: 32, padding: 2 }}
              onChange={(e) => { setColor(k, e.target.value); }} onBlur={preview} />
            <input value={colors[k] || ""} onChange={(e) => setColor(k, e.target.value)} onBlur={preview}
              style={{ width: 100 }} />
            <span className="muted" style={{ fontSize: 12 }}>{label}</span>
          </div>
        ))}
      </div>

      <h3 style={{ marginTop: 16 }}>{tr("Fontes")}</h3>
      <label className="muted" style={{ fontSize: 12 }}>{tr("Fonte do corpo")}</label>
      <input list="fonts" value={cfg.font || ""} onChange={(e) => setCfg({ ...cfg, font: e.target.value })} />
      <datalist id="fonts">{FONT_SUGGESTIONS.map((f) => <option key={f} value={f} />)}</datalist>
      <label className="muted" style={{ fontSize: 12, marginTop: 8 }}>{tr("Fonte dos títulos")}</label>
      <input list="hfonts" value={cfg.heading_font || ""} onChange={(e) => setCfg({ ...cfg, heading_font: e.target.value })} />
      <datalist id="hfonts">{HEADING_SUGGESTIONS.map((f) => <option key={f} value={f} />)}</datalist>

      <div className="row" style={{ marginTop: 14, gap: 8 }}>
        <button className="btn" onClick={preview}>{tr("Pré-visualizar")}</button>
        <button className="btn primary" onClick={() => save({ colors, font: cfg.font || "", heading_font: cfg.heading_font || "" })}>{tr("Salvar")}</button>
      </div>
      <p className="muted" style={{ fontSize: 11 }}>{tr("As fontes precisam estar disponíveis (sistema ou carregadas). Dica: comece pelo \"Destaque\" (cor dos botões de ação).")}</p>
      {msg && <div className="info">{msg}</div>}
      {err && <div className="err">{err}</div>}
    </div>
  );
}

/* ---------------- Data / hora / fuso ---------------- */
function Clock() {
  const { cfg, setCfg, save, msg, err } = useConfig();
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, []);
  if (!cfg) return <div className="muted">{tr("Carregando…")}</div>;
  let preview = "-";
  try { preview = new Date(now).toLocaleString("pt-BR", { timeZone: cfg.timezone }); } catch { /* */ }
  return (
    <div className="card" style={{ maxWidth: 520 }}>
      <h3>{tr("Data, hora e fuso horário")}</h3>
      <label className="muted" style={{ fontSize: 12 }}>{tr("Fuso horário (todas as datas do sistema usam este fuso)")}</label>
      <input list="tzs" value={cfg.timezone || ""} onChange={(e) => setCfg({ ...cfg, timezone: e.target.value })} />
      <datalist id="tzs">{TIMEZONES.map((t) => <option key={t} value={t} />)}</datalist>
      <p style={{ marginTop: 10 }}>{tr("Agora, nesse fuso:")} <b>{preview}</b></p>
      <div className="row" style={{ marginTop: 8 }}>
        <button className="btn primary" onClick={() => save({ timezone: cfg.timezone })}>{tr("Salvar")}</button>
      </div>
      {msg && <div className="info">{msg}</div>}
      {err && <div className="err">{err}</div>}
    </div>
  );
}

// Abas agrupadas por tema (g = grupo), para a Administração não virar uma fileira
// longa e solta de botões.
const GROUPS = [
  { k: "acesso", label: "Acesso", icon: "access", desc: tr("Usuários e papéis") },
  { k: "dados", label: tr("Dados e integrações"), icon: "data", desc: tr("Chaves, CVEs, credenciais") },
  { k: "sistema", label: "Sistema", icon: "system", desc: tr("Plataforma, marca, relógio") },
  { k: "saude", label: tr("Governança e saúde"), icon: "health", desc: tr("Auditoria, APTS, motor") },
];
const SECTIONS = [
  { k: "users", label: tr("Usuários"), g: "acesso" },
  { k: "integrations", label: tr("Integrações / API Keys"), g: "dados" },
  { k: "cve", label: tr("Base de CVEs"), g: "dados" },
  { k: "cvesearch", label: tr("Consultar CVEs"), g: "dados" },
  { k: "credentials", label: "Credenciais", g: "dados" },
  { k: "platform", label: "Plataforma", g: "sistema" },
  { k: "identity", label: tr("Identidade visual"), g: "sistema" },
  { k: "clock", label: tr("Data / hora"), g: "sistema" },
  { k: "sla", label: tr("Política de SLA"), g: "saude" },
  { k: "audit", label: "Auditoria", g: "saude" },
  { k: "governance", label: tr("Governança / APTS"), g: "saude" },
  { k: "diag", label: tr("Diagnóstico do motor"), g: "saude" },
];

function Governance() {
  const [g, setG] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => { api.governance().then(setG).catch((e) => setErr(e.message)); }, []);
  if (err) return <div className="err">{err}</div>;
  if (!g) return <div className="muted">{tr("Carregando…")}</div>;
  return (
    <div>
      <div className="card" style={{ borderLeft: "3px solid #0fdb2b" }}>
        <h3 style={{ margin: 0 }}>{tr("Nível de autonomia")}</h3>
        <div className="row" style={{ gap: 10, marginTop: 8, alignItems: "center" }}>
          <span className="pill" style={{ background: "#14532d" }}>{g.nivel_autonomia.atual}</span>
          <span className="muted">→</span>
          <span className="pill" style={{ background: "#334155" }}>{g.nivel_autonomia.caminho}</span>
        </div>
        <p className="muted" style={{ fontSize: 13, marginTop: 10 }}>{g.nivel_autonomia.resumo}</p>
      </div>
      <p className="muted" style={{ fontSize: 12, margin: "12px 0 6px" }}>
        {tr("Alinhamento ao OWASP Autonomous Penetration Testing Standard. Cada controle aponta para um mecanismo real da plataforma.")}
      </p>
      {g.dominios.map((d) => (
        <div key={d.dominio} className="card">
          <h3 style={{ margin: "0 0 8px" }}>{d.dominio}</h3>
          <table className="t">
            <tbody>
              {d.controles.map((c, i) => (
                <tr key={i}>
                  <td style={{ width: 28 }}><span className="pill" style={{ background: "#14532d", fontSize: 10 }}>✓</span></td>
                  <td style={{ fontSize: 14 }}>{c.controle}</td>
                  <td className="muted" style={{ fontSize: 12 }}>{c.mecanismo}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </div>
  );
}

function Diagnostics() {
  const [data, setData] = useState(null);
  const [worker, setWorker] = useState(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");

  const run = useCallback(async () => {
    setLoading(true); setErr("");
    try {
      const [d, w] = await Promise.all([api.diagnosticsTools(), api.workerHealth().catch(() => null)]);
      setData(d); setWorker(w);
    } catch (e) { setErr(e.message); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { run(); }, [run]);

  const s = data?.summary;
  return (
    <div className="card">
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <h3 style={{ margin: 0 }}>{tr("Diagnóstico do motor")}</h3>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: 12 }}>
            {tr("Testa cada ferramenta de verdade (presença + execução + versão). Rode após cada deploy para garantir que os scans vão produzir resultado.")}
          </p>
        </div>
        <button className="btn" onClick={run} disabled={loading}>{loading ? tr("testando…") : tr("↻ Re-testar")}</button>
      </div>

      {err && <div className="err" style={{ marginTop: 8 }}>{err}</div>}

      <div className="row" style={{ gap: 8, marginTop: 10, flexWrap: "wrap" }}>
        <span className="pill" style={{ background: "#334155" }}
          title={tr("Endereço que o painel usa para falar com a API. Se não for /api, o navegador está tentando a porta 8000 direto — causa clássica de 'Failed to fetch'.")}>
          {tr("Painel → API:")} {api.base}
        </span>
        {worker && (
          <span className="pill" style={{ background: worker.alive ? "#14532d" : "#7f1d1d" }}>
            {worker.alive ? (tr("● Worker ativo (") + (worker.age_seconds ?? "?") + "s)") : tr("● Worker inativo")}
          </span>
        )}
        {s && (
          <span className="pill" style={{ background: s.motor_pronto ? "#14532d" : "#7f1d1d" }}>
            {s.motor_pronto ? tr("✓ Ferramentas essenciais OK") : (tr("⚠ Falta essencial: ") + (s.essenciais_com_falha.join(", ")))}
          </span>
        )}
        {s && <span className="pill" style={{ background: "#334155" }}>{s.ok}/{s.total} {tr("presentes · opcionais ausentes não bloqueiam")}</span>}
      </div>

      {data && (
        <table className="t" style={{ marginTop: 10 }}>
          <thead><tr><th>{tr("Ferramenta (capacidade)")}</th><th>{tr("Status")}</th><th>{tr("Versão / detalhe")}</th><th>{tr("Se faltar")}</th></tr></thead>
          <tbody>
            {data.tools.map((t) => (
              <tr key={t.key}>
                <td>{t.label}{t.essential && <span className="pill" style={{ background: "#1c476b", fontSize: 9, marginLeft: 6 }}>{tr("essencial")}</span>}</td>
                <td><span className="pill" style={{ background: t.ok ? "#14532d" : (t.essential ? "#7f1d1d" : "#475569"), fontSize: 10 }}>
                  {t.ok ? tr("✓ OK") : (t.essential ? tr("✗ FALHA") : tr("opcional"))}</span></td>
                <td style={{ fontSize: 11 }}>{t.version}{t.path ? <div className="muted" style={{ fontSize: 10 }}>{t.path}</div> : null}</td>
                <td className="muted" style={{ fontSize: 11 }}>{t.impact}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted small" style={{ marginTop: 8 }}>
        {tr("Se uma ferramenta")} <b>{tr("essencial")}</b> {tr("estiver em FALHA na VM, reconstrua a imagem com")} <code>{tr("docker compose build --no-cache")}</code> {tr("e")} <code>{tr("up -d")}</code>{tr(". Ela é instalada no Dockerfile do backend. Ferramentas opcionais ausentes não impedem o scan.")}
      </p>

      <FunctionalTests />
    </div>
  );
}

function FunctionalTests() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");

  async function run() {
    setLoading(true); setErr("");
    try { setData(await api.diagnosticsFunctional()); }
    catch (e) { setErr(e.message); }
    finally { setLoading(false); }
  }

  const BADGE = {
    operacional: ["#14532d", tr("✓ operacional")],
    "com problema": ["#7f1d1d", tr("✗ com problema")],
    "indisponível": ["#475569", tr("— indisponível")],
  };
  const s = data?.summary;
  return (
    <div style={{ marginTop: 18, borderTop: "1px solid var(--line)", paddingTop: 14 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <h3 style={{ margin: 0 }}>{tr("Teste funcional por ferramenta")}</h3>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: 12 }}>
            {tr("Roda cada motor contra um alvo local controlado e confirma que ele produz o resultado esperado. Mais lento — leva alguns segundos.")}
          </p>
        </div>
        <button className="btn primary" onClick={run} disabled={loading}>
          {loading ? tr("rodando…") : tr("Rodar testes")}</button>
      </div>

      {err && <div className="err" style={{ marginTop: 8 }}>{err}</div>}

      {s && (
        <div className="row" style={{ gap: 8, marginTop: 10, flexWrap: "wrap" }}>
          <span className="pill" style={{ background: s.tudo_ok ? "#14532d" : "#7f1d1d" }}>
            {s.tudo_ok ? tr("✓ Todos os motores operacionais") : (tr("⚠ Com problema: ") + (s.com_problema.join(", ")))}
          </span>
          <span className="pill" style={{ background: "#334155" }}>{s.operacionais}/{s.total} {tr("operacionais")}</span>
        </div>
      )}

      {data && (
        <table className="t" style={{ marginTop: 10 }}>
          <thead><tr><th>{tr("Ferramenta")}</th><th>{tr("Status")}</th><th>{tr("Detalhe")}</th></tr></thead>
          <tbody>
            {data.tools.map((t) => {
              const [bg, txt] = BADGE[t.status] || ["#475569", t.status];
              return (
                <tr key={t.key}>
                  <td>{t.label}</td>
                  <td><span className="pill" style={{ background: bg, fontSize: 10 }}>{txt}</span></td>
                  <td className="muted" style={{ fontSize: 11 }}>{t.detail}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}

export default function Admin({ me, appMode }) {
  const [grp, setGrp] = useState("acesso");
  const [sec, setSec] = useState("users");
  const curSec = SECTIONS.find((s) => s.k === sec) || SECTIONS[0];
  // O "respiro" (breadcrumb) vem da SEÇÃO ativa, não do grupo expandido — assim
  // o conteúdo continua rotulado mesmo com todos os grupos recolhidos.
  const curGroup = GROUPS.find((g) => g.k === curSec.g) || GROUPS[0];

  function openGroup(g) {
    // Clicar no grupo já aberto RECOLHE (permite deixar tudo fechado).
    if (grp === g.k) { setGrp(null); return; }
    setGrp(g.k);
    const items = SECTIONS.filter((s) => s.g === g.k);
    if (items.length && !items.some((s) => s.k === sec)) setSec(items[0].k);
  }

  return (
    <div>
      <div className="head"><div>
        <h2>{tr("Administração do sistema")}</h2>
        <p className="muted">
          {tr("Fuso atual:")} {branding.timezone} · {fmtDateTime(new Date().toISOString())}
          {" · "}{tr("Modo:")} <b>{appMode === "empresa" ? "Empresa" : "Consultoria"}</b>
          <span className="muted"> {tr("— definido no deploy em APP_MODE")}</span>
        </p>
      </div></div>

      <div className="admwrap">
        <nav className="admnav" aria-label={tr("Seções da administração")}>
          {GROUPS.map((g) => {
            const items = SECTIONS.filter((s) => s.g === g.k);
            if (!items.length) return null;
            const open = grp === g.k;
            return (
              <div key={g.k}>
                <button className={`admgrp ${open ? "open" : ""}`}
                  aria-expanded={open} onClick={() => openGroup(g)}>
                  <span><span className="ico"><Icon name={g.icon} size={16} /></span>{g.label}</span>
                  <span className="chev">{open ? "▾" : "▸"}</span>
                </button>
                {open && (
                  <div className="admsubs">
                    {items.map((s) => (
                      <button key={s.k} className={`admsub ${sec === s.k ? "active" : ""}`}
                        onClick={() => setSec(s.k)}>{s.label}</button>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </nav>

        <section className="admcontent">
          <p className="muted" style={{ margin: "0 0 14px", fontSize: 13 }}>
            <Icon name={curGroup.icon} size={13} style={{ verticalAlign: "-2px" }} /> {curGroup.label} <span style={{ opacity: .5 }}>›</span> <b>{curSec.label}</b>
          </p>
          {sec === "users" && <Users me={me} appMode={appMode} />}
          {sec === "integrations" && <Integrations />}
          {sec === "cve" && <CveBase />}
          {sec === "cvesearch" && <CveBrowser />}
          {sec === "credentials" && <Credentials />}
          {sec === "platform" && <Platform />}
          {sec === "identity" && <Identity />}
          {sec === "clock" && <Clock />}
          {sec === "sla" && <Sla />}
          {sec === "audit" && <Audit />}
          {sec === "governance" && <Governance />}
          {sec === "diag" && <Diagnostics />}
        </section>
      </div>
    </div>
  );
}
