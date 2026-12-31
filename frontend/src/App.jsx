import React, { useEffect, useState, useCallback } from "react";
import { api, getToken } from "./api.js";
import { branding, onBrandingChange, fmtDate, fmtDateTime, useBranding, toggleTheme } from "./branding.js";
import Icon from "./Icon.jsx";
import LangSwitcher from "./LangSwitcher.jsx";
import { DialogHost, confirmDialog, promptDialog, alertDialog } from "./dialogs.jsx";
import {t, useLang, tr, lang } from "./i18n.js";
import Dashboard from "./Dashboard.jsx";
import ToolCatalog from "./ToolCatalog.jsx";
import Assets from "./Assets.jsx";
import Remediation from "./Remediation.jsx";
import RootCause from "./RootCause.jsx";
import Cycle, { CycleCockpit } from "./Cycle.jsx";
import Documents from "./Documents.jsx";
import { terms } from "./terms.js";
// Valor de negócio do ativo (Prioritize "Assign value" da Gartner).
const BUSINESS_VALUE = [
  { k: "critical", l: tr("Crítico"), c: "#7f1d1d" },
  { k: "high", l: tr("Alto"), c: "#b91c1c" },
  { k: "medium", l: tr("Médio"), c: "#c2410c" },
  { k: "low", l: tr("Baixo"), c: "#15803d" },
];
const bvMeta = (k) => BUSINESS_VALUE.find((v) => v.k === k) || BUSINESS_VALUE[2];
import Topology from "./Topology.jsx";
import OtIot from "./OtIot.jsx";
import ToolForm from "./ToolForm.jsx";
import { FLAT_TOOLS } from "./tools.js";
import { downloadCsv } from "./csv.js";
import Overview from "./Overview.jsx";
import ScanConsole from "./ScanConsole.jsx";
import Admin from "./Admin.jsx";
import Reports from "./Reports.jsx";
import Profile from "./Profile.jsx";
import Login from "./Login.jsx";

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const ENGAGEMENT_TYPES = [
  { v: "vuln_analysis", l: tr("Análise de Vulnerabilidades") },
  { v: "pentest_blackbox", l: tr("Pentest Blackbox") },
  { v: "pentest_graybox", l: tr("Pentest Graybox") },
  { v: "pentest_whitebox", l: tr("Pentest Whitebox") },
  { v: "pentest_internal", l: tr("Pentest Interno / Rede") },
  { v: "wireless", l: "Wireless" },
  { v: "red_team", l: tr("Red Team") },
];
const ENG_TYPE_LABEL = Object.fromEntries(ENGAGEMENT_TYPES.map((t) => [t.v, t.l]));
const FINDING_STATUS = [
  { v: "open", l: tr("Aberto"), c: "#334155" },
  { v: "confirmed", l: tr("Confirmado"), c: "#b45309" },
  { v: "in_progress", l: tr("Em correção"), c: "#475569" },
  { v: "fixed", l: tr("Corrigido"), c: "#15803d" },
  { v: "accepted", l: tr("Risco aceito"), c: "#6b7280" },
  { v: "false_positive", l: tr("Falso-positivo"), c: "#475569" },
];
const FSTATUS = Object.fromEntries(FINDING_STATUS.map((s) => [s.v, s]));
const STATUS_PT = {
  queued: tr("na fila"), running: tr("em andamento"), completed: tr("concluído"),
  failed: tr("falhou"), cancelled: tr("cancelado"), paused: tr("pausado"),
};
const COLLECTOR_LABEL = {
  port_scan: tr("Descoberta de Portas"), http_probe: tr("Reconhecimento Web"),
  web_content: tr("Conteúdo Exposto"), web_vuln: tr("Verificação de Vulnerabilidades"),
  subdomain_enum: tr("Enumeração de Ativos"), wayback: tr("Arquivos Históricos"),
  google_dorks: tr("Busca por Exposições"), validate: tr("Validação (SAFE)"),
  validate_intrusive: tr("Validação avançada"), tech_detect: tr("Tecnologias"),
  osint: tr("OSINT"), screenshot: tr("Captura de Tela"), leaks: tr("Vazamentos"),
  ot_scan: tr("Inventário OT/IoT"),
};
function agoText(ts) {
  if (!ts) return null;
  const s = Math.max(0, Math.round((Date.now() - new Date(ts).getTime()) / 1000));
  const v = s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}min` : `${Math.floor(s / 3600)}h`;
  return lang === "en" ? `${v} ago` : (tr("há ") + (v));
}
function secsSince(ts) {
  if (!ts) return null;
  return (Date.now() - new Date(ts).getTime()) / 1000;
}
function scanTypeLabel(collectors) {
  if (!collectors || !collectors.length) return tr("padrão");
  return collectors.map((c) => COLLECTOR_LABEL[c] || c).join(" + ");
}
const SEV_COLOR = {
  critical: "#7f1d1d", high: "#b91c1c", medium: "#c2410c",
  low: "#a16207", info: "#334155",
};
const SEV_LABEL = {
  critical: tr("Crítico"), high: tr("Alto"), medium: tr("Médio"),
  low: tr("Baixo"), info: tr("Info"),
};

// Alterna tema claro/escuro (marca EXPOZ é fixa). Re-renderiza via useBranding.
function ThemeToggle() {
  const b = useBranding();
  const dark = b.theme === "dark";
  return (
    <button className="topbtn" title={dark ? tr("Tema claro") : tr("Tema escuro")}
      onClick={toggleTheme}><Icon name={dark ? "sun" : "moon"} size={17} /></button>
  );
}

// Logo EXPOZ que acompanha o tema (claro/escuro).
function BrandLogo({ className, alt }) {
  const b = useBranding();
  return <img src={b.logo} alt={alt || b.appName} className={className} />;
}

function Pill({ sev }) {
  return (
    <span className="pill" style={{ background: SEV_COLOR[sev] || "#334155" }}>
      {sev.toUpperCase()}
    </span>
  );
}

function NewEngagement({ onCreated, mode }) {
  const T = terms(mode);
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({
    client_name: "", name: "", engagement_type: "vuln_analysis", scope: "",
    authorized: false, authorized_by: "", allow_intrusive: false,
    allow_exploitation: false, auto_recon: false,
  });
  const [err, setErr] = useState("");

  async function submit(e) {
    e.preventDefault();
    setErr("");
    try {
      const body = {
        ...form,
        scope: form.scope.split("\n").map((s) => s.trim()).filter(Boolean),
      };
      const eng = await api.createEngagement(body);
      setForm({ client_name: "", name: "", engagement_type: "vuln_analysis", scope: "",
        authorized: false, authorized_by: "", allow_intrusive: false,
        allow_exploitation: false, auto_recon: false });
      setOpen(false);
      onCreated(eng);
    } catch (e) { setErr(e.message); }
  }

  if (!open)
    return <button className="btn block" onClick={() => setOpen(true)}>{tr("+ Adicionar")} {T.unit}</button>;

  return (
    <form className="card" onSubmit={submit} autoComplete="off">
      <h3>{T.empresa ? tr("Nova unidade de negócio") : tr("Novo engagement")}</h3>
      {/* input isca invisivel: absorve o autofill do navegador */}
      <input type="text" name="fakeusernameremembered" style={{ display: "none" }} />
      <input placeholder={T.Unit} value={form.client_name} name="eng_client"
        autoComplete="off" autoCorrect="off" spellCheck="false"
        onChange={(e) => setForm({ ...form, client_name: e.target.value })} required />
      <input placeholder={tr("Nome do trabalho (ex: Externo Q4)")} value={form.name} name="eng_name"
        autoComplete="off"
        onChange={(e) => setForm({ ...form, name: e.target.value })} required />
      <label className="muted" style={{ fontSize: 12 }}>{tr("Modalidade")}</label>
      <select value={form.engagement_type}
        onChange={(e) => setForm({ ...form, engagement_type: e.target.value })}>
        {ENGAGEMENT_TYPES.map((t) => <option key={t.v} value={t.v}>{t.l}</option>)}
      </select>
      <textarea placeholder={tr("Escopo (um por linha): 10.0.0.0/24, example.com, 1.2.3.4")}
        value={form.scope} rows={3} autoComplete="off"
        onChange={(e) => setForm({ ...form, scope: e.target.value })} />
      {!T.empresa && (
        <input placeholder={tr("Autorizado por (email/nome)")} value={form.authorized_by} name="eng_auth_by"
          autoComplete="off"
          onChange={(e) => setForm({ ...form, authorized_by: e.target.value })} />
      )}
      <div className="perms">
        <div className="permhd">{tr("Opções do escopo")}</div>
        {[
          T.empresa
            ? { key: "authorized", label: tr("Ciência"), req: true,
                desc: tr("Estou ciente de que a análise de vulnerabilidades é um mecanismo de segurança e deve ser executada com cuidado, para não gerar indisponibilidade de sistemas.") }
            : { key: "authorized", label: tr("Autorização"), req: true,
                desc: tr("Confirmo que estou autorizado a escanear este escopo. Obrigatório para iniciar o scan.") },
          { key: "allow_intrusive", label: tr("Sondas intrusivas"),
            desc: tr("Sondas ativas, porém não-destrutivas. Opt-in — habilita checagens mais fundas sem alterar dados.") },
          { key: "allow_exploitation", label: tr("Exploração"),
            desc: tr("Habilita os passos ofensivos; o operador confirma cada ação antes de executar. Nada roda sozinho.") },
          { key: "auto_recon", label: tr("Recon automático"),
            desc: tr("Varre sozinho os subdomínios descobertos durante o scan.") },
        ].map((p) => (
          <div className="prow" key={p.key}>
            <div className="pl">
              <span className="pname">{p.label}</span>
              {p.req && <span className="reqpill">{tr("obrigatório")}</span>}
              <span className="permi" tabIndex={0}>
                <Icon name="info" size={14} />
                <span className="permtip">{p.desc}</span>
              </span>
            </div>
            <label className="sw">
              <input type="checkbox" checked={form[p.key]}
                onChange={(e) => setForm({ ...form, [p.key]: e.target.checked })} />
              <span className="swt" />
            </label>
          </div>
        ))}
      </div>
      {err && <div className="err">{err}</div>}
      <div className="row">
        <button className="btn primary" type="submit">{tr("Criar")}</button>
        <button className="btn" type="button" onClick={() => setOpen(false)}>{tr("Cancelar")}</button>
      </div>
    </form>
  );
}

// Classificacao FUNCIONAL dos achados por tipo (para agrupar na aba Achados).
const TYPE_ORDER = ["vuln", "ports", "web", "tech", "assets", "emails", "exposure", "ot", "leaks", "other"];
const TYPE_LABEL = {
  vuln: tr("Vulnerabilidades (CVE)"),
  ports: tr("Portas abertas / serviços"),
  web: tr("Serviços web / integrações"),
  tech: tr("Tecnologias"),
  assets: tr("Subdomínios e ativos"),
  emails: "E-mails",
  exposure: tr("Exposições e configuração"),
  ot: tr("OT / IoT"),
  leaks: tr("Vazamentos"),
  other: tr("Outras informações"),
};
const TYPE_ICON = {
  vuln: "k_vuln", ports: "k_ports", web: "k_web", tech: "k_tech", assets: "k_assets",
  emails: "k_emails", exposure: "k_exposure", ot: "k_ot", leaks: "k_leaks", other: "k_other",
};
const EMAIL_RE = /[^@\s]+@[^@\s]+\.[^@\s]+/; // endereço real (com @) — não casa hostname
function findingType(f) {
  const svc = (f.service || "").toLowerCase();
  const d = f.data || {};
  const title = f.title || "";
  if (d.ot) return "ot";
  if (svc === "exploit" || d.vuln) return "vuln";   // XSS/SQLi confirmados
  if ((f.cve_ids || []).length > 0) return "vuln";
  if (d.source === "leaks" || svc === "leak" || svc === "leaks" || d.breach) return "leaks";
  // E-mail: pelo DADO (data.email/emails) OU por um ENDEREÇO real no título
  // (tem @). Um host chamado "email.cliente.com" NAO casa (não tem @) — foi o
  // que antes jogava headers no grupo errado; e achados antigos sem data.email
  // agora caem certo pelo endereço no título "E-mail público: x@y.com".
  if (d.email || (Array.isArray(d.emails) && d.emails.length) || EMAIL_RE.test(title)) return "emails";
  if (svc === "tech") return "tech";
  if (svc === "subdomain" || svc === "host") return "assets";
  if (svc === "osint") {
    // OSINT de domínio/IP -> ativos; e-mail já foi tratado acima.
    return "assets";
  }
  if (svc === "tls" || d.weakness || d.path || d.listing) return "exposure";
  if (svc === "http" || svc === "https") return "web";
  if (f.port) return "ports";
  return "other";
}

// Chips de uma letra para a coluna "Achado" + legenda embaixo da tabela.
const EXPO_LETTER = { Confirmado: "C", Exposto: "E", Mitigado: "M", Inferido: "F", Informativo: "I" };
// A cor-base de cada chip vira um "tom" com contraste por tema (ver .lchip.tone-*
// em styles.css): escuro = fundo sólido escuro + glifo claro; claro = tint + glifo
// escuro. Passar a cor no inline reprovava AA no tema escuro (tint 12% sobre o card).
const CHIP_TONE = {
  "#2563eb": "info", "#475569": "persist", "#64748b": "persist",
  "#b91c1c": "danger", "#dc2626": "danger", "#b45309": "cve", "#15803d": "mitig",
};
const chipTone = (c) => CHIP_TONE[(c || "").toLowerCase()] || "info";
function Lchip({ l, c, count, title }) {
  return (
    <span className={`lchip tone-${chipTone(c)}`} title={title}>
      {l}{count != null && <sup>{count}</sup>}
    </span>
  );
}
const EXPO_COLOR = { Confirmado: "#b91c1c", Exposto: "#dc2626", Mitigado: "#15803d", Inferido: "#64748b", Informativo: "#2563eb" };
function findingChips(f) {
  const cx = [];
  if (f.data?.kind === "coverage") cx.push({ l: "I", c: "#2563eb", title: tr("Relatório de cobertura: o que foi testado e o resultado. Não é uma vulnerabilidade.") });
  if (f.data?.kind === "api_surface") cx.push({ l: "I", c: "#2563eb", title: tr("Superfície exposta mapeada (informativo)") });
  if (f.times_seen > 1) cx.push({ l: "P", c: "#475569", count: f.times_seen, title: tr("encontrado em múltiplos scans") });
  if (f.ai_assessment?.exploit_available) cx.push({ l: "X", c: "#b91c1c", title: tr("existe exploit público conhecido") });
  if (f.data?.potential_cves?.length > 0) cx.push({ l: "V", c: "#b45309", count: f.data.potential_cves.length, title: tr("CVEs conhecidos do produto — versão não confirmada") });
  if (f.data?.exposure) cx.push({ l: EXPO_LETTER[f.data.exposure.level_pt] || f.data.exposure.level_pt[0], c: EXPO_COLOR[f.data.exposure.level_pt] || f.data.exposure.color, title: f.data.exposure.reason });
  return cx;
}
function FindingsLegend() {
  const items = [
    { l: "I", c: "#2563eb", label: tr("Informativo — não é vulnerabilidade") },
    { l: "P", c: "#475569", label: tr("Persiste — visto em vários scans") },
    { l: "X", c: "#b91c1c", label: tr("Exploit público conhecido") },
    { l: "V", c: "#b45309", label: tr("CVEs potenciais do produto") },
    { l: "C", c: "#b91c1c", label: tr("Exposição: Confirmado") },
    { l: "E", c: "#dc2626", label: tr("Exposição: Exposto") },
    { l: "M", c: "#15803d", label: tr("Exposição: Mitigado") },
    { l: "F", c: "#64748b", label: tr("Exposição: Inferido") },
  ];
  return (
    <div className="legend">
      <span className="legtitle">{tr("Legenda")}</span>
      {items.map((it) => (
        <span className="legitem" key={it.l + it.label}>
          <span className={`lchip tone-${chipTone(it.c)}`}>{it.l}</span>
          <span className="legtext">{it.label}</span>
        </span>
      ))}
    </div>
  );
}

function FindingRow({ f, selected, onToggle, onUpdated }) {
  const [open, setOpen] = useState(false);
  const [assignee, setAssignee] = useState(f.assignee || "");
  const [notes, setNotes] = useState(f.notes || "");
  const [zoom, setZoom] = useState(null);  // src da screenshot ampliada (lightbox)
  const a = f.ai_assessment || {};
  const st = FSTATUS[f.status] || FSTATUS.open;

  useEffect(() => {
    if (!zoom) return;
    const onKey = (e) => { if (e.key === "Escape") setZoom(null); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [zoom]);

  async function setStatus(status) {
    try { await api.updateFinding(f.id, { status }); onUpdated && onUpdated(); }
    catch (e) { alertDialog(e.message); }
  }
  async function saveMeta() {
    try { await api.updateFinding(f.id, { assignee, notes }); onUpdated && onUpdated(); }
    catch (e) { alertDialog(e.message); }
  }

  return (
    <>
      <tr className="click" onClick={() => setOpen(!open)}>
        <td onClick={(e) => e.stopPropagation()}>
          <input type="checkbox" checked={selected} onChange={() => onToggle(f)} />
        </td>
        <td><Pill sev={f.severity} /></td>
        <td><span className="pill" style={{ background: st.c, fontSize: 10 }}>{st.l}</span></td>
        <td>{f.target}{f.port ? `:${f.port}` : ""}</td>
        <td>{f.title}
          {findingChips(f).map((c, i) => <Lchip key={i} {...c} />)}
        </td>
        <td>{f.cvss?.toFixed(1) ?? "-"}</td>
        <td>{f.epss?.toFixed(2) ?? "-"}</td>
        <td>{f.in_kev ? "SIM" : "-"}</td>
        <td>{Math.round(f.confidence * 100)}%</td>
        <td className="muted" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
          {fmtDate(f.created_at)}</td>
      </tr>
      {open && (
        <tr className="detail">
          <td colSpan={10}>
            <div className="card" style={{ margin: "0 0 10px", background: "var(--bg)" }}>
              <div className="row" style={{ gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                <b style={{ fontSize: 13 }}>{tr("Status:")}</b>
                {FINDING_STATUS.map((s) => (
                  <button key={s.v} className={`chip ${f.status === s.v ? "active" : ""}`}
                    onClick={() => setStatus(s.v)}>{s.l}</button>
                ))}
              </div>
              <div className="row" style={{ gap: 8, marginTop: 8, flexWrap: "wrap", alignItems: "center" }}>
                <input placeholder={tr("Responsável")} value={assignee} style={{ maxWidth: 200 }}
                  onChange={(e) => setAssignee(e.target.value)} />
                <input placeholder={tr("Notas")} value={notes}
                  onChange={(e) => setNotes(e.target.value)} />
                <button className="btn" onClick={saveMeta}>{tr("Salvar")}</button>
              </div>
            </div>
            <p className="muted">
              {tr("Visto")} {f.times_seen || 1}{tr("x")}
              {f.last_seen && (tr(" · última vez ") + (new Date(f.last_seen).toLocaleString()))}
              {f.times_seen > 1 && tr(" — a vulnerabilidade PERSISTE após rescan.")}
            </p>
            {f.cve_ids?.length > 0 && (
              <p><b>{tr("CVEs:")}</b>{" "}
                {f.cve_ids.map((c, i) => (
                  <span key={c}>
                    {i > 0 && ", "}
                    <a href={`https://nvd.nist.gov/vuln/detail/${c}`} target="_blank" rel="noreferrer"
                      style={{ color: "var(--accent)" }}>{c}</a>
                    {f.data?.cve_rule === c && (
                      <span className="pill" style={{ background: "#78350f", color: "#fde68a", fontSize: 9, marginLeft: 4 }} title={f.data?.cve_rule_reason || ""}>{tr("REGRA · versão não detectada")}</span>
                    )}
                  </span>
                ))}
              </p>
            )}
            {f.data?.cve_rule_reason && (
              <p className="warn" style={{ fontSize: 12 }}>
                ⚠ <b>{tr("Associação por regra:")}</b> {f.data.cve_rule_reason}
              </p>
            )}
            {f.data?.exposure && (
              <p style={{ fontSize: 12 }}>
                <span className="pill" style={{ background: f.data.exposure.color, fontSize: 10 }}>
                  {f.data.exposure.level_pt}</span>{" "}
                <b>{tr("Exposição (AEV):")}</b> {f.data.exposure.reason}
              </p>
            )}
            {f.data?.cve_lookup_error && (
              <p className="err" style={{ fontSize: 12 }}>
                {tr("⚠ Correlação de CVE indisponível para")} <b>{f.data.cve_lookup_error}</b> {tr("(NVD inacessível ou limite de taxa) — pode haver CVE não detectado. Configure a")}
                <b> {tr("NVD_API_KEY")}</b> {tr("em Administração e rode de novo.")}
              </p>
            )}
            {f.data?.cve_status === "nao_consultado" && !(f.cve_ids?.length) && (
              <p style={{ fontSize: 12, color: "#b45309" }}>
                ⚠ <b>{tr("CVE não consultado")}</b>{f.data.cve_status_reason ? ` — ${f.data.cve_status_reason}` : ""}. {tr("Não é o mesmo que “sem CVE”: a consulta por versão não foi possível.")}
              </p>
            )}
            {f.data?.cve_status === "consultado_sem_cve" && !(f.cve_ids?.length) && (
              <p className="muted" style={{ fontSize: 12 }}>
                {tr("CVE consultado na base por versão — nenhum CVE conhecido para esta versão.")}
              </p>
            )}
            {f.data?.potential_cves?.length > 0 && (
              <div style={{ margin: "6px 0", padding: 8, border: "1px solid #78350f", borderRadius: 6 }}>
                <b style={{ color: "#f59e0b" }}>{tr("CVEs possíveis do produto (")}{f.data.potential_cves.length})</b>
                <div className="muted" style={{ fontSize: 11, margin: "2px 0 6px" }}>
                  {tr("O serviço")} <b>{tr("não revelou a versão")}</b>{tr(". O CVE de menor severidade foi associado como linha de base (regra); estes são os")} <b>{tr("demais CVEs possíveis")}</b> {tr("do produto, que só se confirmam com a versão exata. Rode o perfil")} <b>{tr("Completo")}</b> {tr("(detecção de versão) para confirmar quais afetam este ativo.")}
                </div>
                <table className="t"><thead><tr><th>{tr("CVE")}</th><th>{tr("CVSS")}</th><th>{tr("Descrição")}</th></tr></thead>
                  <tbody>
                    {f.data.potential_cves.map((c) => (
                      <tr key={c.cve_id}>
                        <td><a href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>{c.cve_id}</a></td>
                        <td>{c.cvss != null ? c.cvss.toFixed(1) : "—"}</td>
                        <td style={{ fontSize: 12 }}>{(c.description || "").slice(0, 120)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {/* Detalhes técnicos estruturados (servem a qualquer tipo de achado). */}
            {(() => {
              const d = f.data || {};
              const rows = [];
              if (d.email) rows.push(["E-mail", d.email]);
              if (Array.isArray(d.emails) && d.emails.length) rows.push(["E-mails", d.emails.join(", ")]);
              if (d.server) rows.push(["Servidor", d.server]);
              if (d.banner && d.banner !== `Server: ${d.server || ""}`) rows.push(["Banner", d.banner]);
              if (d.product || d.version) rows.push([tr("Produto/versão"), `${d.product || ""} ${d.version || ""}`.trim()]);
              if (Array.isArray(d.technologies) && d.technologies.length) rows.push([tr("Tecnologias"), d.technologies.join(", ")]);
              if (d.url) rows.push(["URL", d.url]);
              if (d.path) rows.push(["Caminho", d.path]);
              if (d.status) rows.push(["HTTP", String(d.status)]);
              if (Array.isArray(d.ips) && d.ips.length) rows.push(["IPs", d.ips.join(", ")]);
              if (Array.isArray(d.domains) && d.domains.length) rows.push([tr("Domínios"), d.domains.slice(0, 30).join(", ")]);
              if (d.via_port) rows.push([tr("Porta de resposta"), String(d.via_port)]);
              if (d.cve_source) rows.push([tr("Fonte do CVE"), d.cve_source]);
              if (!rows.length) return null;
              return (
                <div style={{ margin: "6px 0" }}>
                  <b style={{ fontSize: 13 }}>{tr("Detalhes técnicos")}</b>
                  <table className="t" style={{ marginTop: 4 }}>
                    <tbody>
                      {rows.map(([k, v]) => (
                        <tr key={k}><td style={{ width: 160, fontWeight: 600 }}>{k}</td>
                          <td style={{ wordBreak: "break-all" }}>{v}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              );
            })()}
            <p><b>{tr("Risco:")}</b> {a.risk_summary || "-"}</p>
            <p><b>{tr("Explorabilidade:")}</b> {a.exploitability || "-"}</p>
            <p><b>{tr("Recomendacao:")}</b> {a.recommendation || "-"}</p>
            {a.remediation && <p><b>{tr("Remediação (NVD):")}</b> {a.remediation}</p>}
            {a.cve_description && <p><b>{tr("Descrição do CVE:")}</b> {a.cve_description}</p>}
            {a.references?.length > 0 && (
              <p><b>{tr("Referências / patch:")}</b><br />
                {a.references.map((r) => (
                  <a key={r} href={r} target="_blank" rel="noreferrer"
                    style={{ color: "var(--accent)", display: "block", wordBreak: "break-all" }}>{r}</a>
                ))}
              </p>
            )}
            {f.data?.exploits?.length > 0 && (
              <div style={{ margin: "6px 0" }}>
                <b style={{ color: "#fca5a5" }}>{tr("⚠ Exploit(s) público(s) conhecido(s):")}</b>
                <ul style={{ margin: "4px 0", paddingLeft: 18 }}>
                  {f.data.exploits.map((ex, i) => (
                    <li key={i} style={{ fontSize: 12 }}>{ex.title}{ex.type ? ` (${ex.type})` : ""}</li>
                  ))}
                </ul>
              </div>
            )}
            <p className="muted">{tr("Avaliação:")} {
              a.model === "cobertura" ? tr("diagnóstico automático (cobertura do teste)")
              : a.model === "stub" || !a.model ? tr("heurística determinística (sem IA configurada)")
              : a.model}</p>
            {f.evidences?.map((ev) => (
              <div key={ev.id}>
                <p className="muted">{tr("Evidência (")}{ev.kind}):</p>
                {ev.kind === "screenshot" && ev.content?.startsWith("data:image")
                  ? (
                    <button type="button" className="shotthumb" title={tr("Clique para ampliar")}
                      onClick={() => setZoom(ev.content)}>
                      <img src={ev.content} alt={tr("screenshot")} />
                      <span className="shotzoom">🔍</span>
                    </button>
                  )
                  : <pre className="evi">{ev.content || ev.s3_key || tr("(sem conteudo)")}</pre>}
              </div>
            ))}
          </td>
        </tr>
      )}
      {zoom && (
        <div className="lightbox" onClick={() => setZoom(null)} role="dialog" aria-label="Screenshot ampliada">
          <button type="button" className="lightbox-x" onClick={() => setZoom(null)} title={tr("Fechar (Esc)")}>✕</button>
          <img src={zoom} alt={tr("screenshot ampliada")} onClick={(e) => e.stopPropagation()} />
        </div>
      )}
    </>
  );
}

function ScopeEditor({ engagement, onSaved, onCancel }) {
  const [list, setList] = useState([...(engagement.scope || [])]);
  const [entry, setEntry] = useState("");
  const [etype, setEtype] = useState(engagement.engagement_type || "vuln_analysis");
  const [expl, setExpl] = useState(!!engagement.allow_exploitation);
  const [autoRec, setAutoRec] = useState(!!engagement.auto_recon);
  const [proxy, setProxy] = useState(engagement.egress_proxy || "");
  const [srcIps, setSrcIps] = useState(engagement.source_ips || "");
  const [err, setErr] = useState("");

  function add() {
    const v = entry.trim().toLowerCase();
    if (v && !list.includes(v)) setList([...list, v]);
    setEntry("");
  }
  async function save() {
    try {
      const upd = await api.updateEngagement(engagement.id, {
        scope: list, engagement_type: etype, allow_exploitation: expl, auto_recon: autoRec,
        egress_proxy: proxy.trim(), source_ips: srcIps.trim() });
      onSaved(upd);
    } catch (e) { setErr(e.message); }
  }

  return (
    <div className="card">
      <h3>{tr("Editar engagement")}</h3>
      <label className="muted" style={{ fontSize: 12 }}>{tr("Modalidade")}</label>
      <select value={etype} onChange={(e) => setEtype(e.target.value)} style={{ marginBottom: 8 }}>
        {ENGAGEMENT_TYPES.map((t) => <option key={t.v} value={t.v}>{t.l}</option>)}
      </select>
      <label className="check" style={{ marginBottom: 8 }}>
        <input type="checkbox" checked={expl} onChange={(e) => setExpl(e.target.checked)} />
        {tr("Permitir exploração — o operador confirma cada ação")}
      </label>
      <label className="check" style={{ marginBottom: 8 }}>
        <input type="checkbox" checked={autoRec} onChange={(e) => setAutoRec(e.target.checked)} />
        {tr("Recon automático — varre os subdomínios descobertos")}
      </label>

      <h3 style={{ marginTop: 6 }}>{tr("Saída autorizada e origem do teste")}</h3>
      <label className="muted" style={{ fontSize: 12 }}>{tr("Proxy de saída")}</label>
      <input placeholder={tr("http://host:porta   ou   socks5://host:porta")} value={proxy}
        onChange={(e) => setProxy(e.target.value)} />
      <div className="muted" style={{ fontSize: 11, marginTop: 2, marginBottom: 8 }}>
        {tr("Roteia o tráfego dos scans por uma saída autorizada. Resolve bloqueio de IP em teste legítimo. Deixe em branco para sair pelo IP do servidor.")}
      </div>
      <label className="muted" style={{ fontSize: 12 }}>{tr("IP de origem do teste")}</label>
      <input placeholder={tr("ex.: 203.0.113.10, 203.0.113.11")} value={srcIps}
        onChange={(e) => setSrcIps(e.target.value)} />
      <div className="muted" style={{ fontSize: 11, marginTop: 2, marginBottom: 8 }}>
        {tr("Peça para liberar estes IPs no firewall/WAF antes do teste. Evita que o alvo bloqueie o scanner.")}
      </div>

      <h3 style={{ marginTop: 6 }}>{tr("Escopo — IPs, CIDRs, domínios e hosts")}</h3>
      <div className="scopeList">
        {list.map((s) => (
          <span key={s} className="chip">
            {s}
            <button type="button" className="chipx"
              onClick={() => setList(list.filter((x) => x !== s))}>{tr("×")}</button>
          </span>
        ))}
        {list.length === 0 && <span className="muted">{tr("Escopo vazio.")}</span>}
      </div>
      <div className="row">
        <input placeholder={tr("Adicionar (ex: 10.0.0.0/24, example.com, 1.2.3.4)")}
          value={entry}
          onChange={(e) => setEntry(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } }} />
        <button className="btn" type="button" onClick={add}>{tr("Adicionar")}</button>
      </div>
      {err && <div className="err">{err}</div>}
      <div className="row">
        <button className="btn primary" type="button" onClick={save}>{tr("Salvar escopo")}</button>
        <button className="btn" type="button" onClick={onCancel}>{tr("Cancelar")}</button>
      </div>
    </div>
  );
}

const AGENT_KIND = {
  recon: { l: tr("Reconhecimento"), bg: "#475569" },
  web: { l: "Web", bg: "#0f766e" },
  exploit: { l: tr("Exploração"), bg: "#7f1d1d" },
  validate: { l: tr("Validação"), bg: "#92600a" },
};

function agoLabel(iso) {
  if (!iso) return "";
  const mins = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 60000));
  if (mins < 1) return tr("agora há pouco");
  const h = Math.round(mins / 60);
  const v = mins < 60 ? `${mins} min` : (h < 24 ? `${h} h` : `${Math.round(h / 24)} d`);
  return lang === "en" ? `${v} ago` : `há ${v}`;
}

function AgentPanel({ engagement, onRan, onUpdated }) {
  const LKEY = `agent:launched:${engagement.id}`;
  const [plan, setPlan] = useState(null);
  const [chain, setChain] = useState(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [review, setReview] = useState(null);  // {tool, target, actionId, label}
  const [plannedAt, setPlannedAt] = useState(null);
  const [flash, setFlash] = useState("");
  const [launched, setLaunched] = useState(() => {
    try { return JSON.parse(localStorage.getItem(LKEY) || "{}"); } catch { return {}; }
  });
  const [showDone, setShowDone] = useState(false);
  const sevBg = { critical: "#7f1d1d", high: "#b45309", medium: "#92600a", low: "#334155", info: "#334155" };

  const load = useCallback(async () => {
    setLoading(true); setErr("");
    try {
      const [p, c] = await Promise.all([
        api.agentPlan(engagement.id),
        api.attackChain(engagement.id).catch(() => null),
      ]);
      setPlan(p); setChain(c); setPlannedAt(new Date());
    }
    catch (e) { setErr(e.message); }
    finally { setLoading(false); }
  }, [engagement.id]);

  useEffect(() => { load(); }, [load]);

  // Aprovar abre a MESMA revisão da Nova Varredura: alvos, portas e etapas à
  // vista para o operador conferir e ajustar antes de executar.
  function openReview(a) {
    if (a.gated && !engagement.allow_exploitation) return;
    const base = FLAT_TOOLS.find((t) => t.name === a.capability);
    const tool = base || {
      name: a.capability, icon: "camera",
      kind: a.kind === "web" ? "url" : "host",
      collectors: a.collectors, needsExploit: a.gated,
    };
    setReview({ tool, target: (a.targets || []).join(" "), actionId: a.id, label: a.capability });
  }

  // Registra que uma ação foi disparada (fica salvo por engagement no navegador),
  // recarrega o plano e avisa o operador. Assim o cartão muda de estado em vez de
  // parecer intocado — ações de recon/web somem quando viram achados; as de
  // exploração ficam marcadas como "já disparada".
  function onActionRan(actionId, label) {
    const next = { ...launched, [actionId]: new Date().toISOString() };
    setLaunched(next);
    try { localStorage.setItem(LKEY, JSON.stringify(next)); } catch { /* ignore */ }
    setReview(null);
    setFlash(("\"" + (label) + tr("\" iniciada — acompanhe o progresso na aba Achados.")));
    load();
    onRan && onRan();
  }

  // Separa o que ainda está PENDENTE (não disparado) do que JÁ foi disparado.
  // A contagem "pendente(s)" do agente passa a respeitar isso também.
  const allActions = plan?.actions || [];
  const pendActions = allActions.filter((a) => !launched[a.id]);
  const doneActions = allActions.filter((a) => launched[a.id]);
  const agentPend = (ag) => (ag.action_ids || []).filter((id) => !launched[id]).length;
  // Encadeamento: o PRÓXIMO passo recomendado é a 1ª ação pendente que pode rodar
  // (não bloqueada por falta de autorização). O operador aprova passo a passo.
  const nextId = pendActions.find((a) => !(a.gated && !engagement.allow_exploitation))?.id;

  function renderAction(a) {
    const k = AGENT_KIND[a.kind] || AGENT_KIND.recon;
    const locked = a.gated && !engagement.allow_exploitation;
    const agName = (plan.agents || []).find((x) => x.id === a.agent)?.nome;
    const ranAt = launched[a.id];
    const isNext = a.id === nextId;
    return (
      <div className="card" key={a.id} style={{ opacity: locked ? 0.6 : ranAt ? 0.75 : 1,
        borderLeft: ranAt ? "3px solid #0d9488" : isNext ? "3px solid #0fdb2b" : undefined }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div style={{ flex: 1 }}>
            <h3 style={{ margin: "0 0 4px" }}>
              {a.capability}
              <span className="pill" style={{ background: k.bg, marginLeft: 8, fontSize: 11 }}>{k.l}</span>
              {a.gated && (
                <span className="pill" style={{ background: "#7f1d1d", marginLeft: 6, fontSize: 11 }}>
                  {locked ? <><Icon name="lock" size={11} /> {tr("requer autorização")}</> : tr("exploração")}</span>
              )}
              {ranAt && (
                <span className="pill" style={{ background: "#0d9488", marginLeft: 6, fontSize: 11 }}>
                  <Icon name="check" size={11} /> {tr("disparada")} {agoLabel(ranAt)}</span>
              )}
              {isNext && !ranAt && (
                <span className="pill" style={{ background: "#0fdb2b", color: "#000", marginLeft: 6, fontSize: 11, fontWeight: 600 }}>
                  ▶ {tr("próximo passo")}</span>
              )}
            </h3>
            <p style={{ margin: "0 0 6px" }}>{a.reason}</p>
            <p className="muted" style={{ fontSize: 12, margin: 0 }}>
              {agName ? <span className="green">{tr("Agente")} {agName}</span> : null}
              {agName ? " · " : ""}{tr("Alvos (")}{a.targets.length}): {a.targets.slice(0, 6).join(", ")}
              {a.targets.length > 6 ? " …" : ""}
            </p>
          </div>
          <button className={`btn ${ranAt ? "" : "primary"}`} disabled={locked}
            onClick={() => openReview(a)}>
            {locked ? "bloqueado" : ranAt ? tr("Rodar de novo") : tr("Aprovar e revisar")}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="head">
        <div>
          <h2>{tr("Agente orquestrador")}</h2>
          <p className="muted">
            {tr("O agente prioriza os próximos passos a partir dos achados — por regras de pentest; a IA resume a estratégia quando há chave configurada. Ao aprovar, você revisa alvos, portas e etapas antes de executar. Nada roda sozinho, nada fora do escopo, sem DoS nem exploração destrutiva.")}
          </p>
        </div>
        <div style={{ textAlign: "right" }}>
          <button className="btn" onClick={load} disabled={loading}>
            {loading ? tr("replanejando…") : <><Icon name="refresh" size={14} /> {tr("Replanejar")}</>}</button>
          {plannedAt && !loading && (
            <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
              {tr("plano de")} {plannedAt.toLocaleTimeString("pt-BR")}
            </div>
          )}
        </div>
      </div>

      {err && <div className="err">{err}</div>}
      {flash && (
        <div className="info" style={{ borderColor: "#86efac", background: "#f0fdf4",
          display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
          <span className="iconline" style={{ fontSize: 13 }}><Icon name="okcircle" size={15} style={{ color: "#15803d" }} /> {flash}</span>
          <button className="btn" style={{ padding: "2px 8px" }} onClick={() => setFlash("")}>{tr("OK")}</button>
        </div>
      )}

      {plan && (
        <>
          <div className="card" style={{ borderLeft: "3px solid #0fdb2b" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 10 }}>
              <p style={{ margin: 0 }}>{plan.narrative || plan.summary}</p>
              <span className="pill" style={{ background: plan.engine === "regras" ? "#64748b" : "#0d9488", fontSize: 10, whiteSpace: "nowrap" }}
                title={plan.engine === "regras"
                  ? tr("Sem chave de IA configurada: plano por regras de pentest. Configure a chave Anthropic em Administração para a IA avaliar os achados.")
                  : tr("A IA avaliou os achados e propôs estas ações, priorizadas e justificadas.")}>
                {plan.engine === "regras" ? tr("⚙ por regras") : tr("✦ avaliado pela IA")}
              </span>
            </div>
            {plan.narrative && (
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>{plan.summary}</p>
            )}
            {!engagement.allow_exploitation && (
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>
                {tr("🔒 Exploração não autorizada neste engagement — passos ofensivos ficam bloqueados. Habilite em “Editar escopo” para liberá-los.")}
              </p>
            )}
          </div>

          {chain && chain.proven_count > 0 && (
            <div className="card" style={{ marginTop: 10, borderLeft: "3px solid #b91c1c" }}>
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                <b style={{ fontSize: 13 }}>{tr("Cadeia de ataque provada")}</b>
                <span className="pill" style={{ background: "#b91c1c", fontSize: 10 }}>
                  {chain.proven_count} {tr("etapa(s) confirmada(s)")}</span>
              </div>
              <div className="muted" style={{ fontSize: 11, margin: "2px 0 8px" }}>
                {tr("Somente o que foi CONFIRMADO com evidência — o caminho provado, nunca suposto.")}
              </div>
              {chain.narrative && <p style={{ margin: "0 0 8px" }}>{chain.narrative}</p>}
              <ol style={{ margin: 0, paddingLeft: 18 }}>
                {chain.steps.map((s) => (
                  <li key={s.step} style={{ marginBottom: 6 }}>
                    <span style={{ fontWeight: 600 }}>{s.phase_label}</span>
                    {" — "}{s.title} <span className="muted">@ {s.target}</span>
                    <span className="pill" style={{ background: sevBg[s.severity] || "#334155", marginLeft: 6, fontSize: 10 }}>{s.severity}</span>
                    {s.cve_ids && s.cve_ids.length > 0 && (
                      <span className="muted" style={{ fontSize: 11 }}> · {s.cve_ids.join(", ")}</span>
                    )}
                  </li>
                ))}
              </ol>
            </div>
          )}

          {plan.agents && plan.agents.length > 0 && (
            <div className="card" style={{ marginTop: 10 }}>
              <b style={{ fontSize: 13 }}>{tr("Agentes especialistas")}</b>
              <div className="muted" style={{ fontSize: 11, margin: "2px 0 10px" }}>
                {tr("O orquestrador divide o trabalho entre agentes. Você aprova cada passo.")}
              </div>
              <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
                {plan.agents.map((ag) => {
                  const pend = agentPend(ag);
                  const hasDone = (ag.action_ids || []).some((id) => launched[id]);
                  const st = ag.status === "requer_autorizacao" && pend > 0
                    ? ["#92600a", tr("requer autorização")]
                    : pend > 0
                      ? ["#14532d", `${pend} pendente(s)`]
                      : hasDone
                        ? ["#0d9488", tr("disparado")]
                        : ["#334155", tr("em dia")];
                  return (
                    <div key={ag.id} title={`${ag.objetivo}\nPara quando: ${ag.parada}`}
                      style={{ border: "1px solid var(--line)", borderRadius: 10, padding: "8px 12px", minWidth: 150 }}>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>{ag.nome}</div>
                      <span className="pill" style={{ background: st[0], fontSize: 10, marginTop: 4, display: "inline-block" }}>{st[1]}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {allActions.length === 0 && (
            <div className="empty">
              {tr("Nada a recomendar ainda. Rode uma varredura inicial de portas e rede para os agentes terem o que planejar.")}
            </div>
          )}

          {pendActions.map(renderAction)}

          {allActions.length > 0 && pendActions.length === 0 && (
            <div className="empty">
              {tr("Tudo que estava pendente já foi disparado. Acompanhe os resultados na aba Achados e use")} <b>{tr("Replanejar")}</b> {tr("após a conclusão para ver os próximos passos.")}
            </div>
          )}

          {doneActions.length > 0 && (
            <div style={{ marginTop: 10 }}>
              <button className="btn" style={{ padding: "4px 10px", fontSize: 12 }}
                onClick={() => setShowDone((v) => !v)}>
                {showDone ? tr("▲ Ocultar") : tr("▼ Mostrar")} {tr("já disparadas (")}{doneActions.length})
              </button>
              {showDone && (
                <div style={{ marginTop: 8 }}>
                  <p className="muted" style={{ fontSize: 12, margin: "0 0 8px" }}>
                    {tr("Ações que você já aprovou e disparou (registro deste navegador). Elas seguem na lista do agente enquanto o alvo existir nos achados — por exemplo, uma página de login continua existindo mesmo depois do teste. Rode de novo se quiser repetir.")}
                  </p>
                  {doneActions.map(renderAction)}
                  <button className="btn" style={{ marginTop: 4, padding: "3px 10px", fontSize: 12 }}
                    onClick={() => { setLaunched({}); try { localStorage.removeItem(LKEY); } catch { /* ignore */ } }}>
                    {tr("Limpar marcas de \"disparada\"")}
                  </button>
                </div>
              )}
            </div>
          )}
        </>
      )}

      {review && (
        <ToolForm engagement={engagement} tool={review.tool} initialTarget={review.target}
          onClose={() => setReview(null)} onUpdated={onUpdated}
          onRan={() => onActionRan(review.actionId, review.label)} />
      )}
    </div>
  );
}

function EngagementView({ engagement, onDeleted, onUpdated, initialTab, mode }) {
  const T = terms(mode);
  const [scans, setScans] = useState([]);
  const [findings, setFindings] = useState([]);
  const [editingScope, setEditingScope] = useState(false);
  const [showAdvScan, setShowAdvScan] = useState(false);
  const [sevFilter, setSevFilter] = useState("");
  const [sel, setSel] = useState(() => new Set());
  const [pickedTool, setPickedTool] = useState(null);
  const [pickOpen, setPickOpen] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [sortBy, setSortBy] = useState("sev");
  const [groupByType, setGroupByType] = useState(true);
  const [collapsedTypes, setCollapsedTypes] = useState(() => new Set());
  const [consoles, setConsoles] = useState(() => new Set());  // scans c/ terminal aberto
  const [reenriching, setReenriching] = useState(false);
  const [worker, setWorker] = useState(null);  // saúde do motor (worker)
  const toggleConsole = (id) => setConsoles((prev) => {
    const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); return n;
  });

  function toggleSel(f) {
    setSel((prev) => {
      const n = new Set(prev);
      n.has(f.id) ? n.delete(f.id) : n.add(f.id);
      return n;
    });
  }

  async function removeEngagement() {
    if (!await confirmDialog({
      title: tr("Excluir") + " " + (T.empresa ? tr("unidade de negócio") : tr("cliente")),
      message: ("Excluir " + (T.empresa ? tr("a unidade") : tr("o cliente")) + " \"" + (engagement.client_name) + tr("\" e TODOS os seus scans, "))
        + (tr("achados e evidências? Esta ação não pode ser desfeita.")),
      danger: true, confirmLabel: tr("Excluir"),
    })) return;
    await api.deleteEngagement(engagement.id);
    onDeleted();
  }

  const [busyScan, setBusyScan] = useState(() => new Set());
  const markBusy = (id, on) => setBusyScan((p) => {
    const n = new Set(p); on ? n.add(id) : n.delete(id); return n;
  });
  async function cancelScan(id) {
    markBusy(id, true);
    try { await api.cancelScan(id); }
    catch (e) { alertDialog((tr("Falha ao parar: ") + (e.message))); }
    finally { markBusy(id, false); await refresh(); }
  }
  async function pauseScan(id) {
    markBusy(id, true);
    try { await api.pauseScan(id); }
    catch (e) { alertDialog((tr("Falha ao pausar: ") + (e.message))); }
    finally { markBusy(id, false); await refresh(); }
  }
  async function resumeScan(id) {
    markBusy(id, true);
    try { await api.resumeScan(id); }
    catch (e) { alertDialog((tr("Falha ao retomar: ") + (e.message))); }
    finally { markBusy(id, false); await refresh(); }
  }
  async function deleteScan(id) {
    if (!await confirmDialog({ message: tr("Excluir este scan do histórico?"), danger: true, confirmLabel: tr("Excluir") })) return;
    // Segunda pergunta: apagar também os achados deste scan?
    const delFindings = await confirmDialog({
      message: tr("Excluir TAMBÉM os achados encontrados por este scan?"),
      confirmLabel: tr("Excluir os achados"), cancelLabel: tr("Manter os achados"), danger: true,
    });
    markBusy(id, true);
    try { await api.deleteScan(id, delFindings); }
    catch (e) { alertDialog((tr("Falha ao excluir: ") + (e.message))); }
    finally { markBusy(id, false); await refresh(); }
  }
  async function deleteSelectedFindings() {
    const ids = [...sel];
    if (!ids.length) return;
    if (!await confirmDialog({ message: ("Excluir " + (ids.length) + tr(" achado(s) selecionado(s)? Esta ação não pode ser desfeita.")), danger: true, confirmLabel: tr("Excluir") })) return;
    try { await api.deleteFindings(engagement.id, ids); setSel(new Set()); await refresh(); }
    catch (e) { alertDialog((tr("Falha ao excluir: ") + (e.message))); }
  }
  function exportFindings() {
    const rows = findings.filter((f) => !sevFilter || f.severity === sevFilter);
    const statusLabel = (f) => (FSTATUS[f.status] || FSTATUS.open).l;
    downloadCsv(`achados_${engagement.client_name || "cliente"}.csv`, rows, [
      { label: tr("Severidade"), key: "severity" },
      { label: tr("Status"), get: statusLabel },
      { label: tr("Alvo"), get: (f) => f.target + (f.port ? `:${f.port}` : "") },
      { label: tr("Achado"), key: "title" },
      { label: tr("Tipo"), get: (f) => TYPE_LABEL[findingType(f)] },
      { label: tr("CVSS"), key: "cvss" },
      { label: tr("EPSS"), key: "epss" },
      { label: tr("KEV"), get: (f) => (f.in_kev ? "SIM" : "") },
      { label: tr("Confiança"), get: (f) => Math.round((f.confidence || 0) * 100) + "%" },
      { label: tr("Data"), get: (f) => (f.created_at ? fmtDateTime(f.created_at) : "") },
      { label: tr("CVEs"), get: (f) => (f.cve_ids || []).join(" ") },
      { label: tr("Recomendação"), get: (f) => (f.ai_assessment || {}).recommendation || "" },
    ]);
  }

  const refresh = useCallback(async () => {
    const [s, f] = await Promise.all([
      api.listScans(engagement.id),
      api.listFindings(engagement.id),
    ]);
    setScans(s);
    setFindings(f);
  }, [engagement.id]);

  async function reenrichCves() {
    setReenriching(true);
    try {
      const r = await api.reenrichCves(engagement.id);
      const d = r.diag || {};
      const prods = Object.entries(d.produtos || {}).map(([k, v]) => `${k}: ${v}`).join("\n  ") || "(nenhum)";
      alertDialog(
        (tr("Re-associação concluída (") + (r.total) + " achados):\n")
        + ("• " + (r.confirmed) + tr(" com CVE CONFIRMADO (produto+versão)\n"))
        + ("• " + (r.potential) + tr(" com CVE por REGRA (menor severidade; versão não detectada)\n"))
        + (tr("   → severidade conservadora atribuída; demais CVEs ficam como possibilidades\n"))
        + ("• " + (r.cleared || 0) + tr(" achado(s) de exposição/conteúdo CORRIGIDOS (CVE removido; severidade ajustada)\n\n"))
        + (tr("Achados com produto reconhecido: ") + (d.com_produto || 0) + "\n")
        + (tr("Achados sem produto (subdomínios, headers, etc.): ") + (d.sem_produto || 0) + "\n\n")
        + (tr("Produtos detectados:\n  ") + (prods) + "\n\n")
        + (r.confirmed + r.potential === 0
          ? tr("Se os produtos acima aparecem mas 0 associou, a base pode não ter CVEs desses produtos — me mande esta mensagem.")
          : tr("Abra os achados para ver os CVEs.")));
      await refresh();
    } catch (e) { alertDialog(`Falha: ${e.message}`); }
    finally { setReenriching(false); }
  }

  async function revalidateExposure() {
    setReenriching(true);
    try {
      const r = await api.revalidateExposure(engagement.id);
      const b = r.by_level || {};
      alertDialog(
        (tr("Validação de exposição (AEV) — ") + (r.total) + " achado(s):\n")
        + (tr("• CONFIRMADO (exploração provada): ") + (b.confirmado || 0) + "\n")
        + (tr("• EXPOSTO (alcançável, sem proteção): ") + (b.exposto || 0) + "\n")
        + (tr("• MITIGADO (atrás de WAF/autenticação): ") + (b.mitigado || 0) + "\n")
        + (tr("• INFERIDO (por metadado/CVE, não validado): ") + (b.inferido || 0) + "\n")
        + (tr("• INFORMATIVO: ") + (b.informativo || 0) + "\n\n")
        + (tr("Hosts com proteção detectada: ") + ((r.protected_hosts || []).join(", ") || tr("nenhum")) + "\n\n")
        + tr("Priorize CONFIRMADO e EXPOSTO. Rode 'Rede e Proteções' antes para que o WAF rebaixe os achados mitigados."));
      await refresh();
    } catch (e) { alertDialog(`Falha: ${e.message}`); }
    finally { setReenriching(false); }
  }

  async function recheckExploits() {
    if (!await confirmDialog({
      title: tr("Revalidar explorações"),
      message: tr("Revalidar as explorações confirmadas com as sondas atuais?") + "\n\n"
        + tr("Re-testa cada achado de exploração (leitura, não-destrutivo). Os que não reproduzirem serão marcados como FALSO-POSITIVO e saem do risco.") + "\n\n"
        + tr("Útil para limpar falsos-positivos antigos (ex. /backup.sql num painel que responde a página de login a qualquer caminho)."),
      confirmLabel: tr("Revalidar"),
    })) return;
    setReenriching(true);
    try {
      const r = await api.recheckExploits(engagement.id);
      alertDialog(
        (tr("Revalidação de explorações — ") + (r.total_exploit || 0) + tr(" achado(s) confirmado(s):\n"))
        + (tr("• Reproduziram (mantidos): ") + (r.kept || 0) + "\n")
        + (tr("• NÃO reproduziram → marcados FALSO-POSITIVO: ") + (r.false_positive || 0) + "\n")
        + (r.skipped ? (tr("• Sem sonda/base para re-testar: ") + (r.skipped) + "\n") : "")
        + ("\n" + tr("Testados: ") + (r.tested || 0) + tr(". Os falsos-positivos saíram do risco "))
        + tr("(status “Falso-positivo”). Você pode excluí-los se quiser."));
      await refresh();
    } catch (e) { alertDialog(`Falha: ${e.message}`); }
    finally { setReenriching(false); }
  }

  useEffect(() => { refresh(); }, [refresh]);

  // Poll enquanto houver scan rodando.
  useEffect(() => {
    const running = scans.some((s) => s.status === "queued" || s.status === "running");
    if (!running) return;
    const t = setInterval(refresh, 3000);
    return () => clearInterval(t);
  }, [scans, refresh]);

  // Saúde do MOTOR (worker): checa agora e a cada 20s.
  useEffect(() => {
    let alive = true;
    const check = async () => {
      try { const w = await api.workerHealth(); if (alive) setWorker(w); }
      catch { if (alive) setWorker({ alive: false, error: true }); }
    };
    check();
    const t = setInterval(check, 20000);
    return () => { alive = false; clearInterval(t); };
  }, []);

  const [tab, setTab] = useState(initialTab || "dashboard");
  const [navMenu, setNavMenu] = useState(null);
  const tabsRef = React.useRef(null);

  // Sempre que entrar na aba Achados, recarrega (garante que o scan recem
  // iniciado apareca).
  useEffect(() => { if (tab === "ops") refresh(); }, [tab, refresh]);

  // Fecha o dropdown de navegacao ao clicar fora dele.
  useEffect(() => {
    if (!navMenu) return;
    const onDown = (e) => { if (tabsRef.current && !tabsRef.current.contains(e.target)) setNavMenu(null); };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [navMenu]);

  // Navegacao agrupada: Dashboard solto + 3 grupos com submenu.
  const TAB_LABEL = {
    dashboard: tr("Dashboard"), cycle: tr("Ciclo"), tools: tr("Nova varredura"),
    agent: tr("Agente"), assets: tr("Ativos"), ops: tr("Achados"),
    remed: tr("Remediação"), rootcause: tr("Causa-raiz"), topo: tr("Topologia"), docs: tr("Documentos"),
    otiot: tr("OT / IoT"),
  };
  const NAV_GROUPS = [
    { key: "varredura", label: tr("Varredura"), tabs: ["tools", "agent"] },
    { key: "analise", label: tr("Análise"), tabs: ["assets", "ops", "rootcause", "remed", "topo", "otiot"] },
    { key: "programa", label: tr("Programa"), tabs: ["cycle", "docs"] },
  ];
  const goTab = (tk) => { setTab(tk); setNavMenu(null); };

  return (
    <div>
      <div className="tabs" ref={tabsRef}>
        <button className={`tab ${tab === "dashboard" ? "active" : ""}`}
          onClick={() => goTab("dashboard")}>{tr("Dashboard")}</button>
        {NAV_GROUPS.map((g) => {
          const activeHere = g.tabs.includes(tab);
          const open = navMenu === g.key;
          return (
            <div className="tabgrp" key={g.key}>
              <button className={`tab tabgbtn ${activeHere ? "active" : ""} ${open ? "open" : ""}`}
                onClick={() => setNavMenu(open ? null : g.key)}>
                {g.label} <span className="tabcar">▾</span>
              </button>
              {open && (
                <div className="tabmenu">
                  {g.tabs.map((tk) => (
                    <button key={tk} className={`tabmi ${tab === tk ? "on" : ""}`}
                      onClick={() => goTab(tk)}>{TAB_LABEL[tk]}</button>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {tab === "dashboard" && <Dashboard engagement={engagement} mode={mode} />}
      {tab === "cycle" && <CycleCockpit engagement={engagement} mode={mode} onOpen={(t) => setTab(t)} />}
      {tab === "tools" && <ToolCatalog engagement={engagement}
        onUpdated={onUpdated} onRan={() => { setTab("ops"); refresh(); }} />}
      {tab === "agent" && <AgentPanel engagement={engagement} onUpdated={onUpdated}
        onRan={() => refresh()} />}
      {tab === "assets" && <Assets engagement={engagement} onUpdated={onUpdated} />}
      {tab === "otiot" && <OtIot engagement={engagement} />}
      {tab === "remed" && <Remediation engagement={engagement} />}
      {tab === "rootcause" && <RootCause engagement={engagement} onOpen={(t) => setTab(t)} />}
      {tab === "topo" && <Topology engagement={engagement}
        onScanStarted={() => { setTab("ops"); refresh(); }} />}
      {tab === "docs" && <Documents engagement={engagement} mode={mode} />}
      {tab === "ops" && (
      <>
      <div className="head">
        <div>
          <h2>{engagement.name}
            <span className="pill" style={{ background: "#475569", marginLeft: 8, fontSize: 11, verticalAlign: "middle" }}>
              {ENG_TYPE_LABEL[engagement.engagement_type] || tr("Análise de Vulnerabilidades")}
            </span>
            {engagement.allow_exploitation && (
              <span className="pill" style={{ background: "#7f1d1d", marginLeft: 6, fontSize: 11, verticalAlign: "middle" }}>{tr("exploração habilitada")}</span>
            )}
            {engagement.auto_recon && (
              <span className="pill" style={{ background: "#475569", marginLeft: 6, fontSize: 11, verticalAlign: "middle" }}>{tr("recon auto")}</span>
            )}
          </h2>
          <p className="muted">{engagement.client_name} · {engagement.scope.join(", ") || tr("sem escopo")}</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: "center" }}>
          <button className="btn" onClick={() => setEditingScope(!editingScope)}>{tr("Editar escopo")}</button>
        </div>
      </div>

      {editingScope && (
        <ScopeEditor engagement={engagement}
          onSaved={(upd) => { setEditingScope(false); onUpdated(upd); }}
          onCancel={() => setEditingScope(false)} />
      )}

      {(() => {
        const ACTIVE = ["queued", "running", "paused"];
        const active = scans.filter((s) => ACTIVE.includes(s.status));
        const history = scans.filter((s) => !ACTIVE.includes(s.status));
        const Row = (s) => {
          const running = s.status === "queued" || s.status === "running";
          const paused = s.status === "paused";
          const consoleOpen = consoles.has(s.id);
          return (
            <React.Fragment key={s.id}>
            <tr>
              <td>
                <span className={`status ${s.status}`}>{STATUS_PT[s.status] || s.status}</span>
                <div><button className="btn" title={tr("Ver execução ao vivo (terminal)")}
                  style={{ padding: "1px 8px", marginTop: 5, fontSize: 12 }}
                  onClick={() => toggleConsole(s.id)}>{consoleOpen ? tr("− log") : tr("+ log")}</button></div>
              </td>
              <td className="muted" style={{ fontSize: 12 }}>
                {scanTypeLabel(s.collectors)}
                {s.auto_level > 0 && <span className="persist" style={{ background: "#475569", color: "#e5e7eb", borderColor: "#475569" }}>{tr("auto")}</span>}
                <div style={{ fontSize: 10, opacity: 0.8 }}>{s.profile === "basic" ? tr("básico") : tr("completo")}</div>
              </td>
              <td>
                {running || paused ? (() => {
                  const stale = running && secsSince(s.heartbeat) != null && secsSince(s.heartbeat) > 90;
                  return (
                  <div>
                    <div className="progwrap">
                      <div className="bartrack" style={{ flex: 1 }}><div className="barfill"
                        style={{ width: `${s.progress || 0}%`, background: paused ? "#a16207" : "var(--accent)" }} /></div>
                      <span className="muted" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                        {s.progress || 0}% · {s.phase || (paused ? tr("pausado") : tr("na fila"))}</span>
                    </div>
                    {running && s.heartbeat && (
                      <div style={{ fontSize: 10, marginTop: 2, color: stale ? "#f59e0b" : "var(--muted)" }}>
                        {stale ? <><Icon name="warn" size={10} /> {tr("sem atualização ")}</> : tr("● ativo · atualizado ")}{agoText(s.heartbeat)}
                        {stale && tr(" (pode estar lento — ainda rodando)")}
                      </div>
                    )}
                  </div>
                  );
                })() : s.status === "failed" ? (
                    <div>
                      <span style={{ color: "#f87171", fontWeight: 600 }}>{tr("falhou")}</span>
                      {s.error && <div style={{ fontSize: 11, color: "#f87171", marginTop: 2, wordBreak: "break-word" }}><Icon name="warn" size={11} style={{ verticalAlign: "-1px" }} /> {s.error}</div>}
                    </div>
                  ) : s.status === "cancelled" ? <span className="muted">{tr("cancelado")}</span>
                  : (
                    <div>
                      <span className="muted">{tr("concluído")}</span>
                      {s.error && <div style={{ fontSize: 11, color: "#f59e0b", marginTop: 2, wordBreak: "break-word" }}><Icon name="warn" size={11} style={{ verticalAlign: "-1px" }} /> {s.error}</div>}
                    </div>
                  )}
                {Array.isArray(s.stages) && s.stages.length > 0 && (
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginTop: 5 }}>
                    {s.stages.map((st, i) => {
                      const ic = st.status === "ok" ? "check" : st.status === "failed" ? "close"
                        : st.status === "running" ? "refresh" : st.status === "skipped" ? "circle" : "circle";
                      const col = st.status === "ok" ? "#15803d" : st.status === "failed" ? "#b91c1c"
                        : st.status === "running" ? "var(--accent)" : "#64748b";
                      const tip = st.error || (st.status === "ok"
                        ? `${st.found || 0} coletado(s)${st.created ? `, ${st.created} novo(s)` : ""}`
                        : st.status);
                      return (
                        <span key={i} title={tip} style={{ fontSize: 10, padding: "1px 6px",
                          borderRadius: 4, border: `1px solid ${col}`, color: col, whiteSpace: "nowrap" }}>
                          <Icon name={ic} size={11} style={{ verticalAlign: "-1px" }} /> {st.label}{st.status === "ok" && st.created ? ` (${st.created})` : ""}
                        </span>
                      );
                    })}
                  </div>
                )}
              </td>
              <td>{s.targets.join(", ")}</td>
              <td className="muted" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                {fmtDateTime(s.created_at)}
              </td>
              <td>{s.summary || `${s.findings_count || 0} achados`}</td>
              <td style={{ textAlign: "right" }}>
                <div className="row" style={{ gap: 4, justifyContent: "flex-end", flexWrap: "nowrap" }}>
                  {running && <button className="btn" style={{ padding: "3px 10px" }}
                    disabled={busyScan.has(s.id)}
                    title={tr("Pausa e preserva os achados; dá para retomar depois")}
                    onClick={() => pauseScan(s.id)}><Icon name="pause" size={13} /> {tr("Pausar")}</button>}
                  {paused && <button className="btn primary" style={{ padding: "3px 10px" }}
                    disabled={busyScan.has(s.id)}
                    title={tr("Continua as fases pendentes (sem duplicar achados)")}
                    onClick={() => resumeScan(s.id)}>{tr("▶ Retomar")}</button>}
                  {!running && !paused && <button className="btn" style={{ padding: "3px 10px" }}
                    disabled={busyScan.has(s.id)} title={tr("Excluir scan do histórico (mantém achados)")}
                    onClick={() => deleteScan(s.id)}><Icon name="trash" size={14} /></button>}
                  {(running || paused) && <button className="btn danger" style={{ padding: "3px 10px" }}
                    disabled={busyScan.has(s.id)}
                    onClick={() => cancelScan(s.id)}>{busyScan.has(s.id) ? "Cancelando…" : <><Icon name="stop" size={13} /> {tr("Cancelar")}</>}</button>}
                </div>
              </td>
            </tr>
            {consoleOpen && (
              <tr><td colSpan={7} style={{ padding: 0 }}>
                <ScanConsole scanId={s.id} />
              </td></tr>
            )}
            </React.Fragment>
          );
        };
        const queued = active.some((s) => s.status === "queued");
        return (
        <>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <h3 style={{ margin: 0 }}>{tr("Scans em andamento")}</h3>
            {worker && (
              <span className="pill" title={
                worker.alive
                  ? (tr("Motor ativo (último pulso há ") + (worker.age_seconds ?? "?") + "s)")
                  : tr("O motor (worker) não está respondendo — scans não iniciam.")}
                style={{ background: worker.alive ? "#14532d" : "#7f1d1d", fontSize: 11 }}>
                {worker.alive ? tr("● Motor ativo") : tr("● Motor inativo")}
              </span>
            )}
          </div>
          {worker && !worker.alive && queued && (
            <div className="err" style={{ marginTop: 6 }}>
              {tr("⚠ Há scan")} <b>{tr("na fila")}</b>{tr(", mas o")} <b>{tr("motor (worker) está inativo")}</b> {tr("— ele não vai iniciar. Na VM:")} <code>{tr("docker compose ps")}</code> {tr("(o serviço")} <b>{tr("worker")}</b> {tr("deve estar")}
              <i> {tr("Up")}</i>{tr(") e")} <code>{tr("docker compose logs --tail=50 worker")}</code>{tr(". Se estiver parado:")}
              <code>{tr("docker compose up -d worker")}</code>.
            </div>
          )}
          {worker && !worker.alive && !queued && (
            <p className="muted small" style={{ marginTop: 4 }}>
              {tr("Motor inativo no momento. Novos scans só iniciam com o serviço")} <b>{tr("worker")}</b> {tr("de pé.")}
            </p>
          )}
          <table className="t">
            <thead><tr><th>{tr("Status")}</th><th>{tr("Tipo")}</th><th style={{ width: "24%" }}>{tr("Progresso")}</th><th>{tr("Alvos")}</th><th>{tr("Data/hora")}</th><th>{tr("Resumo")}</th><th></th></tr></thead>
            <tbody>
              {active.map(Row)}
              {active.length === 0 && <tr><td colSpan={7} className="muted">{tr("Nenhum scan em andamento.")}</td></tr>}
            </tbody>
          </table>

          {history.length > 0 && (
            <div style={{ marginTop: 10 }}>
              <button className="btn" onClick={() => setShowHistory(!showHistory)}>
                {showHistory ? "▾" : "▸"} {tr("Histórico de scans (")}{history.length})
              </button>
              {showHistory && (
                <table className="t">
                  <thead><tr><th>{tr("Status")}</th><th>{tr("Tipo")}</th><th style={{ width: "24%" }}>{tr("Progresso")}</th><th>{tr("Alvos")}</th><th>{tr("Data/hora")}</th><th>{tr("Resumo")}</th><th></th></tr></thead>
                  <tbody>{history.map(Row)}</tbody>
                </table>
              )}
            </div>
          )}
        </>
        );
      })()}

      {findings.length > 0 && (() => {
        const sc = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        findings.forEach((f) => { if (sc[f.severity] != null) sc[f.severity]++; });
        const total = findings.length;
        let acc = 0;
        const segs = SEV_ORDER.map((s) => {
          const from = total ? (acc / total) * 100 : 0;
          acc += sc[s];
          const to = total ? (acc / total) * 100 : 0;
          return `${SEV_COLOR[s]} ${from}% ${to}%`;
        }).join(", ");
        const donutBg = total && acc > 0 ? `conic-gradient(${segs})` : "var(--line)";
        const lastScan = scans.find((s) => !["queued", "running", "paused"].includes(s.status)) || scans[0];
        return (
          <div className="resultTop">
            <div className="sevtiles">
              {SEV_ORDER.map((s) => (
                <button key={s} className={`sevtile ${sevFilter === s ? "active" : ""}`}
                  style={{ background: SEV_COLOR[s] }}
                  onClick={() => setSevFilter(sevFilter === s ? "" : s)}>
                  <span className="n">{sc[s]}</span>
                  <span className="l">{SEV_LABEL[s]}</span>
                </button>
              ))}
              <button className={`sevtile total ${sevFilter === "" ? "active" : ""}`}
                onClick={() => setSevFilter("")}>
                <span className="n">{total}</span>
                <span className="l">{tr("Total")}</span>
              </button>
            </div>
            {lastScan && (
              <div className="scancard">
                <div className="scdonut" style={{ background: donutBg }}><b>{total}</b></div>
                <div className="scmeta">
                  <div className="sctt">{tr("Detalhes do scan")}</div>
                  <div className="scrow"><span className="k">{tr("Status")}</span>
                    <span className="v"><span className={`status ${lastScan.status}`} style={{ minWidth: 0 }}>{STATUS_PT[lastScan.status] || lastScan.status}</span></span></div>
                  <div className="scrow"><span className="k">{tr("Tipo")}</span>
                    <span className="v">{lastScan.profile === "basic" ? tr("Básico") : tr("Completo")}</span></div>
                  <div className="scrow"><span className="k">{tr("Quando")}</span>
                    <span className="v">{lastScan.created_at ? fmtDateTime(lastScan.created_at) : "—"}</span></div>
                  <div className="scrow"><span className="k">{tr("Engagement")}</span>
                    <span className="v" title={engagement.name}>{engagement.client_name || engagement.name}</span></div>
                </div>
              </div>
            )}
          </div>
        );
      })()}

      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginTop: 8, flexWrap: "wrap" }}>
        <h3 style={{ margin: 0 }}>{tr("Achados (")}{findings.length})</h3>
        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
          <button className={`chip ${groupByType ? "active" : ""}`}
            title={tr("Agrupar os achados por tipo (e-mails, tecnologias, portas…)")}
            onClick={() => setGroupByType((v) => !v)}>{tr("⊞ Por tipo")}</button>
          <select value={sortBy} onChange={(e) => setSortBy(e.target.value)}
            style={{ width: "auto", padding: "4px 8px", fontSize: 13 }} title={tr("Ordenar por")}>
            <option value="sev">{tr("Ordenar: criticidade")}</option>
            <option value="exposure">{tr("Ordenar: exposição (AEV)")}</option>
            <option value="date">{tr("Ordenar: data (recente)")}</option>
            <option value="cvss">{tr("Ordenar: CVSS")}</option>
            <option value="target">{tr("Ordenar: alvo (A-Z)")}</option>
          </select>
          <button className="btn" style={{ padding: "4px 10px" }} disabled={reenriching}
            title={tr("Associa CVEs da base local aos achados existentes (produto/versão já detectados), sem re-escanear")}
            onClick={reenrichCves}>{reenriching ? tr("Associando…") : <><Icon name="refresh" size={14} /> {tr("Re-associar CVEs")}</>}</button>
          <button className="btn" style={{ padding: "4px 10px" }} disabled={reenriching}
            title={tr("AEV: recalcula o nível de exposição (confirmado/exposto/mitigado/inferido) para priorizar o que está realmente explorável")}
            onClick={revalidateExposure}>{reenriching ? "…" : <><Icon name="target" size={14} /> {tr("Validar exposição")}</>}</button>
          <button className="btn" style={{ padding: "4px 10px" }} disabled={reenriching}
            title={tr("Re-testa as explorações confirmadas com as sondas atuais (endurecidas); as que não reproduzem viram falso-positivo. Limpa falsos-positivos antigos.")}
            onClick={recheckExploits}>{reenriching ? "…" : <><Icon name="refresh" size={14} /> {tr("Revalidar explorações")}</>}</button>
          <button className="btn" style={{ padding: "4px 10px" }} title={tr("Exportar achados (CSV)")}
            onClick={() => exportFindings()}><Icon name="download" size={14} /> {tr("CSV")}</button>
        </div>
      </div>

      {sel.size > 0 && (
        <div className="selbar">
          <span>{sel.size} {tr("selecionado(s)")}</span>
          <div className="row">
            <button className="btn" onClick={() => setSel(new Set())}>{tr("Limpar")}</button>
            <button className="btn danger" onClick={deleteSelectedFindings}>{tr("Excluir selecionados")}</button>
            <button className="btn primary" onClick={() => { setPickedTool(null); setPickOpen(true); }}>
              {tr("Escanear selecionados")}
            </button>
          </div>
        </div>
      )}

      {(() => {
        const rank = (s) => { const i = SEV_ORDER.indexOf(s); return i < 0 ? 99 : i; };
        const filtered = findings.filter((f) => !sevFilter || f.severity === sevFilter);
        const expRank = (f) => (f.data?.exposure?.rank ?? 9);
        const sorted = [...filtered].sort((a, b) => {
          if (sortBy === "date") return new Date(b.created_at) - new Date(a.created_at);
          if (sortBy === "cvss") return (b.cvss || 0) - (a.cvss || 0);
          if (sortBy === "target") return (a.target || "").localeCompare(b.target || "");
          if (sortBy === "exposure") return expRank(a) - expRank(b) || rank(a.severity) - rank(b.severity);
          return rank(a.severity) - rank(b.severity) || (b.cvss || 0) - (a.cvss || 0);
        });

        const renderTable = (rows, headChk) => (
          <table className="t">
            <thead><tr>
              <th>{headChk}</th>
              <th>{tr("Sev")}</th><th>{tr("Status")}</th><th>{tr("Alvo")}</th><th>{tr("Achado")}</th><th>{tr("CVSS")}</th><th>{tr("EPSS")}</th><th>{tr("KEV")}</th><th>{tr("Conf.")}</th><th>{tr("Data")}</th>
            </tr></thead>
            <tbody>
              {rows.map((f) => <FindingRow key={f.id} f={f}
                selected={sel.has(f.id)} onToggle={toggleSel} onUpdated={refresh} />)}
            </tbody>
          </table>
        );

        if (findings.length === 0) {
          return <div className="muted" style={{ padding: 12 }}>
            {tr("Sem achados ainda. Vá em")} <b>{tr("Nova varredura")}</b> {tr("e rode uma ferramenta.")}</div>;
        }
        if (filtered.length === 0) {
          return <div className="muted" style={{ padding: 12 }}>
            {tr("Nenhum achado nesta severidade.")}</div>;
        }

        if (!groupByType) {
          const allSel = sorted.every((f) => sel.has(f.id));
          const toggleAll = () => setSel(allSel ? new Set() : new Set(sorted.map((f) => f.id)));
          return renderTable(sorted,
            <input type="checkbox" checked={allSel} onChange={toggleAll} />);
        }

        // Agrupado por tipo funcional.
        const groups = {};
        for (const f of sorted) { const t = findingType(f); (groups[t] ||= []).push(f); }
        return (
          <div>
            {TYPE_ORDER.filter((t) => groups[t] && groups[t].length).map((t) => {
              const rows = groups[t];
              const open = !collapsedTypes.has(t);
              const gAll = rows.every((f) => sel.has(f.id));
              const toggleG = () => setSel((prev) => {
                const n = new Set(prev);
                rows.forEach((f) => (gAll ? n.delete(f.id) : n.add(f.id)));
                return n;
              });
              return (
                <div key={t} style={{ marginBottom: 14 }}>
                  <div className="row" style={{ alignItems: "center", gap: 8, cursor: "pointer",
                    padding: "6px 2px", borderBottom: "1px solid var(--border)" }}
                    onClick={() => setCollapsedTypes((prev) => {
                      const n = new Set(prev); n.has(t) ? n.delete(t) : n.add(t); return n; })}>
                    <span style={{ width: 12, color: "var(--muted)" }}>{open ? "▾" : "▸"}</span>
                    <span style={{ display: "inline-flex", color: "var(--muted)" }}><Icon name={TYPE_ICON[t]} size={16} /></span>
                    <b style={{ fontSize: 14 }}>{TYPE_LABEL[t]}</b>
                    <span className="muted" style={{ fontSize: 12 }}>({rows.length})</span>
                  </div>
                  {open && renderTable(rows,
                    <input type="checkbox" checked={gAll} onChange={toggleG}
                      onClick={(e) => e.stopPropagation()} title={tr("Selecionar todos deste tipo")} />)}
                </div>
              );
            })}
          </div>
        );
      })()}

      {findings.length > 0 && <FindingsLegend />}

      {/* Escanear os alvos dos achados selecionados */}
      {pickOpen && !pickedTool && (
        <div className="modalOverlay" onClick={() => setPickOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modalHead">
              <h2 style={{ margin: 0 }}>{tr("Escanear selecionados")}</h2>
              <button className="iconbtn" onClick={() => setPickOpen(false)} aria-label={tr("Fechar")}><Icon name="close" size={18} /></button>
            </div>
            <p className="muted">{tr("Escolha a ferramenta:")}</p>
            <div className="toolGrid">
              {FLAT_TOOLS.filter((t) => !(t.needsIntrusive && !engagement.allow_intrusive)).map((t) => (
                <button key={t.name} className="toolCard" onClick={() => setPickedTool(t)}>
                  <div className="toolIcon"><Icon name={t.icon} size={22} /></div>
                  <div style={{ flex: 1 }}>
                    <div className="toolName">{tr(t.name)}</div>
                    <div className="muted" style={{ fontSize: 12 }}>{tr(t.desc)}</div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
      {pickOpen && pickedTool && (
        <ToolForm engagement={engagement} tool={pickedTool}
          initialTarget={[...new Set(findings.filter((f) => sel.has(f.id))
            .map((f) => (f.target || "").split(":")[0]).filter(Boolean))].join(" ")}
          onClose={() => { setPickOpen(false); setPickedTool(null); }}
          onUpdated={onUpdated}
          onRan={() => { setPickOpen(false); setPickedTool(null); setSel(new Set()); refresh(); }} />
      )}

      </>
      )}
    </div>
  );
}

export default function App() {
  useLang();   // re-renderiza todo o app ao trocar o idioma
  const [user, setUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [appMode, setAppMode] = useState("consultoria"); // Fase 7: consultoria | empresa
  const [engagements, setEngagements] = useState([]);
  const [openTab, setOpenTab] = useState(null); // aba inicial ao abrir via cockpit do Ciclo
  const [selected, setSelected] = useState(null);
  const [view, setView] = useState("overview"); // overview | client | admin
  const [error, setError] = useState("");
  const [, setBrandV] = useState(0);
  const [helpOpen, setHelpOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [dragClient, setDragClient] = useState(null);
  const [orderTick, setOrderTick] = useState(0);
  const [navCollapsed, setNavCollapsed] = useState(() => {
    try { return localStorage.getItem("nav_collapsed_v1") === "1"; } catch { return false; }
  });
  const toggleNav = () => setNavCollapsed((v) => {
    const n = !v;
    try { localStorage.setItem("nav_collapsed_v1", n ? "1" : "0"); } catch { /* */ }
    return n;
  });

  // Re-renderiza quando a marca (logo/nome/cores) muda.
  useEffect(() => onBrandingChange(() => setBrandV((v) => v + 1)), []);

  // Verifica a sessao ao abrir. Tambem le o modo de implantacao (Fase 7), que e
  // publico e define se a barra lateral agrupa por consultor ou mostra lista unica.
  useEffect(() => {
    (async () => {
      api.appConfig().then((c) => { if (c && c.app_mode) setAppMode(c.app_mode); }).catch(() => {});
      if (getToken()) {
        try { setUser(await api.me()); } catch { /* token invalido */ }
      }
      setAuthChecked(true);
    })();
  }, []);

  const load = useCallback(async () => {
    try { setEngagements(await api.listEngagements()); }
    catch (e) { setError(e.message); }
  }, []);

  useEffect(() => { if (user) load(); }, [user, load]);

  function logout() {
    api.logout();
    setUser(null); setSelected(null); setEngagements([]);
    setView("overview");
  }

  if (!authChecked) return <div className="empty">{tr("Carregando…")}</div>;
  // Reseta a navegação ao entrar: evita que a tela do usuário anterior (ex.:
  // Administração de um admin) persista para quem logar depois.
  if (!user) return <Login onLogin={(u) => { setView("overview"); setSelected(null); setUser(u); }} />;
  const isAdmin = user.role === "admin";
  const isEmpresa = appMode === "empresa"; // Fase 7: tenant unico, sem consultores.
  const T = terms(appMode); // camada de vocabulário (cliente ↔ unidade de negócio)
  const roleLabel = isEmpresa ? (isAdmin ? "gestor" : "analista")
                              : (isAdmin ? "admin" : "consultor");
  // Defesa: consultor nunca vê a tela de Administração (nem por estado residual).
  const curView = (view === "admin" && !isAdmin) ? "overview" : view;

  const initials = ((user.name || user.email || "?").trim()[0] || "?").toUpperCase();

  function orderedEngagements() {
    let order = [];
    try { order = JSON.parse(localStorage.getItem("client_order_v1") || "[]"); } catch { order = []; }
    const pos = Object.fromEntries(order.map((id, i) => [id, i]));
    return [...engagements].sort((a, b) => (pos[a.id] ?? 1e9) - (pos[b.id] ?? 1e9));
  }
  function reorderClient(fromId, toId) {
    if (!fromId || fromId === toId) return;
    const ids = orderedEngagements().map((e) => e.id);
    ids.splice(ids.indexOf(fromId), 1);
    ids.splice(ids.indexOf(toId), 0, fromId);
    try { localStorage.setItem("client_order_v1", JSON.stringify(ids)); } catch { /* */ }
    setOrderTick((t) => t + 1);
  }

  const clientInitials = (name) => (name || "?").trim().split(/\s+/).slice(0, 2)
    .map((w) => w[0]).join("").toUpperCase() || "?";

  const clientRow = (e) => (
    <div key={e.id} className={`engrow ${selected?.id === e.id && view === "client" ? "active" : ""} ${dragClient === e.id ? "dragging" : ""}`}
      draggable
      onDragStart={() => setDragClient(e.id)}
      onDragEnd={() => setDragClient(null)}
      onDragOver={(ev) => ev.preventDefault()}
      onDrop={(ev) => { ev.preventDefault(); reorderClient(dragClient, e.id); setDragClient(null); }}
      title={navCollapsed ? `${e.client_name} — ${e.name}` : tr("Arraste para reordenar")}>
      <button className="eng" onClick={() => { setSelected(e); setView("client"); }}>
        <span className="eav">{clientInitials(e.client_name)}</span>
        <span className="etext">
          <div className="ename">{e.name}</div>
          <div className="eclient muted">{e.client_name}{e.authorized ? "" : (isEmpresa ? tr(" · sem ciência") : tr(" · não autorizado"))}</div>
        </span>
      </button>
      <button className="engdel" title={isEmpresa ? tr("Excluir unidade de negócio") : tr("Excluir cliente")}
        onClick={async () => {
          if (!await confirmDialog({
            message: (isEmpresa ? tr("Excluir a unidade \"") : tr("Excluir o cliente \"")) + e.client_name + tr("\" e TODOS os seus scans, achados e evidências?\n\nEsta ação não pode ser desfeita."),
            danger: true, confirmLabel: tr("Excluir"),
          })) return;
          try {
            await api.deleteEngagement(e.id);
            if (selected?.id === e.id) { setSelected(null); setView("overview"); }
            load();
          } catch (err) { setError(err.message); }
        }}><Icon name="trash" size={14} /></button>
    </div>
  );

  // Consultoria: admin agrupa por consultor (dono); consultor vê lista plana.
  // Empresa (Fase 7): tenant único — lista plana compartilhada para todos.
  function renderClients() {
    if (engagements.length === 0) return <p className="muted">{isEmpresa ? tr("Nenhuma unidade de negócio.") : tr("Nenhum cliente.")}</p>;
    const list = orderedEngagements();
    if (isEmpresa || user.role !== "admin") return list.map(clientRow);
    const groups = {};
    for (const e of list) {
      const k = e.owner_name || tr("Sem consultor");
      (groups[k] = groups[k] || []).push(e);
    }
    return Object.keys(groups).sort((a, b) => a.localeCompare(b)).map((consultor) => (
      <div key={consultor} className="cgroup">
        <div className="cgrouphead"><Icon name="user" size={13} /> {consultor} <span className="muted">({groups[consultor].length})</span></div>
        {groups[consultor].map(clientRow)}
      </div>
    ));
  }

  return (
    <div className="shell">
      <DialogHost />
      <header className="topbar">
        <div className="topbrand">
          <button className="brandlink brandname" title={tr("Ir para a tela inicial")}
            onClick={() => { setView("overview"); setSelected(null); setMenuOpen(false); }}>
            {branding.appName}
          </button>
          <span className="brandtag">{tr("Análise de vulnerabilidade e exposição")}</span>
        </div>
        <div className="topright">
          <button className="brandlink logolink" title={tr("Ir para a tela inicial")}
            onClick={() => { setView("overview"); setSelected(null); setMenuOpen(false); }}>
            <BrandLogo className="brandLogo" />
          </button>
          <ThemeToggle />
          <LangSwitcher compact />
          {user.role === "admin" && (
            <button className={`topbtn ${view === "admin" ? "active" : ""}`} title={t("nav.admin")}
              onClick={() => { setView("admin"); setSelected(null); setMenuOpen(false); }}><Icon name="settings" size={17} /></button>
          )}
          <button className="topbtn" title={t("nav.help")} onClick={() => setHelpOpen(true)}>?</button>
          <div className="avatarwrap">
            <button className="avatar" title={user.email} onClick={() => setMenuOpen((o) => !o)}>{initials}</button>
            {menuOpen && (
              <>
                <div className="menuback" onClick={() => setMenuOpen(false)} />
                <div className="usermenu">
                  <div className="uname">{user.name || user.email}</div>
                  <div className="muted" style={{ fontSize: 11, marginBottom: 8 }}>{user.email} · {roleLabel}</div>
                  <button className="btn block" style={{ marginBottom: 6 }}
                    onClick={() => { setProfileOpen(true); setMenuOpen(false); }}>{tr("Meu perfil")}</button>
                  <button className="btn block" onClick={logout}>{tr("Sair")}</button>
                </div>
              </>
            )}
          </div>
        </div>
      </header>
      <div className="app">
      <aside className={`sidebar ${navCollapsed ? "collapsed" : ""}`}>
        <div className="sidehead">
          <button className="navcollapse" onClick={toggleNav}
            title={navCollapsed ? tr("Expandir menu") : tr("Recolher menu")}>
            {navCollapsed ? "»" : "«"}
          </button>
        </div>
        <div className="navgrouphead">{t("nav.navigation")}</div>
        <nav className="nav">
          <button className={`navbtn ${view === "overview" ? "active" : ""}`} title={t("nav.overview")}
            onClick={() => { setView("overview"); setSelected(null); }}>
            <span className="ni"><Icon name="overview" size={16} /></span><span className="nl">{t("nav.overview")}</span></button>
          {isEmpresa && (
            <button className={`navbtn ${view === "cycle" ? "active" : ""}`} title={t("nav.cycle")}
              onClick={() => { setView("cycle"); setSelected(null); }}>
              <span className="ni"><Icon name="cycle" size={16} /></span><span className="nl">{t("nav.cycle")}</span></button>
          )}
        </nav>
        <div className="clientshead">{isEmpresa ? tr("Unidades de negócio") : (user.role === "admin" ? tr("Clientes por consultor") : tr("Meus clientes"))}</div>
        <div className="list">
          {renderClients()}
        </div>
        {navCollapsed ? (
          <button className="navbtn addmini" title={isEmpresa ? tr("Nova unidade de negócio — expandir menu") : tr("Novo cliente — expandir menu")} onClick={() => setNavCollapsed(false)}>
            <span className="ni">＋</span>
          </button>
        ) : (
          <>
            <NewEngagement mode={appMode} onCreated={(e) => { load(); setSelected(e); setView("client"); }} />
            {error && <div className="err">{error}</div>}
          </>
        )}
      </aside>
      <main className="main">
        {curView === "overview" && <Overview mode={appMode} onReport={() => { setView("reports"); setSelected(null); }} />}
        {curView === "reports" && <Reports me={user} mode={appMode} onBack={() => setView("overview")} />}
        {curView === "cycle" && isEmpresa && <Cycle mode={appMode} />}
        {curView === "cycle" && !isEmpresa && <Overview mode={appMode} onReport={() => { setView("reports"); setSelected(null); }} />}
        {curView === "admin" && isAdmin && <Admin me={user} appMode={appMode} />}
        {curView === "client" && selected && (
          <EngagementView key={selected.id} engagement={selected} initialTab={openTab} mode={appMode}
            onDeleted={() => { setSelected(null); setView("overview"); load(); }}
            onUpdated={(e) => { setSelected(e); load(); }} />
        )}
        {curView === "client" && !selected && <div className="empty">{tr("Selecione")} {isEmpresa ? tr("uma unidade de negócio") : tr("um cliente")}.</div>}
      </main>
      </div>

      {helpOpen && (
        <div className="modalOverlay" onClick={() => setHelpOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modalHead">
              <h2 style={{ margin: 0 }}>{tr("Ajuda")}</h2>
              <button className="iconbtn" onClick={() => setHelpOpen(false)} aria-label={tr("Fechar")}><Icon name="close" size={18} /></button>
            </div>
            <p className="muted">{branding.appName} {tr("— plataforma de análise de vulnerabilidades.")}</p>
            <ul style={{ fontSize: 13, lineHeight: 1.7, paddingLeft: 18 }}>
              <li><b>{tr("Visão geral")}</b>{tr(": consolidação de risco e benchmarking de")} {T.unitsAll}.</li>
              <li><b>{T.Units}</b> {tr("(lista à esquerda): Dashboard, Ciclo, Nova varredura, Ativos e Achados.")}</li>
              <li><b>{tr("⚙ Administração")}</b> {tr("(admin): usuários, base de CVEs, identidade visual e fuso horário.")}</li>
              <li>{tr("Varreduras rodam em background — acompanhe o progresso e o batimento em")} <b>{tr("Achados")}</b>.</li>
            </ul>
            <div className="modalFoot">
              <button className="btn primary" onClick={() => setHelpOpen(false)}>{tr("Entendi")}</button>
            </div>
          </div>
        </div>
      )}

      {profileOpen && (
        <Profile user={user} onClose={() => setProfileOpen(false)}
          onSaved={(u) => setUser(u)} />
      )}
    </div>
  );
}
