import React, { useState, useEffect } from "react";
import { tr } from "./i18n.js";
import Icon from "./Icon.jsx";
import { api } from "./api.js";
import { FichaConteudo } from "./FichaTecnica.jsx";

// Portas do modo "Rápido". "Completo" usa top-200 do nmap (ports vazio).
const LIGHT_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389,
  5432, 8080, 8443, 502, 102, 1883];

// Máscara = EXEMPLO (placeholder). Nunca pré-preenche com o escopo do cliente.
const MASKS = {
  domain: {
    placeholder: tr("ex.: cliente.com.br"),
    hint: tr("Domínio, sem http:// — ex.: cliente.com.br"),
  },
  url: {
    placeholder: tr("ex.: https://app.cliente.com.br"),
    hint: tr("Site COM http:// ou https:// — ex.: https://app.cliente.com.br"),
  },
  host: {
    placeholder: tr("ex.: 10.0.0.0/24   ou   192.168.1.44"),
    hint: tr("IP, range/CIDR (ex.: 10.0.0.0/24) ou hostname. Acha hosts ativos sem ping."),
  },
};

function modeText(tool, scanType) {
  const c = tool.collectors || [];
  const port = c.includes("port_scan");
  const vuln = c.includes("web_vuln");
  if (scanType === "light") {
    const p = [];
    if (port) p.push(tr("18 portas mais comuns"));
    if (vuln) p.push(tr("verificações de severidade alta/crítica"));
    return tr("Básico: ") + (p.join(" + ") || tr("varredura rápida")) + tr(". Mais rápido, ideal para triagem.");
  }
  const p = [];
  if (port) p.push(tr("top-200 portas com detecção de versão"));
  if (vuln) p.push(tr("todas as severidades"));
  return tr("Completo: ") + (p.join(" + ") || tr("varredura ampla")) + tr(". Mais lento, mais cobertura.");
}

export default function ToolForm({ engagement, tool, onClose, onRan, onUpdated, initialTarget }) {
  const isExploit = tool.exploit !== undefined;
  const isPortTool = (tool.collectors || []).includes("port_scan");
  const hasCred = (tool.collectors || []).includes("cred_attack");
  const hasAi = (tool.collectors || []).includes("ai_app_scan");
  const hasMcp = (tool.collectors || []).includes("mcp_probe");
  const hasProfiles = (tool.collectors || []).some((c) => c === "port_scan" || c === "web_vuln");
  const mask = MASKS[tool.kind] || MASKS.host;

  const [fichaOpen, setFichaOpen] = useState(false);
  // Pentest de aplicação de IA: endpoint + como falar com ele.
  const [aiEndpoint, setAiEndpoint] = useState("");
  const [aiField, setAiField] = useState("message");
  const [aiHeaders, setAiHeaders] = useState("");
  const [aiRespPath, setAiRespPath] = useState("");
  // Pentest de servidor MCP: endpoint + cabeçalhos.
  const [mcpEndpoint, setMcpEndpoint] = useState("");
  const [mcpHeaders, setMcpHeaders] = useState("");
  // Ataque de credenciais: biblioteca + modo + colar na hora.
  const [wordlists, setWordlists] = useState([]);
  const [credLists, setCredLists] = useState(() => new Set());
  const [credMode, setCredMode] = useState("cauteloso");
  const [credExtra, setCredExtra] = useState("");
  // Superfícies de autenticação detectadas nos achados (SSH/FTP/login web).
  const [credSurf, setCredSurf] = useState(null);
  const [selSsh, setSelSsh] = useState(() => new Set());
  const [selFtp, setSelFtp] = useState(() => new Set());
  const [selLogin, setSelLogin] = useState(() => new Set());
  const [selWeb, setSelWeb] = useState(() => new Set());
  // Lista inteligente (gerada por contexto/IA).
  const [smart, setSmart] = useState(null);       // {lines, ai_used, count, context}
  const [smartOn, setSmartOn] = useState(false);   // incluir no scan
  const [smartBusy, setSmartBusy] = useState(false);
  const [smartOpen, setSmartOpen] = useState(false);
  async function genSmart() {
    setSmartBusy(true);
    try {
      const r = await api.smartWordlist(engagement.id);
      setSmart(r); setSmartOn(true);
    } catch (e) { setErr((tr("Falha ao gerar lista inteligente: ") + (e.message))); }
    finally { setSmartBusy(false); }
  }
  useEffect(() => {
    if (!hasCred) return;
    api.listWordlists().then((ls) => {
      setWordlists(ls);
      // Por padrão marca as listas públicas embutidas.
      setCredLists(new Set(ls.filter((l) => l.builtin).map((l) => l.id)));
    }).catch(() => setWordlists([]));
    api.credSurfaces(engagement.id).then((s) => {
      setCredSurf(s);
      setSelSsh(new Set(s.ssh.map((x) => x.label)));
      setSelFtp(new Set(s.ftp.map((x) => x.label)));
      setSelLogin(new Set(s.web_logins.map((x) => x.url || `${x.host}:login`)));
      setSelWeb(new Set());  // hosts web sem login detectado começam desmarcados
    }).catch(() => setCredSurf({ ssh: [], ftp: [], web_logins: [], web_hosts: [], has_any: false }));
  }, [hasCred, engagement.id]);
  function toggleCredList(id) {
    setCredLists((prev) => { const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); return n; });
  }
  function toggleIn(setter, key) {
    setter((prev) => { const n = new Set(prev); n.has(key) ? n.delete(key) : n.add(key); return n; });
  }
  // Teste de alcance (TCP ao vivo) das superfícies selecionadas.
  const [reach, setReach] = useState({});   // "host:port" -> {status,ms}
  const [reachBusy, setReachBusy] = useState(false);
  async function testReach() {
    if (!credSurf) return;
    const checks = [];
    (credSurf.ssh || []).forEach((x) => { if (selSsh.has(x.label)) checks.push({ host: x.host, port: x.port }); });
    (credSurf.ftp || []).forEach((x) => { if (selFtp.has(x.label)) checks.push({ host: x.host, port: x.port }); });
    (credSurf.web_logins || []).forEach((x) => { const k = x.url || `${x.host}:login`; if (selLogin.has(k)) checks.push({ host: x.host, port: _portFromUrl(x.url) }); });
    (credSurf.web_hosts || []).forEach((x) => { if (selWeb.has(x.label)) { checks.push({ host: x.host, port: 443 }); checks.push({ host: x.host, port: 80 }); } });
    if (!checks.length) { setErr(tr("Selecione ao menos uma superfície para testar o alcance.")); return; }
    setReachBusy(true); setErr("");
    try {
      const r = await api.reachTest(engagement.id, checks);
      const m = {};
      for (const it of r.results) m[`${it.host}:${it.port}`] = it;
      setReach(m);
    } catch (e) { setErr((tr("Falha no teste de alcance: ") + (e.message))); }
    finally { setReachBusy(false); }
  }
  const REACH_BADGE = { aberto: ["#14532d", tr("aberto")], fechado: ["#7f1d1d", tr("fechado")],
    filtrado: ["#92600a", tr("filtrado")], "inacessível": ["#7f1d1d", tr("inacessível")] };
  function reachBadge(host, port) {
    const it = reach[`${host}:${port}`];
    if (!it) return null;
    const [bg, txt] = REACH_BADGE[it.status] || ["#475569", it.status];
    return <span className="pill" style={{ background: bg, fontSize: 9, marginLeft: 6 }}>{txt} ({it.ms}{tr("ms)")}</span>;
  }
  function _portFromUrl(u) {
    const m = (u || "").match(/^https?:\/\/[^/:]+:(\d+)/);
    if (m) return parseInt(m[1], 10);
    return (u || "").startsWith("https") ? 443 : 80;
  }

  // Alvo começa VAZIO (máscara é só exemplo). Só herda se veio de "escanear
  // selecionados" nos Achados.
  const [target, setTarget] = useState(initialTarget || "");
  const [scanType, setScanType] = useState("light");
  const [customPorts, setCustomPorts] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [outOfScope, setOutOfScope] = useState(null);

  // Validação (item 8): alvos candidatos vêm dos serviços web já descobertos.
  const [candidates, setCandidates] = useState(null); // null = carregando
  const [picked, setPicked] = useState(() => new Set());

  // Sub-passos ("o que será executado"): catálogo + seleção (checkbox).
  const [stepMeta, setStepMeta] = useState(null);
  const [selSteps, setSelSteps] = useState(() => new Set());
  const collectorsKey = (tool.collectors || []).join(",");

  useEffect(() => {
    if (isExploit) return;
    (async () => {
      try {
        const meta = await api.scanSteps();
        setStepMeta(meta);
        const def = new Set();
        for (const c of tool.collectors || [])
          for (const s of meta[c] || [])
            if (s.default !== false) def.add(s.key);
        setSelSteps(def);
      } catch { setStepMeta({}); }
    })();
  }, [isExploit, collectorsKey]);

  const toolSteps = () =>
    (tool.collectors || []).flatMap((c) => (stepMeta && stepMeta[c]) || []);
  function toggleStep(key) {
    setSelSteps((prev) => {
      const n = new Set(prev);
      n.has(key) ? n.delete(key) : n.add(key);
      return n;
    });
  }

  useEffect(() => {
    if (!isExploit) return;
    (async () => {
      try {
        const fs = await api.listFindings(engagement.id);
        const webs = new Set();
        for (const f of fs) {
          const svc = (f.service || "").toLowerCase();
          if (svc === "http" || svc === "https" || [80, 443, 8080, 8443].includes(f.port)) {
            if (f.target) webs.add(f.target);
          }
        }
        const list = [...webs].sort();
        setCandidates(list);
        setPicked(new Set(list)); // começa com todos marcados
      } catch {
        setCandidates([]);
      }
    })();
  }, [isExploit, engagement.id]);

  const targetList = () => target.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

  function portsForRun() {
    if (!isPortTool) return [];
    if (customPorts.trim()) {
      return customPorts.split(/[\s,]+/).map((p) => parseInt(p, 10)).filter((n) => !isNaN(n));
    }
    return scanType === "light" ? LIGHT_PORTS : [];
  }

  function togglePick(h) {
    setPicked((prev) => {
      const n = new Set(prev);
      n.has(h) ? n.delete(h) : n.add(h);
      return n;
    });
  }

  async function start(addToScope = false) {
    setErr(""); setOutOfScope(null); setBusy(true);
    try {
      if (isExploit) {
        const chosen = [...picked];
        if (!chosen.length) {
          setErr(tr("Selecione pelo menos um ativo para validar."));
          setBusy(false);
          return;
        }
        await api.validate(engagement.id, { intrusive: tool.exploit, targets: chosen });
        onRan && onRan(((tool.name) + tr(" iniciada — acompanhe em Achados › Scans em andamento.")));
        onClose();
        return;
      }
      // Ataque de credenciais: alvos/portas/URLs vêm das superfícies escolhidas
      // (SSH/FTP/login web detectados nos achados) + alvo manual opcional.
      let credTargets = null, credPorts = null, credParams = null;
      if (hasCred) {
        const tg = new Set(), pt = new Set(), loginUrls = [];
        (credSurf?.ssh || []).forEach((x) => { if (selSsh.has(x.label)) { tg.add(x.host); pt.add(x.port); } });
        (credSurf?.ftp || []).forEach((x) => { if (selFtp.has(x.label)) { tg.add(x.host); pt.add(x.port); } });
        (credSurf?.web_logins || []).forEach((x) => {
          const k = x.url || `${x.host}:login`;
          if (selLogin.has(k)) { tg.add(x.host); if (x.url) { loginUrls.push(x.url); pt.add(_portFromUrl(x.url)); } else { pt.add(443); pt.add(80); } }
        });
        (credSurf?.web_hosts || []).forEach((x) => { if (selWeb.has(x.label)) { tg.add(x.host); pt.add(443); pt.add(80); } });
        targetList().forEach((t) => tg.add(t));   // alvo manual opcional
        if (tg.size === 0) {
          setErr(tr("Selecione pelo menos uma superfície (SSH/FTP/login) ou informe um alvo."));
          setBusy(false); return;
        }
        credTargets = [...tg];
        credPorts = [...pt];
        credParams = { cred_lists: [...credLists], cred_mode: credMode,
          cred_extra: credExtra, cred_login_urls: loginUrls,
          cred_smart_lines: (smartOn && smart) ? smart.lines : [] };
      }

      // Pentest de IA: o alvo é o host do endpoint; a configuração vai em params.
      let aiTargets = null, aiParams = null;
      if (hasAi) {
        const ep = aiEndpoint.trim();
        if (!/^https?:\/\//.test(ep)) {
          setErr(tr("Informe o endpoint do agente/LLM, começando com http:// ou https://"));
          setBusy(false); return;
        }
        const host = ep.split("://")[1].split("/")[0].split(":")[0];
        aiTargets = [host];
        aiParams = { ai_endpoint: ep, ai_prompt_field: aiField.trim() || "message",
          ai_headers: aiHeaders, ai_response_path: aiRespPath.trim() };
      }

      // Pentest de MCP: alvo é o host do endpoint; config em params.
      let mcpTargets = null, mcpParams = null;
      if (hasMcp) {
        let ep = mcpEndpoint.trim();
        if (!ep) { setErr(tr("Informe a URL do servidor MCP.")); setBusy(false); return; }
        if (!/^https?:\/\//.test(ep)) ep = "http://" + ep;
        const host = ep.split("://")[1].split("/")[0].split(":")[0];
        mcpTargets = [host];
        mcpParams = { mcp_endpoint: ep, mcp_headers: mcpHeaders };
      }

      const finalTargets = credTargets || aiTargets || mcpTargets || targetList();
      if (addToScope) {
        const novo = [...new Set([...(engagement.scope || []), ...finalTargets])];
        const upd = await api.updateEngagement(engagement.id, { scope: novo });
        onUpdated && onUpdated(upd);
      }
      await api.createScan(engagement.id, {
        targets: finalTargets,
        ports: credPorts || portsForRun(),
        collectors: tool.collectors,
        profile: scanType === "light" ? "basic" : "full",
        steps: [...selSteps],
        params: credParams || aiParams || mcpParams || {},
      });
      onRan && onRan(`${tool.name} iniciada.`);
      onClose();
    } catch (e) {
      if (/fora do escopo/i.test(e.message)) {
        setOutOfScope(e.message);
      } else {
        setErr(e.message);
      }
    } finally { setBusy(false); }
  }

  // Item 8: o que a validação faz (checklist) por tipo.
  const validationActions = tool.exploit
    ? [
        tr("Prova de SQL injection (payloads de leitura, não-destrutivos)"),
        tr("Prova de XSS refletido (injeção inofensiva, sem persistência)"),
        tr("Prova de LFI / path traversal (leitura de arquivo de teste)"),
        tr("Revalidação de exposições já sinalizadas"),
      ]
    : [
        tr("Confirma, sem explorar, as falhas já encontradas"),
        tr("Revalida cabeçalhos de segurança e TLS dos serviços web"),
        tr("Repete requisições de leitura (GET) para registrar evidência"),
      ];

  return (
    <div className="modalOverlay" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modalHead">
          <h2><span className="hicon"><Icon name={tool.icon} size={20} /></span> {tr(tool.name)}</h2>
          <button className="iconbtn" onClick={onClose} aria-label={tr("Fechar")}><Icon name="close" size={18} /></button>
        </div>
        <p className="muted" style={{ marginBottom: 4 }}>{tool.desc}</p>
        {tool.doc && (
          <>
            <button type="button" className="btn" style={{ padding: "2px 10px", fontSize: 12 }}
              onClick={() => setFichaOpen((v) => !v)}>
              {fichaOpen ? tr("Ocultar detalhes") : tr("Como funciona")}</button>
            {fichaOpen && (
              <div className="info" style={{ marginTop: 8 }}>
                <FichaConteudo tool={tool} />
              </div>
            )}
          </>
        )}

        {isExploit ? (
          /* ---- Validação (SAFE / avançada) — item 8 ---- */
          <>
            <div className={tool.exploit ? "warn" : "info"}>
              <b>{tr("O que será feito")}</b> {tool.exploit
                ? tr("— validação avançada, intrusiva porém NÃO-destrutiva (opt-in do cliente):")
                : tr("— validação segura, apenas confirmação não-intrusiva:")}
              <ul className="checklist">
                {validationActions.map((a) => (
                  <li key={a} className="iconline" style={{ alignItems: "flex-start", margin: "5px 0" }}><Icon name="check" size={14} style={{ color: "var(--accent)", flex: "0 0 auto", marginTop: 2 }} /> {a}</li>
                ))}
              </ul>
              <span style={{ fontSize: 12 }}>{tr("Sem ataques de disponibilidade (DoS), sem alterar dados.")}</span>
            </div>

            <label className="muted" style={{ fontSize: 12, marginTop: 10, display: "block" }}>
              {tr("Selecione os ativos a validar (não precisa ser todos):")}
            </label>
            {candidates === null ? (
              <div className="muted">{tr("Carregando ativos…")}</div>
            ) : candidates.length === 0 ? (
              <div className="err" style={{ marginTop: 6 }}>
                {tr("Nenhum serviço web descoberto ainda. Rode um")} <b>{tr("Website Scanner")}</b> {tr("ou")}
                <b> {tr("Port Scanner")}</b> {tr("antes de validar.")}
              </div>
            ) : (
              <>
                <div className="row" style={{ gap: 10, margin: "6px 0" }}>
                  <button className="btn" style={{ padding: "2px 8px" }}
                    onClick={() => setPicked(new Set(candidates))}>{tr("Todos")}</button>
                  <button className="btn" style={{ padding: "2px 8px" }}
                    onClick={() => setPicked(new Set())}>{tr("Nenhum")}</button>
                  <span className="muted" style={{ fontSize: 12 }}>{picked.size}/{candidates.length} {tr("selecionado(s)")}</span>
                </div>
                <div className="pickbox">
                  {candidates.map((h) => (
                    <label key={h} className="check" style={{ display: "flex" }}>
                      <input type="checkbox" checked={picked.has(h)} onChange={() => togglePick(h)} /> {h}
                    </label>
                  ))}
                </div>
              </>
            )}
          </>
        ) : (
          /* ---- Ferramentas de varredura/recon ---- */
          <>
            {hasAi ? (
              <div className="info">
                <b>{tr("Endpoint do agente ou LLM")}</b>
                <div className="muted" style={{ fontSize: 11, marginBottom: 6 }}>
                  {tr("Para onde a aplicação de IA recebe as mensagens. O host precisa estar no escopo.")}
                </div>
                <input autoFocus value={aiEndpoint} onChange={(e) => setAiEndpoint(e.target.value)}
                  placeholder={tr("https://api.cliente.com.br/chat")} />
                <div className="row" style={{ gap: 10, marginTop: 8, flexWrap: "wrap" }}>
                  <div style={{ flex: 1, minWidth: 180 }}>
                    <label className="muted" style={{ fontSize: 12 }}>{tr("Campo da mensagem no corpo")}</label>
                    <input value={aiField} onChange={(e) => setAiField(e.target.value)} placeholder={tr("message")} />
                  </div>
                  <div style={{ flex: 1, minWidth: 180 }}>
                    <label className="muted" style={{ fontSize: 12 }}>{tr("Caminho da resposta (opcional)")}</label>
                    <input value={aiRespPath} onChange={(e) => setAiRespPath(e.target.value)}
                      placeholder={tr("choices.0.message.content")} />
                  </div>
                </div>
                <label className="muted" style={{ fontSize: 12, marginTop: 8, display: "block" }}>
                  {tr("Cabeçalhos extras, um por linha (ex.: Authorization: Bearer …)")}</label>
                <textarea value={aiHeaders} onChange={(e) => setAiHeaders(e.target.value)}
                  placeholder={"Authorization: Bearer xxxxx"} style={{ minHeight: 48, fontFamily: "monospace", fontSize: 12 }} />
              </div>
            ) : hasMcp ? (
              <div className="info">
                <b>{tr("Endpoint do servidor MCP")}</b>
                <div className="muted" style={{ fontSize: 11, marginBottom: 6 }}>
                  {tr("URL do servidor Model Context Protocol. O host precisa estar no escopo.")}
                </div>
                <input autoFocus value={mcpEndpoint} onChange={(e) => setMcpEndpoint(e.target.value)}
                  placeholder={tr("https://mcp.cliente.com.br/mcp")} />
                <label className="muted" style={{ fontSize: 12, marginTop: 8, display: "block" }}>
                  {tr("Cabeçalhos extras, um por linha (opcional)")}</label>
                <textarea value={mcpHeaders} onChange={(e) => setMcpHeaders(e.target.value)}
                  placeholder={"Authorization: Bearer xxxxx"} style={{ minHeight: 48, fontFamily: "monospace", fontSize: 12 }} />
              </div>
            ) : (
              <>
                <label className="fieldlbl">
                  {hasCred ? tr("Alvo adicional (opcional)") : tr("Alvo(s)")}</label>
                <input autoFocus={!hasCred} value={target} onChange={(e) => setTarget(e.target.value)}
                  placeholder={mask.placeholder} />
                <div className="fieldhint">
                  {hasCred ? tr("Opcional — o teste usa as superfícies selecionadas abaixo. Use este campo só para somar um alvo que não apareceu nos achados.") : mask.hint}</div>
              </>
            )}

            {hasProfiles ? (
              <>
                <div className="row" style={{ gap: 12, marginTop: 14 }}>
                  <span className="fieldlbl" style={{ margin: 0 }}>{tr("Profundidade")}</span>
                  <div className="seg">
                    <button type="button" className={scanType === "light" ? "on" : ""}
                      onClick={() => setScanType("light")}>{tr("Básico")}</button>
                    <button type="button" className={scanType === "full" ? "on" : ""}
                      onClick={() => setScanType("full")}>{tr("Completo")}</button>
                  </div>
                </div>
                <div className="fieldhint">{modeText(tool, scanType)}</div>
                {isPortTool && (
                  <div style={{ marginTop: 10 }}>
                    <label className="muted" style={{ fontSize: 12 }}>{tr("Portas específicas (opcional — vazio usa o padrão acima)")}</label>
                    <input value={customPorts} onChange={(e) => setCustomPorts(e.target.value)}
                      placeholder={tr("ex.: 80, 443, 8080, 502")} />
                  </div>
                )}
              </>
            ) : null}

            {/* O QUE SERÁ EXECUTADO — checklist de sub-passos (transparência). */}
            {stepMeta && toolSteps().length > 0 && (
              <div className="optwrap">
                <span className="fieldlbl">{tr("O que será executado")} <span style={{ fontWeight: 400 }}>{tr("— desmarque o que não quiser rodar")}</span></span>
                <div className="optbox">
                  {toolSteps().map((s) => {
                    const locked = s.togglable === false;
                    return (
                      <label key={s.key} className={locked ? "opt locked" : "opt"}>
                        <input type="checkbox" checked={locked ? true : selSteps.has(s.key)}
                          disabled={locked} onChange={() => toggleStep(s.key)} />
                        <span className="opt-main">
                          <span className="opt-title">
                            {s.label}
                            {locked && <span className="lockpill"><Icon name="lock" size={10} /> {tr("sempre")}</span>}
                          </span>
                          {s.desc && <span className="opt-desc">{s.desc}</span>}
                        </span>
                      </label>
                    );
                  })}
                </div>
                <span className="optfoot">
                  {tr("Passos marcados “sempre” são o núcleo da capacidade e não podem ser desligados.")}
                </span>
              </div>
            )}

            {/* ATAQUE DE CREDENCIAIS: superfícies detectadas nos achados. */}
            {hasCred && (
              <div className="info" style={{ marginTop: 12 }}>
                <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                  <b>{tr("O que testar")}</b>
                  {credSurf && credSurf.has_any && (
                    <button type="button" className="btn" style={{ padding: "3px 10px" }}
                      disabled={reachBusy} onClick={testReach}
                      title={tr("Testa, ao vivo, se as portas das superfícies selecionadas respondem (antes de disparar o ataque)")}>
                      {reachBusy ? "testando…" : <><Icon name="ports" size={14} /> {tr("Testar alcance")}</>}</button>
                  )}
                </div>
                <div className="muted" style={{ fontSize: 11, marginBottom: 6 }}>
                  {tr("Superfícies de autenticação encontradas nos achados. Selecione o que testar; o motor usa a porta/URL certa de cada uma. Pode somar um alvo manual no campo acima. Dica:")} <b>{tr("Testar alcance")}</b> {tr("confirma se a porta responde antes de gastar o ataque inteiro.")}
                </div>
                {credSurf === null ? (
                  <div className="muted" style={{ fontSize: 12 }}>{tr("Carregando achados…")}</div>
                ) : !credSurf.has_any ? (
                  <div className="muted" style={{ fontSize: 12 }}>
                    {tr("Nenhuma superfície de login detectada ainda. Rode")} <b>{tr("Descoberta de Portas")}</b> {tr("e")}
                    <b> {tr("Varredura Web")}</b> {tr("antes, ou informe um alvo manual no campo acima.")}
                  </div>
                ) : (
                  <>
                    {credSurf.web_logins.length > 0 && (
                      <div style={{ marginTop: 4 }}>
                        <b style={{ fontSize: 12 }}><Icon name="k_web" size={13} /> {tr("Login web (formulário / portal)")}</b>
                        {credSurf.web_logins.map((x) => { const k = x.url || `${x.host}:login`; return (
                          <label key={k} className="check" style={{ display: "flex", gap: 6 }}>
                            <input type="checkbox" checked={selLogin.has(k)} onChange={() => toggleIn(setSelLogin, k)} />
                            <span>{x.host}<span className="muted" style={{ fontSize: 11 }}> {x.path}</span>{reachBadge(x.host, _portFromUrl(x.url))}</span>
                          </label>); })}
                      </div>
                    )}
                    {credSurf.ssh.length > 0 && (
                      <div style={{ marginTop: 8 }}>
                        <b style={{ fontSize: 12 }}><Icon name="ssh" size={13} /> {tr("SSH")}</b>
                        {credSurf.ssh.map((x) => (
                          <label key={x.label} className="check" style={{ display: "flex", gap: 6 }}>
                            <input type="checkbox" checked={selSsh.has(x.label)} onChange={() => toggleIn(setSelSsh, x.label)} /> {x.label}{reachBadge(x.host, x.port)}
                          </label>))}
                      </div>
                    )}
                    {credSurf.ftp.length > 0 && (
                      <div style={{ marginTop: 8 }}>
                        <b style={{ fontSize: 12 }}><Icon name="folder" size={13} /> {tr("FTP")}</b>
                        {credSurf.ftp.map((x) => (
                          <label key={x.label} className="check" style={{ display: "flex", gap: 6 }}>
                            <input type="checkbox" checked={selFtp.has(x.label)} onChange={() => toggleIn(setSelFtp, x.label)} /> {x.label}{reachBadge(x.host, x.port)}
                          </label>))}
                      </div>
                    )}
                    {credSurf.web_hosts.length > 0 && (
                      <div style={{ marginTop: 8 }}>
                        <b style={{ fontSize: 12 }}><Icon name="k_web" size={13} /> {tr("Outros serviços web (sem login detectado)")}</b>
                        <div className="muted" style={{ fontSize: 11 }}>{tr("O motor ainda procura o formulário de login nesses hosts.")}</div>
                        {credSurf.web_hosts.map((x) => (
                          <label key={x.label} className="check" style={{ display: "flex", gap: 6 }}>
                            <input type="checkbox" checked={selWeb.has(x.label)} onChange={() => toggleIn(setSelWeb, x.label)} /> {x.host}{reachBadge(x.host, 443) || reachBadge(x.host, 80)}
                          </label>))}
                      </div>
                    )}
                  </>
                )}
              </div>
            )}

            {/* ATAQUE DE CREDENCIAIS: biblioteca + modo + colar/importar. */}
            {hasCred && (
              <div className="info" style={{ marginTop: 12 }}>
                <b>{tr("Credenciais a testar")}</b>
                <div className="muted" style={{ fontSize: 11, marginBottom: 6 }}>
                  {tr("Escolha as listas da biblioteca (gerencie em Administração › Credenciais), cole credenciais na hora, ou ambos.")}
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, maxHeight: 150, overflow: "auto" }}>
                  {wordlists.length === 0 && <span className="muted" style={{ fontSize: 12 }}>{tr("Nenhuma lista. Cole abaixo ou crie em Administração › Credenciais.")}</span>}
                  {wordlists.map((l) => (
                    <label key={l.id} className="check" style={{ display: "flex", gap: 6 }}>
                      <input type="checkbox" checked={credLists.has(l.id)} onChange={() => toggleCredList(l.id)} />
                      <span>{l.name} <span className="muted" style={{ fontSize: 11 }}>· {l.kind} · {l.count}{l.builtin ? tr(" · público") : ""}</span></span>
                    </label>
                  ))}
                </div>

                <label className="muted" style={{ fontSize: 12, marginTop: 8, display: "block" }}>
                  {tr("Colar na hora (uma por linha — senha, ou user:pass):")}
                </label>
                <textarea value={credExtra} onChange={(e) => setCredExtra(e.target.value)}
                  placeholder={"admin:admin\nP@ssw0rd\nroot:toor"} style={{ minHeight: 60, fontFamily: "monospace", fontSize: 12 }} />
                <label className="btn" style={{ cursor: "pointer", marginTop: 4, display: "inline-block", padding: "3px 10px" }}>
                  {tr("Importar .txt")}
                  <input type="file" accept=".txt,text/plain" style={{ display: "none" }}
                    onChange={(e) => { const f = e.target.files?.[0]; if (!f) return;
                      const rd = new FileReader(); rd.onload = () => setCredExtra((p) => (p ? p + "\n" : "") + String(rd.result || "")); rd.readAsText(f); }} />
                </label>

                {/* LISTA INTELIGENTE (contexto + IA) — complementa a biblioteca. */}
                <div style={{ marginTop: 12, padding: "8px 10px", border: "1px dashed var(--line)", borderRadius: 8 }}>
                  <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                    <b style={{ fontSize: 12 }}><Icon name="aiapp" size={13} /> {tr("Lista inteligente (contexto do alvo + IA)")}</b>
                    <button type="button" className="btn" style={{ padding: "3px 10px" }}
                      disabled={smartBusy} onClick={genSmart}>
                      {smartBusy ? "gerando…" : (smart ? <><Icon name="refresh" size={13} /> {tr("Regenerar")}</> : "Gerar")}</button>
                  </div>
                  <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>
                    {tr("Monta candidatos a partir do nome da empresa, domínios, tecnologias e e-mails achados (padrões que um atacante real tentaria). Complementa a biblioteca — não substitui.")}
                  </div>
                  {smart && (
                    <div style={{ marginTop: 6 }}>
                      <label className="check" style={{ display: "flex", gap: 6 }}>
                        <input type="checkbox" checked={smartOn} onChange={(e) => setSmartOn(e.target.checked)} />
                        <span>{tr("Incluir")} <b>{smart.count}</b> {tr("credencial(is) gerada(s)")}
                          {smart.ai_used ? <span className="pill" style={{ background: "#475569", fontSize: 9, marginLeft: 6 }}>{tr("IA")}</span>
                            : <span className="pill" style={{ background: "#475569", fontSize: 9, marginLeft: 6 }}>{tr("regras")}</span>}
                        </span>
                      </label>
                      <button type="button" className="btn" style={{ padding: "1px 8px", fontSize: 11, marginTop: 4 }}
                        onClick={() => setSmartOpen((v) => !v)}>{smartOpen ? "ocultar" : tr("ver amostra")}</button>
                      {smartOpen && (
                        <textarea readOnly value={(smart.lines || []).join("\n")}
                          style={{ minHeight: 90, fontFamily: "monospace", fontSize: 11, marginTop: 4 }} />
                      )}
                    </div>
                  )}
                </div>

                <label className="muted" style={{ fontSize: 12, marginTop: 10, display: "block" }}>{tr("Modo (velocidade × risco de bloqueio):")}</label>
                <div className="row" style={{ gap: 14, flexWrap: "wrap" }}>
                  {[["cauteloso", tr("Cauteloso (anti-lockout, seguro)")], ["balanceado", "Balanceado"], ["agressivo", tr("Agressivo (rápido — risco de bloqueio)")]].map(([v, l]) => (
                    <label key={v} className="check"><input type="radio" checked={credMode === v} onChange={() => setCredMode(v)} /> {l}</label>
                  ))}
                </div>
                {credMode === "agressivo" && (
                  <div className="warn" style={{ fontSize: 11, marginTop: 6 }}>
                    {tr("⚠ Modo agressivo pode BLOQUEAR contas (lockout) em login web. Use só onde há autorização para isso (ex.: SSH/FTP). A estimativa de tempo aparece no log do scan.")}
                  </div>
                )}
              </div>
            )}
          </>
        )}

        {err && <div className="err" style={{ marginTop: 10 }}>{err}</div>}
        {outOfScope && (
          <div className="err" style={{ marginTop: 10 }}>
            {outOfScope}
            <div style={{ marginTop: 8 }}>
              <button className="btn primary" disabled={busy} onClick={() => start(true)}>
                {tr("Adicionar ao escopo e escanear")}
              </button>
            </div>
          </div>
        )}

        <div className="modalFoot">
          <button className="btn" onClick={onClose}>{tr("Cancelar")}</button>
          <button className="btn primary" disabled={busy} onClick={() => start(false)}>
            {busy ? <><span className="btnspin" /> {tr("Iniciando…")}</>
                  : <><Icon name="play" size={15} /> {isExploit ? tr("Executar validação") : tr("Iniciar scan")}</>}
          </button>
        </div>
      </div>
    </div>
  );
}
