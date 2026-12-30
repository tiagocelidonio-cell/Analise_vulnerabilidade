import React, { useEffect, useRef, useState, useCallback } from "react";
import { tr } from "./i18n.js";
import Icon from "./Icon.jsx";
import cytoscape from "cytoscape";
import fcose from "cytoscape-fcose";
import { api } from "./api.js";

try { cytoscape.use(fcose); } catch { /* já registrado */ }

const RISK_COLOR = {
  critical: "#7f1d1d", high: "#b91c1c", medium: "#c2410c",
  low: "#a16207", info: "#64748b",
};
const TYPE_SHAPE = {
  domain: "round-rectangle", subdomain: "round-rectangle", host: "round-rectangle",
  ip: "diamond", service: "round-rectangle", protection: "round-rectangle",
};

// Tom claro do nó (fundo) — a cor cheia de risco vira o ANEL (borda), estilo Tenable.
const TINT = {
  critical: "#f9e4e4", high: "#fbe4e4", medium: "#fbe7da",
  low: "#f7edcf", info: "#eceff3",
};

const RISK_HEX = {
  critical: "7f1d1d", high: "b91c1c", medium: "c2410c", low: "a16207", info: "64748b",
};
const TINT_HEX = {
  critical: "F9E4E4", high: "FBE4E4", medium: "FBE7DA", low: "F7EDCF", info: "ECEFF3",
};

const _SEV_ORD = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_LETTER = { critical: "C", high: "A", medium: "M", low: "B", info: "I" };

// Ícones vetoriais por tipo (stroke) — nítidos em qualquer zoom e no export, sem
// depender de fonte de emoji. Viram background-image data-URI do nó.
const ICON_PATHS = {
  domain: '<circle cx="20" cy="20" r="11"/><path d="M9 20h22M20 9c5 4 5 18 0 22M20 9c-5 4-5 18 0 22"/>',
  subdomain: '<circle cx="20" cy="20" r="11"/><path d="M9 20h22M20 9c4 4 4 18 0 22M20 9c-4 4-4 18 0 22"/>',
  host: '<rect x="7" y="9" width="26" height="17" rx="2"/><path d="M15 30h10M20 26v4"/>',
  ip: '<rect x="7" y="18" width="26" height="10" rx="2"/><path d="M12 23h.01M16 23h.01M20 12l5 6M20 12l-5 6"/>',
  service: '<rect x="13" y="8" width="14" height="12" rx="2"/><path d="M17 20v4M23 20v4M15 11v3M25 11v3"/>',
  protection: '<path d="M20 8l11 4v6c0 8-5 11-11 14-6-3-11-6-11-14v-6z"/>',
};
function typeIcon(type, color) {
  const p = ICON_PATHS[type] || ICON_PATHS.host;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40" fill="none" stroke="${color}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
  return "data:image/svg+xml;utf8," + encodeURIComponent(svg);
}

// Texto do balão sobre o nó — MESMO nível de informação em todos:
// o achado principal (título) + quantos outros há; proteção mostra a camada.
function nodeTipText(d) {
  if (d.protection) return d.comment || tr("Camada de proteção detectada.");
  const items = (d.items || []).slice().sort(
    (a, b) => (_SEV_ORD[a.severity] ?? 5) - (_SEV_ORD[b.severity] ?? 5));
  if (items.length) {
    const top = items[0];
    const extra = items.length > 1 ? `  (+${items.length - 1} achado(s))` : "";
    return (top.title || tr("Achado")) + extra;
  }
  return d.type === "service"
    ? tr("Serviço exposto — sem achado específico registrado.")
    : tr("Ativo mapeado — sem achados registrados.");
}

const WEB_PORTS = new Set([80, 443, 8080, 8443, 8000, 3000, 9000, 8081, 8888, 5000]);

// Ações de scan oferecidas no menu de contexto, por nó.
function buildActions(node, eng) {
  const d = node.data();
  if (d.protection) return [];  // camada de proteção não é alvo de scan
  const id = d.id || "";
  let host = id, port = null;
  if (d.type === "service") {
    const i = id.lastIndexOf(":");
    if (i > 0) { host = id.slice(0, i); port = parseInt(id.slice(i + 1), 10) || null; }
  }
  const isDomain = d.type === "domain" || d.type === "subdomain";
  const isWeb = d.type === "service" ? WEB_PORTS.has(port) : true;
  const expl = !!eng.allow_exploitation;
  const A = [];
  A.push({ key: "ports", label: tr("Descoberta de portas"), icon: "ports", host, collectors: ["port_scan"], profile: "full" });
  A.push({ key: "ot", label: tr("Inventário OT/IoT"), icon: "ot", host, collectors: ["ot_scan"], profile: "full" });
  if (isWeb)
    A.push({ key: "web", label: tr("Varredura web completa"), icon: "webscan", host, port,
      collectors: ["http_probe", "web_content", "content_discovery", "tech_detect", "web_vuln"], profile: "full" });
  if (isDomain) {
    A.push({ key: "sub", label: tr("Enumeração de ativos"), icon: "assets", host, collectors: ["subdomain_enum"], profile: "full" });
    A.push({ key: "net", label: tr("Rede e proteções"), icon: "netdef", host, collectors: ["net_recon"], profile: "full" });
  }
  if (isWeb)
    A.push({ key: "shot", label: tr("Captura de tela"), icon: "camera", host, port, collectors: ["screenshot"], profile: "full" });
  A.push({ key: "val", label: tr("Validar exposição"), icon: "target", host, validate: true });
  // Ofensivas (gated).
  A.push({ key: "creds", label: tr("Ataque de credenciais"), icon: "creds", host, port, collectors: ["cred_attack"], gated: true });
  if (isWeb) {
    A.push({ key: "webx", label: tr("Exploração web (XSS/SQLi)"), icon: "webexp", host, port, collectors: ["web_exploit"], gated: true });
    A.push({ key: "apix", label: tr("Exploração de API"), icon: "apiexp", host, port, collectors: ["api_exploit"], gated: true });
  }
  return A.map((a) => ({ ...a, locked: a.gated && !expl }));
}

export default function Topology({ engagement, onScanStarted }) {
  const box = useRef(null);
  const boxWrap = useRef(null);
  const cyRef = useRef(null);
  const [data, setData] = useState(null);
  const [err, setErr] = useState("");
  const [sel, setSel] = useState(null);
  const [menu, setMenu] = useState(null);   // menu de contexto {x,y,actions,title}
  const [flash, setFlash] = useState(null);  // feedback curto {ok|err, msg}
  const [stats, setStats] = useState({ nodes: 0, edges: 0, orphans: 0 });
  const [busy, setBusy] = useState("");
  const [hideSev, setHideSev] = useState(() => new Set());  // severidades ocultas
  const toggleSev = (s) => setHideSev((prev) => {
    const n = new Set(prev); n.has(s) ? n.delete(s) : n.add(s); return n;
  });
  const [chain, setChain] = useState(false);
  const [chainsOpen, setChainsOpen] = useState(false);  // painel de cadeias recolhido
  const [tip, setTip] = useState(null);   // balão sobre o nó clicado {x,y,text,protection}
  const tipNode = useRef(null);            // nó do balão (p/ reposicionar ao mover/zoom)
  const menuNode = useRef(null);           // nó do menu de contexto (reposiciona junto)

  // Executa a ação de scan escolhida no menu de contexto, já mirando o nó.
  async function runAction(a) {
    if (a.locked) return;
    setMenu(null);
    try {
      if (a.validate) {
        await api.validate(engagement.id, { targets: [a.host] });
      } else {
        await api.createScan(engagement.id, {
          targets: [a.host], ports: a.port ? [a.port] : [],
          collectors: a.collectors, profile: a.profile || "full",
        });
      }
      setFlash({ ok: true, msg: ((a.label) + tr(" iniciada em ") + (a.host) + (a.port ? ":" + a.port : "")) });
      onScanStarted && onScanStarted();
    } catch (e) {
      setFlash({ ok: false, msg: `Falha: ${e.message}` });
      setTimeout(() => setFlash(null), 6000);
    }
  }

  // Realça a CADEIA DE ATAQUE: entradas (confirmado/exposto) + vizinhança; dim no resto.
  function toggleChain() {
    const cy = cyRef.current;
    if (!cy) return;
    const on = !chain; setChain(on);
    setSel(null); setTip(null); tipNode.current = null; setMenu(null); menuNode.current = null;
    if (on) {
      cy.elements().addClass("dim");
      const entry = cy.nodes("[entry = 1]");
      entry.removeClass("dim");
      entry.connectedEdges().removeClass("dim");
      entry.connectedEdges().connectedNodes().removeClass("dim");
    } else {
      cy.elements().removeClass("dim");
    }
  }
  const [fs, setFs] = useState(false);

  const load = useCallback(async () => {
    try { setData(await api.topology(engagement.id)); } catch (e) { setErr(e.message); }
  }, [engagement.id]);
  useEffect(() => { load(); }, [load]);

  // Zoom / ajuste.
  function zoomBy(f) {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({ level: cy.zoom() * f,
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  }
  // Tela cheia (sobre o container do grafo).
  function toggleFs() {
    const el = boxWrap.current;
    if (!el) return;
    if (!document.fullscreenElement) el.requestFullscreen?.();
    else document.exitFullscreen?.();
  }
  useEffect(() => {
    function onFs() {
      setFs(!!document.fullscreenElement);
      const cy = cyRef.current;
      if (cy) setTimeout(() => { cy.resize(); cy.fit(undefined, 30); }, 120);
    }
    document.addEventListener("fullscreenchange", onFs);
    return () => document.removeEventListener("fullscreenchange", onFs);
  }, []);

  const _slug = (engagement.name || "ambiente").replace(/[^\w.-]+/g, "_").slice(0, 60);

  function exportPng() {
    const cy = cyRef.current;
    if (!cy || cy.nodes().length === 0) { setErr(tr("Nada para exportar — rode varreduras primeiro.")); return; }
    const png = cy.png({ full: true, scale: 2, bg: "#ffffff" });
    const a = document.createElement("a");
    a.href = png; a.download = `topologia-${_slug}.png`;
    document.body.appendChild(a); a.click(); a.remove();
  }

  // PPT com ELEMENTOS NATIVOS editáveis (formas + conectores + rótulos), não
  // uma imagem estática — o usuário pode mover/editar cada nó no PowerPoint.
  async function exportPpt() {
    const cy = cyRef.current;
    if (!cy || cy.nodes().length === 0) { setErr(tr("Nada para exportar — rode varreduras primeiro.")); return; }
    setBusy("ppt");
    try {
      const PptxGenJS = (await import("pptxgenjs")).default;
      const p = new PptxGenJS();
      p.layout = "LAYOUT_WIDE";            // 13.33 x 7.5 in
      const slide = p.addSlide();
      slide.background = { color: "FFFFFF" };
      slide.addText((tr("Topologia do ambiente — ") + (engagement.name || "")), {
        x: 0.4, y: 0.2, w: 12.5, h: 0.5, fontSize: 22, bold: true, color: "052E16" });
      slide.addText(
        ((stats.nodes) + tr(" ativo(s) · ") + (stats.edges) + tr(" conexão(ões)"))
        + (stats.orphans ? (" · " + (stats.orphans) + tr(" sem conexão")) : "")
        + tr("  —  cor = risco; tamanho = nº de achados. (Formas editáveis.)"),
        { x: 0.4, y: 0.72, w: 12.5, h: 0.3, fontSize: 11, color: "475569" });

      const S = p.ShapeType || PptxGenJS.ShapeType;
      // Mesmas formas da tela: cartões arredondados; IP losango.
      const shapeFor = (t) => ({ ip: S.diamond, service: S.roundRect,
        domain: S.roundRect, host: S.roundRect, subdomain: S.roundRect }[t] || S.roundRect);
      const hidden = (n) => n.style("display") === "none";

      const bb = cy.elements().boundingBox();
      const AX = 0.4, AY = 1.15, AW = 12.5, AH = 5.55;
      const scale = Math.min(AW / (bb.w || 1), AH / (bb.h || 1));
      const offX = AX + (AW - bb.w * scale) / 2;
      const offY = AY + (AH - bb.h * scale) / 2;
      const mx = (x) => offX + (x - bb.x1) * scale;
      const my = (y) => offY + (y - bb.y1) * scale;

      // Conectores (sob os nós) — pula arestas de nós ocultos pelo filtro.
      cy.edges().forEach((e) => {
        if (hidden(e.source()) || hidden(e.target())) return;
        const s = e.source().position(), t = e.target().position();
        const x1 = mx(s.x), y1 = my(s.y), x2 = mx(t.x), y2 = my(t.y);
        slide.addShape(S.line, {
          x: Math.min(x1, x2), y: Math.min(y1, y2),
          w: Math.max(0.01, Math.abs(x2 - x1)), h: Math.max(0.01, Math.abs(y2 - y1)),
          line: { color: "94A3B8", width: 1 },
          flipV: (x2 - x1) * (y2 - y1) < 0,
        });
      });
      // Nós: formas com RÓTULO DENTRO (centralizado, legível) e tamanho em
      // polegadas controlado — varia de forma modesta com o nº de achados (anel
      // = risco), sem estourar como caixas vazias gigantes.
      const vis = cy.nodes().filter((n) => !hidden(n));
      const ws = vis.map((n) => n.width());
      const wMin = ws.length ? Math.min(...ws) : 0;
      const wMax = ws.length ? Math.max(...ws) : 0;
      const bump = (n) => (wMax > wMin ? 0.3 * (n.width() - wMin) / (wMax - wMin) : 0);
      const boxFor = (d, n) => {
        const e = bump(n);
        if (d.type === "ip") return { w: 0.95 + e, h: 0.72 + e * 0.5 }; // losango menor
        if (d.type === "service") return { w: 1.05 + e, h: 0.34 };
        return { w: 1.32 + e, h: 0.42 };
      };
      vis.forEach((n) => {
        const d = n.data(); const pos = n.position();
        const orphan = n.hasClass("orphan");
        const prot = d.protection === 1;
        const isSvc = d.type === "service";
        const { w: bw, h: bh } = boxFor(d, n);
        const cx = mx(pos.x), cy2 = my(pos.y);
        const shp = prot ? S.roundRect : shapeFor(d.type);
        slide.addShape(shp, {
          x: cx - bw / 2, y: cy2 - bh / 2, w: bw, h: bh,
          fill: { color: prot ? "E7F7ED" : (orphan ? "FDF3D6" : (TINT_HEX[d.risk] || "ECEFF3")) },
          line: prot ? { color: "16A34A", width: 1.5 }
            : orphan ? { color: "D97706", width: 1.5, dashType: "dash" }
            : { color: RISK_HEX[d.risk] || "64748B", width: 1.5 },
        });
        slide.addText(String(d.label || ""), {
          x: cx - bw / 2, y: cy2 - bh / 2, w: bw, h: bh,
          align: "center", valign: "middle", wrap: true, fit: "shrink", margin: 2,
          fontSize: isSvc ? 8 : 9, bold: !isSvc, color: "0F172A" });
      });

      // Legenda (rodapé): mapeia cor -> nível de risco + proteção e sem conexão.
      const LEG = [
        [tr("Crítico"), TINT_HEX.critical, RISK_HEX.critical, false],
        [tr("Alto"), TINT_HEX.high, RISK_HEX.high, false],
        [tr("Médio"), TINT_HEX.medium, RISK_HEX.medium, false],
        [tr("Baixo"), TINT_HEX.low, RISK_HEX.low, false],
        [tr("Informativo"), TINT_HEX.info, RISK_HEX.info, false],
        [tr("Com proteção"), "E7F7ED", "16A34A", false],
        [tr("Sem conexão"), "FDF3D6", "D97706", true],
      ];
      const ly = 6.98;
      slide.addText(tr("Risco:"), {
        x: 0.4, y: ly - 0.02, w: 0.62, h: 0.26, fontSize: 10, bold: true, color: "334155" });
      let lx = 0.98;
      LEG.forEach(([lbl, fillc, linec, dash]) => {
        slide.addShape(S.rect, {
          x: lx, y: ly + 0.03, w: 0.17, h: 0.17, fill: { color: fillc },
          line: dash ? { color: linec, width: 1.25, dashType: "dash" } : { color: linec, width: 1.25 },
        });
        slide.addText(lbl, {
          x: lx + 0.22, y: ly - 0.02, w: 0.2 + lbl.length * 0.082, h: 0.26, fontSize: 10, color: "334155" });
        lx += 0.22 + 0.2 + lbl.length * 0.082 + 0.18;
      });
      await p.writeFile({ fileName: `topologia-${_slug}.pptx` });
    } catch (e) { setErr((tr("Falha ao gerar PPT: ") + (e.message))); }
    finally { setBusy(""); }
  }

  useEffect(() => {
    if (!data || !box.current) return;
    setTip(null); tipNode.current = null; setMenu(null); menuNode.current = null;
    const elements = [
      ...data.nodes.map((n) => ({
        data: { id: n.id, label: n.label, type: n.type, risk: n.risk,
          findings: n.findings, items: n.items || [], techs: n.techs || [],
          comment: n.comment || "",
          protection: n.protection ? 1 : 0, entry: n.entry ? 1 : 0 },
      })),
      ...data.edges.map((e, i) => ({ data: { id: `e${i}`, source: e.source, target: e.target } })),
    ];
    const cy = cytoscape({
      container: box.current,
      elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": (n) => TINT[n.data("risk")] || "#eceff3",
            "background-opacity": 1,
            "shape": (n) => TYPE_SHAPE[n.data("type")] || "ellipse",
            // Ícone do tipo ao centro; o ANEL (borda) carrega o risco.
            "background-image": (n) => typeIcon(n.data("type"), RISK_COLOR[n.data("risk")] || "#334155"),
            "background-fit": "none", "background-clip": "none",
            "background-width": "56%", "background-height": "56%",
            "label": "data(label)", "color": "#0f172a", "font-size": 9.5,
            "font-family": "'Lato', system-ui, -apple-system, sans-serif",
            "font-weight": 600, "text-valign": "bottom", "text-margin-y": 5,
            "text-background-color": "#ffffff", "text-background-opacity": 0.9,
            "text-background-padding": 2.5, "text-background-shape": "roundrectangle",
            "text-wrap": "wrap", "text-max-width": "130px",
            "min-zoomed-font-size": 7,
            "width": (n) => 34 + Math.min(26, (n.data("findings") || 0) * 4),
            "height": (n) => 34 + Math.min(26, (n.data("findings") || 0) * 4),
            "border-width": 3.2, "border-color": (n) => RISK_COLOR[n.data("risk")] || "#64748b",
            "overlay-color": (n) => RISK_COLOR[n.data("risk")] || "#64748b",
            "overlay-opacity": 0, "overlay-padding": 6,
            "transition-property": "width height border-color overlay-opacity",
            "transition-duration": "0.15s",
          },
        },
        {
          selector: 'node[type="service"]',
          style: {
            "width": 26, "height": 26, "font-size": 8, "border-width": 2.4,
            "background-width": "60%", "background-height": "60%", "text-max-width": "84px",
          },
        },
        {
          selector: "edge",
          style: {
            "width": 1.6, "line-color": "#cbd5e1", "curve-style": "bezier",
            "opacity": 0.8, "line-cap": "round",
            "target-arrow-color": "#cbd5e1", "target-arrow-shape": "none",
          },
        },
        // Aresta host→serviço: reta e clara (sem curva que vira "laço").
        {
          selector: "edge.leaf",
          style: { "curve-style": "straight", "line-color": "#dde3ea", "width": 1.2, "opacity": 0.9 },
        },
        // Camada de proteção (DNS/WAF/e-mail): verde (defesa = mérito).
        {
          selector: 'node[protection = 1]',
          style: {
            "background-color": "#e7f7ed", "shape": "round-rectangle",
            "border-color": "#16a34a", "border-width": 2.6,
            "background-image": (n) => typeIcon("protection", "#15803d"),
            "background-width": "58%", "background-height": "58%",
            "width": 30, "height": 30, "font-size": 9.5,
          },
        },
        // Ativo SEM conexão: destaque (borda tracejada âmbar), fundo claro.
        {
          selector: "node.orphan",
          style: {
            "border-width": 3, "border-color": "#d97706", "border-style": "dashed",
            "background-color": "#fdf3d6",
          },
        },
        // Nó de ENTRADA de cadeia de ataque (achado confirmado/exposto): anel vermelho.
        {
          selector: 'node[entry = 1]',
          style: { "border-width": 4, "border-color": "#dc2626", "border-style": "double" },
        },
        { selector: "node:selected", style: { "border-width": 4, "border-color": "#0a7d2b", "border-style": "solid" } },
        // Alvo TRAVADO (menu de contexto aberto): anel vermelho forte + halo.
        {
          selector: "node.locked",
          style: {
            "border-width": 5, "border-color": "#ef4444", "border-style": "solid",
            "overlay-color": "#ef4444", "overlay-opacity": 0.18, "overlay-padding": 10,
          },
        },
        { selector: "node.dim", style: { "opacity": 0.2 } },
        { selector: "edge.dim", style: { "opacity": 0.08 } },
      ],
      wheelSensitivity: 0.25,
    });
    // Após o layout (fcose pode ser assíncrono): organiza os nós sem conexão
    // numa COLUNA à direita (resultado igual sempre) e ajusta à tela.
    function afterLayout() {
      // Marca arestas folha (host→serviço) para estilo reto (sem curva/laço).
      cy.edges().forEach((e) => {
        if (e.source().data("type") === "service" || e.target().data("type") === "service")
          e.addClass("leaf");
      });
      let orphans = 0;
      const orphanNodes = cy.nodes().filter((n) => n.degree(false) === 0);
      const connected = cy.nodes().filter((n) => n.degree(false) > 0);
      orphanNodes.forEach((n) => { n.addClass("orphan"); orphans++; });
      if (orphanNodes.length && connected.length) {
        const bb = connected.boundingBox();
        const x = bb.x2 + 160;
        const gap = Math.max(90, bb.h / (orphanNodes.length + 1));
        const y0 = bb.y1 + (bb.h - gap * (orphanNodes.length - 1)) / 2;
        orphanNodes.forEach((n, i) => n.position({ x, y: y0 + gap * i }));
      }
      // Portas em ANEL justo ao redor do host; raio cresce com o nº de portas
      // para o rótulo não colidir. Arestas retas = leitura limpa.
      cy.nodes().forEach((h) => {
        const t = h.data("type");
        if (t === "service" || t === "protection") return;
        const svc = h.connectedEdges().connectedNodes()
          .filter((n) => n.data("type") === "service" && n.degree(false) === 1);
        if (!svc.length) return;
        const c = h.position();
        const n = svc.length;
        const R = Math.max(h.width() / 2 + 34, (n * 70) / (2 * Math.PI));
        const GAP = Math.PI / 3.2;                  // ~56° livres no topo p/ o rótulo
        const step = (2 * Math.PI - GAP) / n;
        svc.forEach((s, i) => {
          const a = -Math.PI / 2 + GAP / 2 + step * (i + 0.5);
          s.position({ x: c.x + R * Math.cos(a), y: c.y + R * Math.sin(a) });
        });
        // nome do host sobe para a brecha (não fica atrás do anel de portas)
        h.style("text-valign", "top");
        h.style("text-margin-y", -5);
      });
      cy.fit(undefined, 40);
      setStats({ nodes: cy.nodes().length, edges: cy.edges().length, orphans });
    }
    cy.one("layoutstop", afterLayout);
    // Fallback: roda o layout e, se já estiver parado, garante o pós-processo.
    const _lay = cy.layout({
      name: "fcose", quality: "proof", animate: false, randomize: true,
      packComponents: true, nodeDimensionsIncludeLabels: true, tile: true,
      nodeSeparation: 150,
      // Portas colam no host (aresta curta); estrutura (domínio↔IP) se espalha.
      idealEdgeLength: (e) => (e.source().data("type") === "service"
        || e.target().data("type") === "service") ? 48 : 135,
      nodeRepulsion: () => 9500,
      gravity: 0.22, gravityRangeCompound: 1.5, numIter: 2600, padding: 40,
    });
    _lay.run();

    cy.on("tap", "node", (ev) => {
      const node = ev.target;
      const d = node.data();
      // Realça o nó e a vizinhança; escurece o resto (leitura mais fácil).
      cy.elements().addClass("dim");
      node.removeClass("dim");
      node.neighborhood().removeClass("dim");
      node.connectedEdges().removeClass("dim");
      setSel({ id: d.id, type: d.type, risk: d.risk, findings: d.findings,
        items: d.items || [], techs: d.techs || [],
        comment: d.comment || "", protection: !!d.protection,
        orphan: node.hasClass("orphan") });
      // Balão no próprio desenho, junto ao nó.
      const rp = node.renderedPosition();
      tipNode.current = node;
      setTip({ x: rp.x, y: rp.y, text: nodeTipText(d), protection: !!d.protection,
        risk: d.risk || "info" });
    });
    cy.on("tap", (ev) => {
      if (ev.target === cy) {
        setSel(null); setTip(null); tipNode.current = null; setMenu(null);
        cy.elements().removeClass("dim").removeClass("locked");
      }
    });
    // CLIQUE DIREITO no nó → menu operacional de scan (alvo travado).
    cy.on("cxttap", "node", (ev) => {
      const node = ev.target;
      const d = node.data();
      const actions = buildActions(node, engagement);
      if (!actions.length) { setMenu(null); return; }
      cy.nodes().removeClass("locked");
      node.addClass("locked");                 // efeito de "alvo travado"
      menuNode.current = node;
      const rp = node.renderedPosition();
      setMenu({ x: rp.x, y: rp.y, title: d.label || d.id, sub: d.type, actions });
    });
    // Reposiciona o balão e o menu ao mover/dar zoom no grafo.
    cy.on("pan zoom", () => {
      const n = tipNode.current;
      if (n) { const rp = n.renderedPosition(); setTip((t) => (t ? { ...t, x: rp.x, y: rp.y } : t)); }
      const m = menuNode.current;
      if (m) { const rp = m.renderedPosition(); setMenu((mm) => (mm ? { ...mm, x: rp.x, y: rp.y } : mm)); }
    });
    cyRef.current = cy;
    return () => cy.destroy();
  }, [data]);

  // Filtro de severidade: oculta nós do risco escolhido (proteção sempre visível).
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.nodes().forEach((n) => {
        const vis = n.data("protection") || !hideSev.has(n.data("risk"));
        n.style("display", vis ? "element" : "none");
      });
    });
  }, [hideSev, data]);

  if (err) return <div className="err">{err}</div>;

  return (
    <div>
      <div className="head"><div>
        <h2>{tr("Topologia do ambiente")}</h2>
        <p className="muted">{tr("Nós coloridos por risco; tamanho = nº de achados. Clique para detalhes ·")}
          <b> {tr("clique direito para agir no alvo")}</b> {tr("(iniciar scan/exploração).")}</p>
      </div>
        <div className="row">
          <button className="btn" onClick={load}>{tr("Atualizar")}</button>
        </div>
      </div>

      <div ref={boxWrap} onContextMenu={(e) => e.preventDefault()}
        style={{ position: "relative", background: "var(--topo-bg)",
        border: "1px solid var(--line)", borderRadius: 10, overflow: "hidden",
        height: fs ? "100vh" : "66vh" }}>
        <div ref={box} style={{ width: "100%", height: "100%" }} />
        {/* Balão de comentário sobre o nó clicado (no próprio desenho). */}
        {tip && tip.text && (
          <div style={{ position: "absolute", left: tip.x, top: tip.y,
            transform: "translate(-50%, calc(-100% - 16px))", maxWidth: 250,
            background: tip.protection ? "#065f46" : "var(--overlay-bg)",
            color: tip.protection ? "#fff" : "var(--overlay-text)",
            fontSize: 11.5, lineHeight: 1.35, padding: "7px 10px", borderRadius: 8,
            boxShadow: "0 6px 18px rgba(0,0,0,.35)", pointerEvents: "none", zIndex: 30,
            border: `1px solid ${tip.protection ? "#10b981" : "var(--overlay-line)"}` }}>
            <span style={{ fontWeight: 700 }}>
              {tip.protection ? tr("🛡 Proteção") : `Risco ${(tip.risk || "info").toUpperCase()}`}
            </span>
            <div style={{ marginTop: 2, overflowWrap: "anywhere", wordBreak: "break-word" }}>{tip.text}</div>
            {/* seta apontando para o nó */}
            <span style={{ position: "absolute", left: "50%", top: "100%",
              transform: "translateX(-50%)", width: 0, height: 0,
              borderLeft: "7px solid transparent", borderRight: "7px solid transparent",
              borderTop: `7px solid ${tip.protection ? "#065f46" : "var(--overlay-bg)"}` }} />
          </div>
        )}
        {/* MENU DE CONTEXTO (clique direito no nó) — operacional, alvo travado. */}
        {menu && (
          <>
            <div onClick={() => { setMenu(null); menuNode.current = null;
              cyRef.current && cyRef.current.nodes().removeClass("locked"); }}
              style={{ position: "absolute", inset: 0, zIndex: 40 }} />
            <div style={{ position: "absolute", left: Math.min(menu.x + 12, (boxWrap.current?.clientWidth || 600) - 240),
              top: Math.max(8, Math.min(menu.y, (boxWrap.current?.clientHeight || 400) - 40)),
              width: 226, background: "var(--overlay-bg)", color: "var(--overlay-text)", zIndex: 41,
              border: "1px solid var(--overlay-line)", borderRadius: 10, overflow: "hidden",
              boxShadow: "0 10px 30px rgba(0,0,0,.5)", fontSize: 12.5 }}>
              <div style={{ padding: "8px 11px", borderBottom: "1px solid var(--overlay-line)",
                background: "var(--overlay-hover)" }}>
                <div style={{ fontSize: 10, letterSpacing: 1, color: "#ef4444", fontWeight: 700 }}>{tr("⌖ ALVO TRAVADO")}</div>
                <div style={{ fontWeight: 700, overflowWrap: "anywhere", color: "var(--overlay-text)" }}>{menu.title}</div>
                <div style={{ fontSize: 10, color: "var(--muted)" }}>{menu.sub}</div>
              </div>
              {menu.actions.map((a) => (
                <div key={a.key} onClick={() => runAction(a)}
                  title={a.locked ? tr("Requer autorização de exploração no engagement") : `Iniciar em ${a.host}${a.port ? ":" + a.port : ""}`}
                  style={{ display: "flex", alignItems: "center", gap: 9, padding: "7px 11px",
                    cursor: a.locked ? "not-allowed" : "pointer", opacity: a.locked ? 0.45 : 1,
                    borderLeft: a.gated ? "3px solid #7f1d1d" : "3px solid transparent" }}
                  onMouseEnter={(e) => { if (!a.locked) e.currentTarget.style.background = "var(--overlay-hover)"; }}
                  onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; }}>
                  <span style={{ width: 18, display: "inline-flex", justifyContent: "center" }}><Icon name={a.icon} size={15} /></span>
                  <span style={{ flex: 1 }}>{a.label}</span>
                  {a.locked && <span style={{ fontSize: 11 }}>🔒</span>}
                </div>
              ))}
            </div>
          </>
        )}
        {/* Feedback curto de ação disparada. */}
        {flash && (
          <div style={{ position: "absolute", left: "50%", bottom: 14, transform: "translateX(-50%)",
            zIndex: 42, background: flash.ok ? "#064e3b" : "#7f1d1d", color: "#fff",
            padding: "8px 14px", borderRadius: 8, fontSize: 12.5, maxWidth: "90%",
            boxShadow: "0 6px 18px rgba(0,0,0,.4)", border: `1px solid ${flash.ok ? "#10b981" : "#ef4444"}` }}>
            {flash.ok ? <Icon name="play" size={13} style={{ verticalAlign: "-2px" }} /> : <Icon name="warn" size={13} style={{ verticalAlign: "-2px" }} />} {flash.msg}
          </div>
        )}
        {/* Barra de ferramentas flutuante sobre o grafo (tela preta). */}
        <div className="topoTools">
          <button title={tr("Aproximar")} onClick={() => zoomBy(1.3)}>＋</button>
          <button title={tr("Afastar")} onClick={() => zoomBy(1 / 1.3)}>－</button>
          <button title={tr("Ajustar à tela")} onClick={() => cyRef.current && cyRef.current.fit(undefined, 30)}>⤢</button>
          <button title={fs ? tr("Sair da tela cheia") : tr("Tela cheia")} onClick={toggleFs}>{fs ? <Icon name="close" size={15} /> : <Icon name="expand" size={15} />}</button>
          <span className="sep" />
          <button title={tr("Realçar a cadeia de ataque (achados confirmados/expostos)")}
            onClick={toggleChain} style={chain ? { background: "#fee2e2", borderColor: "#dc2626" } : undefined}>
            <Icon name="zap" size={14} /> {tr("Cadeia")}</button>
          <span className="sep" />
          {/* Filtro por severidade: clique para ocultar/mostrar cada nível. */}
          {["critical", "high", "medium", "low", "info"].map((s) => (
            <button key={s} title={(hideSev.has(s) ? tr("Mostrar ") : tr("Ocultar ")) + s}
              onClick={() => toggleSev(s)}
              style={{ color: RISK_COLOR[s], fontWeight: 700, minWidth: 22,
                opacity: hideSev.has(s) ? 0.3 : 1,
                textDecoration: hideSev.has(s) ? "line-through" : "none" }}>
              {SEV_LETTER[s]}</button>
          ))}
          <span className="sep" />
          <button title={tr("Exportar imagem PNG")} onClick={exportPng}><Icon name="image" size={14} /> {tr("PNG")}</button>
          <button title={tr("Exportar PowerPoint editável (.pptx)")} onClick={exportPpt} disabled={busy === "ppt"}>
            {busy === "ppt" ? "…" : <><Icon name="chart" size={14} /> {tr("PPT")}</>}</button>
        </div>
        {/* Legenda sobre a tela preta (canto superior esquerdo; barra no topo-direito). */}
        {data && data.nodes.length > 0 && (
          <div className="topoLegend">
            <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}>
              {Object.entries(RISK_COLOR).map(([k, c]) => (
                <span key={k}><i style={{ background: c }} />{k}</span>
              ))}
              <span><i style={{ background: "#fbbf24", border: "2px dashed #d97706" }} />{tr("sem conexão")}</span>
              <span><i style={{ background: "#16a34a", border: "2px solid #166534" }} />{tr("proteção")}</span>
            </div>
            <div className="sh">{tr("◆ IP · ⬡ serviço · ▭ domínio · ○ host · ▷ proteção")}</div>
            <div className="st">
              {stats.nodes} {tr("ativo(s) ·")} {stats.edges} {tr("conexão(ões)")}
              {stats.orphans > 0 && <span style={{ color: "#f59e0b", fontWeight: 700 }}>{" "}· <Icon name="warn" size={12} style={{ verticalAlign: "-2px" }} /> {stats.orphans} {tr("sem conexão")}</span>}
              {" "}{tr("· clique num nó para isolar")}
            </div>
          </div>
        )}
      </div>
      {!data && <div className="muted" style={{ marginTop: 8 }}>{tr("Carregando…")}</div>}
      {data && data.nodes.length === 0 && <p className="muted" style={{ marginTop: 8 }}>
        {tr("Sem dados para o grafo. Rode varreduras (portas, subdomínios, web).")}</p>}

      {data && (data.attack_paths || []).length > 0 && (
        <div className="card" style={{ marginTop: 10 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center",
            cursor: "pointer" }} onClick={() => setChainsOpen((v) => !v)}>
            <h3 style={{ margin: 0 }}>
              <span style={{ display: "inline-block", width: 16 }}>{chainsOpen ? "▾" : "▸"}</span>
              <Icon name="zap" size={14} /> {tr("Cadeias de ataque (")}{data.attack_paths.length})
            </h3>
            <span className="muted" style={{ fontSize: 12 }}>
              {chainsOpen ? tr("caminhos provados (CONFIRMADO) ou alcançáveis (EXPOSTO)")
                : tr("clique para expandir")}</span>
          </div>
          {chainsOpen && (
            <table className="t" style={{ marginTop: 6 }}>
              <thead><tr><th>{tr("Exposição")}</th><th>{tr("Caminho (ativo → serviço → vulnerabilidade)")}</th><th>{tr("Impacto")}</th></tr></thead>
              <tbody>
                {data.attack_paths.map((p, i) => (
                  <tr key={i}>
                    <td><span className="pill" style={{ background: p.level_raw === "confirmado" ? "#7f1d1d" : "#b91c1c", fontSize: 10 }}>{p.level}</span></td>
                    <td style={{ fontSize: 12 }}>
                      <b>{p.asset}</b> <span className="muted">→</span> {p.service} <span className="muted">→</span> {p.finding}
                    </td>
                    <td style={{ fontSize: 11 }}>{(p.impact || []).join(" · ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {sel && (
        <div className="card" style={{ marginTop: 10 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <b style={{ fontSize: 15 }}>{sel.id}</b>
              <span className="muted" style={{ fontSize: 12 }}> · {sel.type}</span>
              {" "}<span className="pill" style={{ background: RISK_COLOR[sel.risk], fontSize: 10 }}>{(sel.risk || "info").toUpperCase()}</span>
              {sel.orphan && (
                <span className="pill" style={{ background: "#3b2f0a", color: "#fde68a", border: "1px dashed #f59e0b", fontSize: 10, marginLeft: 6 }}>{tr("⚠ SEM CONEXÃO")}</span>
              )}
              <span className="muted" style={{ fontSize: 12 }}> · {sel.findings || 0} {tr("achado(s)")}</span>
            </div>
            <button className="iconbtn" onClick={() => setSel(null)} aria-label={tr("Fechar")}><Icon name="close" size={18} /></button>
          </div>

          {sel.comment && (
            <p style={{ margin: "8px 0 0", fontSize: 12.5,
              padding: "6px 10px", borderRadius: 6,
              background: sel.protection ? "#ecfdf3" : "#f3f4f6",
              borderLeft: `3px solid ${sel.protection ? "#16a34a" : "var(--line)"}` }}>
              {sel.protection ? "🛡 " : "💬 "}{sel.comment}
            </p>
          )}

          {sel.techs?.length > 0 && (
            <div style={{ marginTop: 8 }}>
              <b style={{ fontSize: 12 }}>{tr("Tecnologias")}</b>
              <div className="row" style={{ gap: 4, flexWrap: "wrap", marginTop: 4 }}>
                {sel.techs.map((t, i) => (
                  <span key={i} className="pill" style={{ background: "#475569", fontSize: 10 }}>{t}</span>
                ))}
              </div>
            </div>
          )}

          <div style={{ marginTop: 10 }}>
            <b style={{ fontSize: 12 }}>{tr("Riscos / achados (")}{sel.items?.length || 0})</b>
            {(sel.items || []).length === 0 ? (
              <p className="muted" style={{ fontSize: 12, margin: "4px 0" }}>{tr("Sem achados neste item.")}</p>
            ) : (
              <table className="t" style={{ marginTop: 4 }}>
                <thead><tr><th>{tr("Sev")}</th><th>{tr("Exposição")}</th><th>{tr("Achado")}</th><th>{tr("CVSS")}</th><th>{tr("CVEs")}</th></tr></thead>
                <tbody>
                  {[...sel.items].sort((a, b) => {
                    const o = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
                    return (o[a.severity] ?? 5) - (o[b.severity] ?? 5);
                  }).map((it, i) => (
                    <tr key={i}>
                      <td><span className="pill" style={{ background: RISK_COLOR[it.severity] || "#475569", fontSize: 10 }}>{(it.severity || "info").toUpperCase()}</span></td>
                      <td style={{ fontSize: 10 }}>{it.exposure || "—"}</td>
                      <td style={{ fontSize: 12 }}>{it.title}
                        {it.comment && (
                          <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>💬 {it.comment}</div>
                        )}
                      </td>
                      <td>{it.cvss != null ? it.cvss.toFixed(1) : "—"}</td>
                      <td style={{ fontSize: 11 }}>
                        {(it.cve_ids || []).map((c, j) => (
                          <span key={c}>{j > 0 && ", "}
                            <a href={`https://nvd.nist.gov/vuln/detail/${c}`} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>{c}</a>
                          </span>
                        )) || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
