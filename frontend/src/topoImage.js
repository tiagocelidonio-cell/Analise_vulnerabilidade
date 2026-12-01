// Captura uma imagem PNG da topologia a partir dos dados, SEM depender da tela
// (renderiza um cytoscape off-screen). Usado para embutir o desenho no relatório.
import cytoscape from "cytoscape";
import fcose from "cytoscape-fcose";

try { cytoscape.use(fcose); } catch { /* já registrado */ }

const RISK_COLOR = {
  critical: "#7f1d1d", high: "#b91c1c", medium: "#c2410c", low: "#a16207", info: "#64748b",
};
const TYPE_SHAPE = {
  domain: "round-rectangle", subdomain: "ellipse", host: "ellipse",
  ip: "diamond", service: "hexagon", protection: "tag",
};

export async function captureTopologyPng(data) {
  if (!data || !Array.isArray(data.nodes) || data.nodes.length === 0) return null;
  const div = document.createElement("div");
  div.style.cssText = "position:fixed;left:-99999px;top:0;width:1600px;height:1000px;";
  document.body.appendChild(div);
  try {
    const elements = [
      ...data.nodes.map((n) => ({
        data: { id: n.id, label: n.label, type: n.type, risk: n.risk,
          findings: n.findings, protection: n.protection ? 1 : 0 },
      })),
      ...data.edges.map((e, i) => ({ data: { id: `e${i}`, source: e.source, target: e.target } })),
    ];
    const cy = cytoscape({
      container: div,
      elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": (n) => RISK_COLOR[n.data("risk")] || "#64748b",
            "shape": (n) => TYPE_SHAPE[n.data("type")] || "ellipse",
            "label": "data(label)", "color": "#111827", "font-size": 11,
            "font-weight": 600, "text-valign": "bottom", "text-margin-y": 3,
            "text-background-color": "#ffffff", "text-background-opacity": 0.85,
            "text-background-padding": 2, "text-background-shape": "roundrectangle",
            "width": (n) => 16 + Math.min(26, (n.data("findings") || 0) * 3),
            "height": (n) => 16 + Math.min(26, (n.data("findings") || 0) * 3),
            "border-width": 1.5, "border-color": "#ffffff",
          },
        },
        { selector: "edge", style: { "width": 1.2, "line-color": "#94a3b8", "curve-style": "bezier", "opacity": 0.7 } },
        {
          selector: 'node[protection = 1]',
          style: {
            "background-color": "#16a34a", "shape": "tag",
            "border-color": "#166534", "border-width": 2, "width": 22, "height": 16,
          },
        },
        {
          selector: "node.orphan",
          style: {
            "border-width": 3, "border-color": "#d97706", "border-style": "dashed",
            "background-color": "#fbbf24",
          },
        },
      ],
    });
    // Espera o layout fcose terminar (pode ser assíncrono) antes de capturar.
    await new Promise((resolve) => {
      let done = false;
      const fin = () => { if (!done) { done = true; resolve(); } };
      cy.one("layoutstop", fin);
      cy.layout({
        name: "fcose", quality: "proof", animate: false, randomize: true,
        packComponents: true, nodeDimensionsIncludeLabels: true,
        nodeSeparation: 130, idealEdgeLength: () => 95, nodeRepulsion: () => 9000,
        gravity: 0.2, gravityRangeCompound: 1.5, numIter: 2500, padding: 30,
      }).run();
      setTimeout(fin, 4000);  // fallback
    });
    const orphanNodes = cy.nodes().filter((n) => n.degree(false) === 0);
    const connected = cy.nodes().filter((n) => n.degree(false) > 0);
    orphanNodes.forEach((n) => n.addClass("orphan"));
    if (orphanNodes.length && connected.length) {
      const bb = connected.boundingBox();
      const x = bb.x2 + 160;
      const gap = Math.max(90, bb.h / (orphanNodes.length + 1));
      const y0 = bb.y1 + (bb.h - gap * (orphanNodes.length - 1)) / 2;
      orphanNodes.forEach((n, i) => n.position({ x, y: y0 + gap * i }));
    }
    cy.fit(undefined, 40);
    const png = cy.png({ full: true, scale: 2, bg: "#ffffff" });
    cy.destroy();
    return png;
  } catch {
    return null;
  } finally {
    div.remove();
  }
}
