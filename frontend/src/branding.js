// Identidade visual EXPOZ — dois temas (claro/escuro). A marca é FIXA; o
// usuário só alterna o tema, e tudo que o app pinta sai das variáveis abaixo,
// então ao trocar nada "some" (superfícies, textos, tags, balões, grafo).
// O logo do RELATÓRIO é configurável à parte (Admin → Logo do relatório) e
// não afeta o app.
import { useEffect, useState } from "react";
import { api } from "./api.js";

export const APP_NAME = "EXPOZ";

// Assets de logo (em public/). A MARCA (alvo verde) serve nos dois temas e é
// usada compacta no topo. O LOCKUP completo (EXP⊕Z) acompanha o tema e é usado
// grande na tela de login.
const MARK = "/logo.svg";
const LOCKUP = {
  dark: "/logo-lockup.svg",        // wordmark claro p/ fundo escuro
  light: "/logo-lockup-light.svg", // wordmark escuro p/ fundo claro
};

// Conjunto COMPLETO de variáveis por tema. Contraste texto/fundo garantido
// nas duas identidades.
export const THEMES = {
  dark: {
    name: "Escuro",
    vars: {
      bg: "#15130F", panel: "#1E1B15", card: "#262219", line: "#3A3429",
      text: "#F1EADB", muted: "#A89E8B", accent: "#2FB873", accent2: "#D98A5A",
      "accent-ink": "#07210f",
      "overlay-bg": "#211D16", "overlay-text": "#F1EADB", "overlay-line": "#3A3429",
      "overlay-hover": "#2C271E",
      "glass-bg": "rgba(30,27,21,.92)", "glass-line": "#3A3429", "glass-hover": "rgba(255,255,255,.07)",
      "topo-bg": "#17140F",
    },
  },
  light: {
    name: "Claro",
    vars: {
      bg: "#F6F2EA", panel: "#FFFFFF", card: "#FFFFFF", line: "#E6DED1",
      text: "#1C1A15", muted: "#6B6355", accent: "#0E8E4E", accent2: "#C2703C",
      "accent-ink": "#FFFFFF",
      "overlay-bg": "#FFFFFF", "overlay-text": "#1C1A15", "overlay-line": "#E6DED1",
      "overlay-hover": "#F1ECE2",
      "glass-bg": "rgba(255,255,255,.93)", "glass-line": "#E6DED1", "glass-hover": "#F1ECE2",
      "topo-bg": "#FAF7F0",
    },
  },
};

const FONT = "'Plus Jakarta Sans', system-ui, -apple-system, sans-serif";
const HEADING_FONT = "'IBM Plex Mono', ui-monospace, 'Cascadia Code', monospace";

const STORE_KEY = "expoz.theme";
function initialTheme() {
  try {
    const s = localStorage.getItem(STORE_KEY);
    if (s === "light" || s === "dark") return s;
  } catch { /* */ }
  return "dark";
}

// Estado vivo da marca.
export const branding = {
  appName: APP_NAME,
  theme: initialTheme(),
  get logo() { return MARK; },                                 // marca compacta (topo)
  get lockup() { return LOCKUP[this.theme] || LOCKUP.dark; },  // lockup completo (login)
  timezone: "America/Sao_Paulo",
  font: FONT, headingFont: HEADING_FONT,
};

const _listeners = new Set();
export function onBrandingChange(cb) { _listeners.add(cb); return () => _listeners.delete(cb); }

function apply() {
  const r = document.documentElement;
  const t = THEMES[branding.theme] || THEMES.dark;
  for (const [k, v] of Object.entries(t.vars)) r.style.setProperty(`--${k}`, v);
  r.style.setProperty("--font", branding.font);
  r.style.setProperty("--heading-font", branding.headingFont);
  r.setAttribute("data-theme", branding.theme);
  document.title = branding.appName;
  _listeners.forEach((cb) => { try { cb(); } catch { /* */ } });
}

export function applyBranding() { apply(); }

export function getTheme() { return branding.theme; }
export function setTheme(name) {
  if (name !== "light" && name !== "dark") return;
  branding.theme = name;
  try { localStorage.setItem(STORE_KEY, name); } catch { /* */ }
  apply();
}
export function toggleTheme() { setTheme(branding.theme === "dark" ? "light" : "dark"); }

// Hook React: re-renderiza o componente quando a marca/tema muda.
export function useBranding() {
  const [, force] = useState(0);
  useEffect(() => onBrandingChange(() => force((n) => n + 1)), []);
  return branding;
}

// Mescla config pública do backend — hoje só o fuso horário influencia o app.
// Nome/logo/cores do app são FIXOS (marca EXPOZ).
export function applyConfig(cfg) {
  if (!cfg) return;
  if (cfg.timezone) branding.timezone = cfg.timezone;
  apply();
}

// Busca a config publica e aplica (chamado no boot).
export async function loadBranding() {
  apply(); // aplica o tema primeiro (evita flash)
  try { applyConfig(await api.getConfig()); } catch { /* usa defaults */ }
}

// ---- Datas com o fuso horario configurado ----
export function fmtDateTime(ts) {
  if (!ts) return "-";
  try {
    return new Date(ts).toLocaleString("pt-BR", { timeZone: branding.timezone });
  } catch { return new Date(ts).toLocaleString("pt-BR"); }
}
export function fmtDate(ts) {
  if (!ts) return "-";
  try {
    return new Date(ts).toLocaleDateString("pt-BR", { timeZone: branding.timezone });
  } catch { return new Date(ts).toLocaleDateString("pt-BR"); }
}
