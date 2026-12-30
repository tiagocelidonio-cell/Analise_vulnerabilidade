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
      bg: "#1F2226", panel: "#272B30", card: "#2C3136", line: "#3A4047",
      text: "#EEF1F4", muted: "#9AA3AE", accent: "#2DB877", accent2: "#F3A02C",
      // vermelho de alerta legível sobre fundo escuro (o #b91c1c fica apagado)
      danger: "#F2706E",
      "accent-ink": "#06210f", "gate-hint": "#eab308",
      "overlay-bg": "#2C3136", "overlay-text": "#EEF1F4", "overlay-line": "#3A4047",
      "overlay-hover": "#353B42",
      "glass-bg": "rgba(39,43,48,.93)", "glass-line": "#3A4047", "glass-hover": "rgba(255,255,255,.07)",
      "topo-bg": "#22262B",
    },
  },
  light: {
    name: "Claro",
    vars: {
      bg: "#F4F6F8", panel: "#FFFFFF", card: "#FFFFFF", line: "#E3E7EC",
      text: "#1F2733", muted: "#667085", accent: "#15A35B", accent2: "#F3A02C",
      danger: "#b91c1c",
      "accent-ink": "#FFFFFF", "gate-hint": "#92600a",
      "overlay-bg": "#FFFFFF", "overlay-text": "#1F2733", "overlay-line": "#E3E7EC",
      "overlay-hover": "#EEF1F5",
      "glass-bg": "rgba(255,255,255,.93)", "glass-line": "#E3E7EC", "glass-hover": "#EEF1F5",
      "topo-bg": "#FFFFFF",
    },
  },
};

const FONT = "'Lato', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";
const HEADING_FONT = "'Lato', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";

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
