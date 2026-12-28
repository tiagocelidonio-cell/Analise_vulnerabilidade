// i18n leve (sem dependência): estado global de idioma + t() + dicionários.
// Mesmo padrão de store/subscribe do branding.js. Idioma persiste no navegador.
import { useEffect, useState } from "react";
import EN from "./locales/en.json";

const LS_KEY = "lang_v1";

function detect() {
  try { const v = localStorage.getItem(LS_KEY); if (v === "pt" || v === "en") return v; }
  catch { /* */ }
  return "pt";
}

export let lang = detect();

export const LANGS = [
  { code: "pt", label: "Português", kind: "flag-br" },
  { code: "en", label: "English", kind: "globe" },
];

const _listeners = new Set();
export function onLangChange(cb) { _listeners.add(cb); return () => _listeners.delete(cb); }

export function setLang(l) {
  if (l !== "pt" && l !== "en") return;
  if (l === lang) return;
  lang = l;
  try { localStorage.setItem(LS_KEY, l); } catch { /* */ }
  try { document.documentElement.lang = l === "pt" ? "pt-BR" : "en"; } catch { /* */ }
  _listeners.forEach((cb) => { try { cb(); } catch { /* */ } });
  // Recarrega para reavaliar rótulos definidos no topo dos módulos (mapas de
  // severidade/status/etc.), que só rodam tr() uma vez no import. Garante que a
  // troca pegue o app inteiro, sem congelar nenhum texto no idioma anterior.
  try { window.location.reload(); } catch { /* */ }
}

// Hook: assina as mudanças de idioma para re-renderizar o componente.
export function useLang() {
  const [, force] = useState(0);
  useEffect(() => onLangChange(() => force((x) => x + 1)), []);
  return lang;
}

// tr("Texto em português") — tradução por TEXTO-FONTE (o próprio pt é a chave).
// Em inglês, usa o dicionário locales/en.json; sem entrada, cai no português.
// Em português, devolve o texto como está. Nunca quebra a tela.
export function tr(s) {
  if (lang === "en") { const v = EN[s]; return v !== undefined ? v : s; }
  return s;
}

// t("chave", {var: valor}) — cai no português se faltar tradução, e na própria
// chave se faltar nos dois (nunca quebra a tela).
export function t(key, vars) {
  const d = DICT[lang] || DICT.pt;
  let s = d[key] !== undefined ? d[key] : (DICT.pt[key] !== undefined ? DICT.pt[key] : key);
  if (vars) for (const k in vars) s = s.split(`{${k}}`).join(vars[k]);
  return s;
}

// ---------------------------------------------------------------------------
// Dicionários. A tradução é INCREMENTAL: cada tela passa a usar t() aos poucos.
// Chaves por área, prefixadas (login., nav., ...). Português é a base.
// ---------------------------------------------------------------------------
const DICT = {
  pt: {
    "lang.label": "Idioma",
    "nav.navigation": "Navegação",
    "nav.overview": "Visão geral",
    "nav.cycle": "Ciclo",
    "nav.admin": "Administração",
    "nav.help": "Ajuda",

    "login.restricted": "Acesso restrito — faça login",
    "login.email": "E-mail",
    "login.password": "Senha",
    "login.enter": "Entrar",
    "login.entering": "Entrando…",
    "login.firstrun": "Padrão inicial: admin@vulnscope.local / changeme — altere após o 1º acesso.",
  },
  en: {
    "lang.label": "Language",
    "nav.navigation": "Navigation",
    "nav.overview": "Overview",
    "nav.cycle": "Cycle",
    "nav.admin": "Administration",
    "nav.help": "Help",

    "login.restricted": "Restricted access — sign in",
    "login.email": "Email",
    "login.password": "Password",
    "login.enter": "Sign in",
    "login.entering": "Signing in…",
    "login.firstrun": "Default: admin@vulnscope.local / changeme — change after first sign-in.",
  },
};
