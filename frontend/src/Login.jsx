import React, { useEffect, useState } from "react";
import { api } from "./api.js";
import { branding } from "./branding.js";
import { t, useLang } from "./i18n.js";
import LangSwitcher from "./LangSwitcher.jsx";

export default function Login({ onLogin }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [firstRun, setFirstRun] = useState(false);

  // Só mostra o aviso de credencial padrão no PRIMEIRO acesso do sistema.
  useEffect(() => {
    let on = true;
    api.getConfig().then((c) => { if (on) setFirstRun(!!c.first_run); })
      .catch(() => {});
    return () => { on = false; };
  }, []);

  async function submit(e) {
    e.preventDefault();
    setErr(""); setBusy(true);
    try {
      await api.login(email, password);
      const user = await api.me();
      onLogin(user);
    } catch (e) { setErr(e.message); }
    finally { setBusy(false); }
  }

  useLang();   // re-renderiza ao trocar o idioma
  const name = (branding.appName || "").trim();
  const showName = name.length > 1;

  return (
    <div className="loginWrap">
      <div className="loginLang"><LangSwitcher /></div>
      <form className="loginCard" onSubmit={submit}>
        <img src={branding.logo} alt={name || "logo"} className="loginLogo" />
        {showName && <div className="loginName">{name}</div>}
        <p className="muted" style={{ textAlign: "center", margin: "2px 0 14px" }}>
          {t("login.restricted")}
        </p>
        <input type="email" placeholder={t("login.email")} value={email} autoFocus
          onChange={(e) => setEmail(e.target.value)} required />
        <input type="password" placeholder={t("login.password")} value={password}
          onChange={(e) => setPassword(e.target.value)} required />
        {err && <div className="err">{err}</div>}
        <button className="btn primary block" type="submit" disabled={busy}>
          {busy ? t("login.entering") : t("login.enter")}
        </button>
        {firstRun && (
          <p className="muted" style={{ fontSize: 11, textAlign: "center", marginBottom: 0 }}>
            {t("login.firstrun")}
          </p>
        )}
      </form>
    </div>
  );
}
