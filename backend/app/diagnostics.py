"""Diagnóstico das FERRAMENTAS do motor.

Não basta saber se o worker está vivo — as ferramentas externas (nmap, subfinder,
nuclei, chromium…) precisam existir E executar. Este módulo testa cada uma de
verdade (presença + roda + versão) e diz o impacto quando falta, para o operador
ter certeza de que o scan vai produzir resultado.
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil

# Remove cor ANSI (SGR) e um prefixo de nível de log (INF/WARN/…) da saída de
# versão, para o painel mostrar a versão limpa.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_LOGPFX = re.compile(r"^(?:INF|INFO|WRN|WARN|DBG|DEBUG|ERR|ERROR)\s+", re.IGNORECASE)

# Cada ferramenta: (chave, rótulo funcional, comando de versão, impacto se faltar,
# essencial?). O comando é só para provar que o binário executa.
_TOOLS = [
    ("nmap", "Descoberta de portas e serviços / CVE por versão",
     ["nmap", "--version"],
     "Sem o motor dedicado, usa o scanner TCP próprio (mais lento, sem detecção "
     "de versão nem CVE por versão).",
     True),
    ("subfinder", "Enumeração de subdomínios (fonte principal)",
     ["subfinder", "-version"],
     "Sem a fonte principal, cai no coletor próprio (transparência de "
     "certificados + wordlist) — menos abrangente.",
     True),
    ("nuclei", "Verificação de vulnerabilidades web (templates)",
     ["nuclei", "-version"],
     "Sem o motor de templates, não há verificação por templates; CVEs ainda "
     "saem da detecção por versão.",
     True),
    ("amass", "Enumeração de subdomínios (2ª fonte, passiva)",
     ["amass", "-version"],
     "Opcional: sem a 2ª fonte, segue só com a fonte principal.",
     False),
    ("searchsploit", "Exploits públicos por CVE",
     ["searchsploit", "--version"],
     "Opcional: sem a base de exploits, não enriquece com exploits públicos.",
     False),
]


async def _run_version(cmd: list[str], timeout: float = 8.0) -> tuple[bool, str]:
    """Executa o comando de versão. Retorna (ok, primeira_linha|erro)."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    except (FileNotFoundError, OSError) as exc:
        return False, f"não executou: {type(exc).__name__}"
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
        return False, "tempo esgotado ao obter versão"
    text = (out or b"").decode("utf-8", "replace")
    # subfinder/nuclei colorem a saída com códigos ANSI (ex.: \x1b[34mINF\x1b[0m)
    # e prefixam um nível de log. Remove a cor e o prefixo para não virar "erro
    # de letras" no painel.
    text = _ANSI.sub("", text)
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    first = _LOGPFX.sub("", first).strip()
    # Muitos binários retornam 0; alguns (nuclei) escrevem no stderr já unido acima.
    return True, (first[:160] or "ok")


async def _check_chromium() -> dict:
    """Chromium (captura de tela) — pode estar no PATH ou no caminho do Playwright."""
    path = None
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        p = shutil.which(name)
        if p:
            path = p
            break
    if path is None and os.path.exists("/opt/pw-browsers/chromium"):
        path = "/opt/pw-browsers/chromium"
    item = {"key": "chromium", "label": "Captura de tela (navegador headless)",
            "present": bool(path),
            "impact": "Sem o navegador headless, a captura de tela não funciona "
                      "(demais etapas seguem).",
            "essential": False}
    if path:
        ok, _ver = await _run_version([path, "--version"])
        item["ok"] = ok
        item["version"] = "instalado" if ok else "falhou ao executar"
    else:
        item["ok"] = False
        item["version"] = "não encontrado"
    return item


def _check_pylib(mod: str, label: str, impact: str) -> dict:
    # Mantém a detecção real por import, mas expõe só status neutro (sem nome
    # de biblioteca nem tipo de erro) ao painel.
    try:
        __import__(mod)
        return {"key": mod, "label": label, "present": True, "ok": True,
                "version": "instalado", "impact": impact, "essential": False}
    except Exception:  # noqa: BLE001
        return {"key": mod, "label": label, "present": False, "ok": False,
                "version": "não instalado", "impact": impact, "essential": False}


async def tool_diagnostics() -> dict:
    """Testa todas as ferramentas e retorna {tools:[...], summary:{...}}."""
    items: list[dict] = []

    async def _one(key, label, cmd, impact, essential):
        # path/versão crus NÃO vão ao painel (revelariam o binário). Guarda só o
        # status neutro; a checagem real continua rodando o comando de versão.
        path = shutil.which(cmd[0])
        d = {"key": key, "label": label, "present": bool(path),
             "impact": impact, "essential": essential}
        if path:
            ok, _ver = await _run_version(cmd)
            d["ok"] = ok
            d["version"] = "instalado" if ok else "falhou ao executar"
        else:
            d["ok"] = False
            d["version"] = "não instalado"
        return d

    results = await asyncio.gather(
        *(_one(*t) for t in _TOOLS), _check_chromium())
    items.extend(results)
    # Bibliotecas Python usadas por coletores.
    items.append(_check_pylib(
        "asyncssh", "Ataque de credenciais via SSH",
        "Sem o suporte a SSH, o teste de credenciais pula SSH (web/FTP seguem)."))
    items.append(_check_pylib(
        "playwright", "Automação de navegador",
        "Opcional: a captura usa o navegador direto; este é um motor alternativo."))

    essential_fail = [i for i in items if i.get("essential") and not i.get("ok")]
    ok_count = sum(1 for i in items if i.get("ok"))
    return {
        "tools": items,
        "summary": {
            "total": len(items), "ok": ok_count, "falhas": len(items) - ok_count,
            "essenciais_com_falha": [i["label"] for i in essential_fail],
            "motor_pronto": not essential_fail,
        },
    }
