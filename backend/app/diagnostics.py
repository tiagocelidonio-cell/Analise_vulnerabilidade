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
     "Sem nmap, usa o scanner TCP próprio (mais lento, sem -sV nem CVE por versão).",
     True),
    ("subfinder", "Enumeração de subdomínios (fonte principal)",
     ["subfinder", "-version"],
     "Sem subfinder, cai no coletor Python (crt.sh + wordlist) — bem menos abrangente.",
     True),
    ("nuclei", "Verificação de vulnerabilidades web (templates/CVE)",
     ["nuclei", "-version"],
     "Sem nuclei, não há verificação por templates; CVEs ainda saem do nmap (vulners).",
     True),
    ("amass", "Enumeração de subdomínios (2ª fonte, passiva)",
     ["amass", "-version"],
     "Opcional: sem amass, segue só com o subfinder.",
     False),
    ("searchsploit", "Exploits públicos por CVE (Exploit-DB)",
     ["searchsploit", "--version"],
     "Opcional: sem searchsploit, não enriquece com exploits do Exploit-DB.",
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
    item = {"key": "chromium", "label": "Captura de tela (Chromium headless)",
            "present": bool(path), "path": path,
            "impact": "Sem Chromium, a captura de tela não funciona (demais etapas seguem).",
            "essential": False}
    if path:
        ok, ver = await _run_version([path, "--version"])
        item["ok"] = ok
        item["version"] = ver
    else:
        item["ok"] = False
        item["version"] = "não encontrado"
    return item


def _check_pylib(mod: str, label: str, impact: str) -> dict:
    try:
        __import__(mod)
        return {"key": mod, "label": label, "present": True, "ok": True,
                "version": "importável", "impact": impact, "essential": False}
    except Exception as exc:  # noqa: BLE001
        return {"key": mod, "label": label, "present": False, "ok": False,
                "version": f"ausente: {type(exc).__name__}", "impact": impact,
                "essential": False}


async def tool_diagnostics() -> dict:
    """Testa todas as ferramentas e retorna {tools:[...], summary:{...}}."""
    items: list[dict] = []

    async def _one(key, label, cmd, impact, essential):
        path = shutil.which(cmd[0])
        d = {"key": key, "label": label, "present": bool(path), "path": path,
             "impact": impact, "essential": essential}
        if path:
            ok, ver = await _run_version(cmd)
            d["ok"] = ok
            d["version"] = ver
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
        "Sem asyncssh, o teste de credenciais pula SSH (web/FTP seguem)."))
    items.append(_check_pylib(
        "playwright", "Automação de navegador (Playwright)",
        "Opcional: a captura usa Chromium direto; Playwright é alternativa."))

    essential_fail = [i for i in items if i.get("essential") and not i.get("ok")]
    ok_count = sum(1 for i in items if i.get("ok"))
    return {
        "tools": items,
        "summary": {
            "total": len(items), "ok": ok_count, "falhas": len(items) - ok_count,
            "essenciais_com_falha": [i["key"] for i in essential_fail],
            "motor_pronto": not essential_fail,
        },
    }
