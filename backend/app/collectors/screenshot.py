"""Captura de tela (evidencia visual) de cada web host, estilo Pentest-Tools.

Usa o Chromium headless (instalado no Dockerfile) via subprocess matavel.
A imagem (PNG) vira uma evidencia 'screenshot' no achado, renderizada no painel.
Nao-intrusivo: apenas abre a pagina e fotografa.
"""
from __future__ import annotations

import asyncio
import base64
import os
import shutil
import tempfile

from app.collectors.base import CollectedFact
from app.collectors.proc import run_killable

_HTTPS_PORTS = {443, 8443}
_MAX = 30  # teto de capturas por scan (evita payload gigante)
# Portas web consideradas quando nenhuma é informada (cobre painéis em portas altas).
_DEFAULT_WEB_PORTS = [443, 80, 8443, 8080, 8000, 3000, 9000, 8081, 8888, 5000]


async def _port_open(host: str, port: int, timeout: float = 5.0) -> bool:
    """Porta aberta = há serviço. Mais confiável que HTTP (não falha por TLS/
    redirect/503), e o Chromium cuida do render de verdade."""
    try:
        fut = asyncio.open_connection(host, port)
        _, w = await asyncio.wait_for(fut, timeout=timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return True
    except Exception:  # noqa: BLE001
        return False


def _chromium() -> str | None:
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        p = shutil.which(name)
        if p:
            return p
    if os.path.exists("/opt/pw-browsers/chromium"):
        return "/opt/pw-browsers/chromium"
    return None


def _scheme(port: int) -> str:
    return "https" if port in _HTTPS_PORTS else "http"


class ScreenshotCollector:
    name = "screenshot"

    async def run(self, targets: list[str], ports: list[int] | None = None, **kwargs):
        chrome = _chromium()
        cancel_check = kwargs.get("cancel_check")
        on_tick = kwargs.get("on_tick")
        on_log = kwargs.get("on_log")

        def _lg(m, lvl="info"):
            if on_log:
                try:
                    on_log(m, lvl)
                except Exception:  # noqa: BLE001
                    pass

        if chrome is None:
            _lg("  Chromium não encontrado — captura de tela indisponível", "warn")
            return [CollectedFact(
                target=targets[0] if targets else "-", service="screenshot",
                title="Captura de tela indisponível (Chromium não instalado)",
                raw="Rebuild com o Dockerfile atualizado para habilitar screenshots.",
                data={"severity_hint": "info", "source": "screenshot_setup"})]

        plist = ports or _DEFAULT_WEB_PORTS
        hosts = [h.split("://")[-1].split("/")[0].split(":")[0] for h in targets]

        # 1) Descobre em PARALELO quais hosts tem web (porta aberta — robusto).
        sem = asyncio.Semaphore(50)

        async def first_alive(host: str) -> str | None:
            async with sem:
                for p in plist:
                    if await _port_open(host, p):
                        return f"{_scheme(p)}://{host}:{p}"
            return None

        _lg(f"  Chromium: {chrome}")
        alive = [u for u in await asyncio.gather(*(first_alive(h) for h in hosts)) if u]
        _lg(f"  {len(alive)} host(s) web respondendo (de {len(hosts)}) — capturando")

        # 2) Captura (sequencial, chromium e pesado) ate o teto.
        facts: list[CollectedFact] = []
        count = 0
        fails = 0
        for url in alive:
            if count >= _MAX:
                break
            host = url.split("://")[-1].split(":")[0]
            p = int(url.rsplit(":", 1)[-1])
            if cancel_check and await cancel_check():
                break
            if on_tick:
                try:
                    await on_tick(f"screenshot: {url}")
                except Exception:  # noqa: BLE001
                    pass
            fd, tmp = tempfile.mkstemp(suffix=".png")
            os.close(fd)
            args = [chrome, "--headless=new", "--no-sandbox", "--disable-gpu",
                    "--hide-scrollbars", "--disable-dev-shm-usage",
                    "--ignore-certificate-errors", "--no-first-run",
                    "--no-default-browser-check", "--disable-extensions",
                    "--virtual-time-budget=8000", "--window-size=1280,800",
                    f"--screenshot={tmp}", url]
            b64 = None
            err = None
            try:
                # Teto de 25s por captura: pagina ruim nunca pendura o scan.
                await run_killable(args, cancel_check=cancel_check, on_tick=on_tick,
                                   max_seconds=25, on_log=on_log)
                if os.path.exists(tmp) and os.path.getsize(tmp) > 0:
                    with open(tmp, "rb") as fh:
                        b64 = base64.b64encode(fh.read()).decode("ascii")
                else:
                    err = "Chromium não gerou a imagem (página pesada, timeout ou bloqueio)"
            except Exception as exc:  # noqa: BLE001
                err = f"{type(exc).__name__}: {exc}"
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            if not b64:
                fails += 1
                _lg(f"  ✕ captura falhou em {url}: {err}", "warn")
                continue
            count += 1
            _lg(f"  ✓ captura de {url}")
            facts.append(CollectedFact(
                target=host, port=p, service="screenshot",
                title=f"Captura de tela: {url}",
                raw=url,
                data={"severity_hint": "info", "source": "screenshot",
                      "screenshot_b64": b64, "url": url}))

        # Transparência: se havia hosts web mas nenhuma captura saiu, não fica
        # silencioso — emite um diagnóstico explicando.
        if alive and count == 0:
            facts.append(CollectedFact(
                target=alive[0].split("://")[-1].split(":")[0], service="diag",
                title="Cobertura — Captura de tela sem imagens",
                raw=(f"MOTOR    : Chromium headless ({chrome}).\n"
                     f"HOSTS WEB : {len(alive)} responderam; CAPTURAS: 0 "
                     f"({fails} falha(s)).\n"
                     "CAUSA PROVÁVEL: páginas demoram mais que 25s, bloqueiam "
                     "headless, ou exigem TLS/autenticação. Nenhum erro derruba "
                     "o scan — a etapa é apenas evidência visual."),
                data={"severity_hint": "info", "kind": "coverage",
                      "source": "screenshot_diag", "found": 0,
                      "note": f"{len(alive)} host(s) web, 0 captura(s), {fails} falha(s)."}))
        return facts
