"""Teste FUNCIONAL por ferramenta.

Não basta o binário existir — cada motor precisa produzir o resultado esperado.
Aqui cada ferramenta roda de verdade contra um alvo local controlado, em
loopback, e reporta "operacional" ou "com problema", com o detalhe. Não toca
em nenhum alvo externo. Executado sob demanda pelo operador.
"""
from __future__ import annotations

import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class _Mock:
    def __init__(self, handler_cls):
        self.port = _free_port()
        self.srv = HTTPServer(("127.0.0.1", self.port), handler_cls)

    def __enter__(self):
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.srv.shutdown()


def _handler(get_fn, post_fn=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj, ctype="text/html"):
            body = (json.dumps(obj) if ctype == "application/json"
                    else obj).encode() if not isinstance(obj, bytes) else obj
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            get_fn(self)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(n) if n else b"{}"
            try:
                data = json.loads(raw or b"{}")
            except Exception:  # noqa: BLE001
                data = {}
            (post_fn or (lambda h, d: h._send(404, {})))(self, data)
    return H


def _ok(key, label, cond, detail=""):
    return {"key": key, "label": label,
            "status": "operacional" if cond else "com problema", "detail": detail}


def _na(key, label, detail):
    return {"key": key, "label": label, "status": "indisponível", "detail": detail}


# --------------------------------------------------------------- checagens ---
async def _check_web_content():
    from app.collectors.web_content import WebContentCollector

    def g(h):
        h._send(200, "<html>app shell</html>")  # catch-all: 200 para tudo
    with _Mock(_handler(g)) as m:
        facts = await WebContentCollector().run([f"127.0.0.1:{m.port}"], ports=[m.port])
    return _ok("web_content", "Reconhecimento de conteúdo web", len(facts) == 0,
               "catch-all de SPA suprimido corretamente"
               if len(facts) == 0 else f"{len(facts)} falso(s) positivo(s)")


async def _check_content_discovery():
    from app.exploitation.contentscan import content_discovery_scan

    def g(h):
        table = {
            "/": ("<html><a href='/admin'>a</a></html>", "text/html"),
            "/.env": ("SECRET=1", "text/plain"),
            "/admin": ("<form><input type=password name=p></form>", "text/html"),
            "/api/v1": ('{"ok":1}', "application/json"),
        }
        if h.path in table:
            b, ct = table[h.path]
            h._send(200, b, ct)
        else:
            h._send(404, "no", "text/plain")
    with _Mock(_handler(g)) as m:
        facts = await content_discovery_scan([f"127.0.0.1:{m.port}"])
    cats = {f.data.get("category") for f in facts if f.service == "content"}
    want = {"pagina_login", "endpoint_api", "arquivo_sensivel"}
    return _ok("content_discovery", "Mapeamento de conteúdo",
               want <= cats, f"categorias: {sorted(cats)}")


async def _check_api_exploit():
    from app.exploitation.apiscan import api_exploit_scan
    U = {1: {"id": 1, "email": "a@x.io"}, 2: {"id": 2, "email": "b@x.io"}}

    def g(h):
        if h.path == "/":
            return h._send(200, "<a href='/api/users/1'>u</a>")
        if h.path.startswith("/api/users/"):
            try:
                uid = int(h.path.rsplit("/", 1)[1])
            except Exception:  # noqa: BLE001
                return h._send(404, {}, "application/json")
            return h._send(200, U[uid], "application/json") if uid in U \
                else h._send(404, {}, "application/json")
        return h._send(404, {}, "application/json")
    with _Mock(_handler(g)) as m:
        facts = await api_exploit_scan([f"http://127.0.0.1:{m.port}"])
    hits = {f.data.get("vuln") for f in facts if f.service == "exploit"}
    return _ok("api_exploit", "Exploração de API",
               {"broken_auth", "idor"} <= hits, f"detectou: {sorted(hits)}")


async def _check_cred_attack():
    from app.exploitation.credscan import cred_attack_scan

    def p(h, d):
        if h.path == "/api/login":
            u = d.get("username") or d.get("email")
            if u == "super" and d.get("password") == "S3nh@":
                return h._send(200, {"authentication": {"token": "ok"}}, "application/json")
            return h._send(401, {"error": "invalid"}, "application/json")
        return h._send(404, {}, "application/json")

    def g(h):
        h._send(200, {"ok": 1}, "application/json") if h.path == "/" \
            else h._send(404, {}, "application/json")
    with _Mock(_handler(g, p)) as m:
        facts = await cred_attack_scan(
            [f"127.0.0.1:{m.port}"], ports=[m.port],
            params={"cred_mode": "balanceado", "cred_extra": "super:S3nh@",
                    "cred_builtin": False})
    hit = any(f.service == "exploit" for f in facts)
    return _ok("cred_attack", "Ataque de credenciais", hit,
               "credencial de teste encontrada" if hit else "não encontrou a credencial plantada")


async def _check_web_exploit():
    from app.exploitation.webscan import web_exploit_scan

    def g(h):
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(h.path).query)
        if h.path.startswith("/search"):
            v = (q.get("q") or [""])[0]
            return h._send(200, f"<html>resultado: {v}</html>")  # reflete -> XSS
        if h.path.startswith("/item"):
            idv = (q.get("id") or [""])[0]
            if "'" in idv:
                return h._send(500, "<html>SQL syntax error near</html>")  # erro SQL
            return h._send(200, "<html>ok</html>")
        return h._send(200, "<html><a href='/search?q=x'>s</a> <a href='/item?id=1'>i</a></html>")
    with _Mock(_handler(g)) as m:
        facts = await web_exploit_scan([f"http://127.0.0.1:{m.port}"], intrusive=True)
    vulns = {f.data.get("vuln") for f in facts if f.service == "exploit"}
    # Pelo menos um vetor confirmado prova que o motor funciona.
    ok = any(v and ("xss" in v or "sqli" in v or "sql" in v) for v in vulns)
    return _ok("web_exploit", "Exploração web", ok,
               f"confirmou: {sorted(v for v in vulns if v)}" if vulns
               else "nenhum vetor confirmado no alvo de teste")


async def _check_screenshot():
    from app.collectors.screenshot import ScreenshotCollector, _chromium
    if _chromium() is None:
        return _na("screenshot", "Captura de tela", "navegador headless não instalado")

    def g(h):
        h._send(200, "<html><body style='background:#0a7d2b'><h1>OK</h1></body></html>")
    shot = None
    with _Mock(_handler(g)) as m:
        for _ in range(2):
            facts = await ScreenshotCollector().run(["127.0.0.1"], ports=[m.port])
            shot = next((f for f in facts if f.service == "screenshot"
                         and (f.data or {}).get("screenshot_b64")), None)
            if shot:
                break
    return _ok("screenshot", "Captura de tela", shot is not None,
               "PNG gerado" if shot else "o navegador não gerou a imagem")


async def _check_port_scan():
    import shutil
    if not shutil.which("nmap"):
        return _na("port_scan", "Descoberta de portas", "motor de descoberta de portas não instalado")
    from app.collectors.nmap_scan import NmapCollector
    # Abre uma porta local para o nmap encontrar.
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        facts = await asyncio.wait_for(
            NmapCollector().run(["127.0.0.1"], ports=[port]), timeout=40)
    except Exception as e:  # noqa: BLE001
        srv.close()
        return _ok("port_scan", "Descoberta de portas", False, f"erro: {type(e).__name__}")
    srv.close()
    found = any(f.port == port for f in facts)
    return _ok("port_scan", "Descoberta de portas", found,
               f"porta de teste {port} detectada" if found else "não detectou a porta aberta de teste")


_CHECKS = [_check_port_scan, _check_web_content, _check_content_discovery,
           _check_api_exploit, _check_cred_attack, _check_web_exploit, _check_screenshot]


async def functional_diagnostics() -> dict:
    """Roda cada teste funcional e retorna {tools:[...], summary:{...}}."""
    results = []
    for chk in _CHECKS:
        try:
            results.append(await chk())
        except Exception as e:  # noqa: BLE001
            results.append({"key": chk.__name__, "label": chk.__name__,
                            "status": "com problema", "detail": f"exceção: {type(e).__name__}: {e}"})
    problemas = [r for r in results if r["status"] == "com problema"]
    return {
        "tools": results,
        "summary": {
            "total": len(results),
            "operacionais": sum(1 for r in results if r["status"] == "operacional"),
            "com_problema": [r["label"] for r in problemas],
            "tudo_ok": not problemas,
        },
    }
