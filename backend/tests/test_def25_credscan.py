"""DEF-25 — falso positivo no motor de credenciais.

A mudança de status 401->200 NÃO confirma "credencial válida" sozinha: num app
de enumeração/always-OK isso gerava [CONFIRMADO] falso. Agora exige prova de
sessão vinda do CABEÇALHO REAL ou de CAMPO JSON PARSEADO (Set-Cookie, token em
header, token/'success' em JSON, ou redirect para área autenticada; nunca texto
casado no corpo), ausente no baseline, e passa por um CONTROLE NEGATIVO (mesmo
usuário com senha aleatória) antes de confirmar.
    cd backend && python3 -m pytest tests/test_def25_credscan.py -q
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

from app.exploitation.credscan import _looks_success, _spray

CFG = {"conc": 4, "delay": 0}


# --- classificação pura -----------------------------------------------------

def test_mudanca_de_status_e_so_indicio():
    lvl, _ = _looks_success(200, "welcome", {}, 401, "unauthorized", {})
    assert lvl == "indicio"          # 401->200 sozinho NÃO confirma


def test_token_em_campo_json_parseado_confirma():
    lvl, _ = _looks_success(200, '{"token":"abc"}', {}, 401, "invalid", {})
    assert lvl == "confirmed"


def test_token_em_texto_solto_nao_confirma():
    # REQ-45 (PO): a palavra "token" solta no HTML não é prova — só JSON parseado.
    body = "<html><p>Recupere seu token de acesso aqui</p></html>"
    lvl, _ = _looks_success(200, body, {}, 401, "unauthorized", {})
    assert lvl == "indicio"          # muda status, mas sem prova -> só indício


def test_token_em_cabecalho_confirma():
    lvl, _ = _looks_success(200, "ok", {"x-auth-token": "zzz"}, 401, "no", {})
    assert lvl == "confirmed"


def test_set_cookie_no_header_confirma():
    lvl, _ = _looks_success(200, "ok", {"set-cookie": "sid=xyz"}, 401, "no", {})
    assert lvl == "confirmed"


def test_redirect_para_area_autenticada_confirma():
    lvl, _ = _looks_success(302, "", {"location": "/dashboard"}, 401, "no", {})
    assert lvl == "confirmed"


def test_redirect_de_volta_pro_login_nao_confirma():
    # 302 -> /login não é área autenticada; baseline 401 -> vira só indício.
    lvl, _ = _looks_success(302, "", {"location": "/login?erro=1"}, 401, "no", {})
    assert lvl == "indicio"


def test_cookie_ja_no_baseline_nao_confirma():
    lvl, _ = _looks_success(200, "ok", {"set-cookie": "sid=1"}, 200, "ok",
                            {"set-cookie": "sid=0"})
    assert lvl is None               # cookie também no baseline -> não é prova


def test_falha_explicita_e_none():
    lvl, _ = _looks_success(200, "senha incorreta", {}, 401, "x", {})
    assert lvl is None


# --- _spray com controle negativo (cenários do Testador) --------------------

class _FakeRaw:
    """Cliente falso: decide a resposta por (user, pwd) conforme o cenário."""
    def __init__(self, responder):
        self._responder = responder

    async def post(self, url, **kw):
        d = kw.get("data") or kw.get("json") or {}
        return self._responder(d.get("user"), d.get("pwd"))


def _mk(u, p):
    return {"data": {"user": u, "pwd": p}}


def _run_spray(raw, base):
    creds = [("admin", "admin"), ("root", "root")]
    return asyncio.run(_spray(raw, "http://x/login", creds, CFG, _mk,
                              base["status"], base["body"], None,
                              baseline_headers=base["headers"]))


def test_enumeracao_always_200_nao_confirma():
    # usuário conhecido -> 200 com QUALQUER senha (sem token/cookie); junk -> 401.
    def responder(u, p):
        if u in ("admin", "root"):
            return SimpleNamespace(status_code=200, text="welcome", headers={})
        return SimpleNamespace(status_code=401, text="unauthorized", headers={})
    raw = _FakeRaw(responder)
    base = {"status": 401, "body": "unauthorized", "headers": {}}
    tried, hit, enum = _run_spray(raw, base)
    assert hit is None               # controle negativo descarta o falso positivo
    assert enum is True              # REQ-45: sinaliza enumeração/always-200


def test_login_real_confirma_uma():
    # admin/admin -> 200 + Set-Cookie; qualquer outra senha -> 401 (login de verdade).
    def responder(u, p):
        if u == "admin" and p == "admin":
            return SimpleNamespace(status_code=200, text="ok",
                                   headers={"set-cookie": "sid=abc"})
        return SimpleNamespace(status_code=401, text="invalid", headers={})
    raw = _FakeRaw(responder)
    base = {"status": 401, "body": "invalid", "headers": {}}
    tried, hit, enum = _run_spray(raw, base)
    assert hit is not None
    user, pwd, why, level = hit
    assert (user, pwd, level) == ("admin", "admin", "confirmed")
    assert enum is False


def test_indicio_sobrevive_se_controle_falha():
    # admin/admin -> 200 (sem token/cookie); admin/<aleatória> -> 401. Diferença
    # real de comportamento, mas sem prova de sessão -> fica como INDÍCIO.
    def responder(u, p):
        if u == "admin" and p == "admin":
            return SimpleNamespace(status_code=200, text="welcome", headers={})
        return SimpleNamespace(status_code=401, text="invalid", headers={})
    raw = _FakeRaw(responder)
    base = {"status": 401, "body": "invalid", "headers": {}}
    tried, hit, enum = _run_spray(raw, base)
    assert hit is not None
    assert hit[3] == "indicio"       # não confirmado
    assert enum is False             # não é enumeração (controle negou a aleatória)


def test_emit_hit_enum_gera_observacao_unica():
    # Sem acerto, mas o controle negativo descartou -> UMA observação (REQ-45).
    from app.exploitation.credscan import _emit_hit
    out = []
    confirmed, result = _emit_hit(out, "h", "HTTP (form)", "formulário /login",
                                  None, True, lambda *a, **k: None, "login web")
    assert confirmed == 0
    assert len(out) == 1
    assert out[0].data["vuln"] == "auth_response_not_discriminating"
    assert out[0].data["validated"] is False
