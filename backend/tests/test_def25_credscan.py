"""DEF-25 — falso positivo no motor de credenciais.

A mudança de status 401->200 NÃO confirma "credencial válida" sozinha: num app
de enumeração/always-OK isso gerava [CONFIRMADO] falso. Agora exige prova de
sessão (token no corpo ou Set-Cookie no header, ausente no baseline) e passa por
um CONTROLE NEGATIVO (mesmo usuário com senha aleatória) antes de confirmar.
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


def test_token_no_corpo_confirma():
    lvl, _ = _looks_success(200, '{"token":"abc"}', {}, 401, "invalid", {})
    assert lvl == "confirmed"


def test_set_cookie_no_header_confirma():
    lvl, _ = _looks_success(200, "ok", {"set-cookie": "sid=xyz"}, 401, "no", {})
    assert lvl == "confirmed"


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
    tried, hit = _run_spray(raw, base)
    assert hit is None               # controle negativo descarta o falso positivo


def test_login_real_confirma_uma():
    # admin/admin -> 200 + Set-Cookie; qualquer outra senha -> 401 (login de verdade).
    def responder(u, p):
        if u == "admin" and p == "admin":
            return SimpleNamespace(status_code=200, text="ok",
                                   headers={"set-cookie": "sid=abc"})
        return SimpleNamespace(status_code=401, text="invalid", headers={})
    raw = _FakeRaw(responder)
    base = {"status": 401, "body": "invalid", "headers": {}}
    tried, hit = _run_spray(raw, base)
    assert hit is not None
    user, pwd, why, level = hit
    assert (user, pwd, level) == ("admin", "admin", "confirmed")


def test_indicio_sobrevive_se_controle_falha():
    # admin/admin -> 200 (sem token/cookie); admin/<aleatória> -> 401. Diferença
    # real de comportamento, mas sem prova de sessão -> fica como INDÍCIO.
    def responder(u, p):
        if u == "admin" and p == "admin":
            return SimpleNamespace(status_code=200, text="welcome", headers={})
        return SimpleNamespace(status_code=401, text="invalid", headers={})
    raw = _FakeRaw(responder)
    base = {"status": 401, "body": "invalid", "headers": {}}
    tried, hit = _run_spray(raw, base)
    assert hit is not None
    assert hit[3] == "indicio"       # não confirmado
