"""REQ-38 (DEF-12) — fonte KEV/EPSS indisponivel vira "nao consultado", nao
"nao explorado"; sem cache vazio permanente; recomputa quando a fonte volta.

    cd backend && python3 -m pytest tests/test_req38_kev_epss.py -q
"""
from __future__ import annotations

import asyncio

import httpx

from app.enrichment import sources


def _down():
    async def _raise():
        raise httpx.ConnectError("fonte fora do ar")
    return _raise


def _up(cves):
    async def _ok():
        return set(cves)
    return _ok


def setup_function(_):
    sources._reset_kev_cache_for_tests()


# --- KEV --------------------------------------------------------------------

def test_fonte_fora_do_ar_marca_nao_consultado():
    sources._download_kev = _down()
    snap = asyncio.run(sources.get_kev(session=None))
    assert snap.available is False      # NAO consultado (nao "nao explorado")
    assert snap.source_down is True
    assert snap.cves == set()


def test_falha_nao_envenena_cache_down_entao_up_sem_reiniciar():
    # 1) fonte cai -> nao consultado, cache NAO fica preso em vazio
    sources._download_kev = _down()
    s1 = asyncio.run(sources.get_kev(session=None))
    assert s1.available is False
    assert sources._kev_mem is None     # a falha NAO gravou set() vazio
    # 2) fonte volta, SEM reiniciar o worker -> re-tenta e acha
    sources._download_kev = _up({"CVE-2024-1111"})
    s2 = asyncio.run(sources.get_kev(session=None))
    assert s2.available is True
    assert "CVE-2024-1111" in s2.cves


def test_copia_offline_servida_quando_a_fonte_cai():
    # 1) sucesso guarda a copia em memoria
    sources._download_kev = _up({"CVE-2024-2222"})
    asyncio.run(sources.get_kev(session=None))
    # 2) fonte cai depois -> serve a ultima copia boa, marcada desatualizada
    sources._download_kev = _down()
    snap = asyncio.run(sources.refresh_kev(session=None))
    assert snap.available is True
    assert snap.stale is True
    assert "CVE-2024-2222" in snap.cves


# --- enrich_cves: sinais de disponibilidade ---------------------------------

def test_enrich_propaga_kev_nao_consultado():
    sources._download_kev = _down()
    enr = asyncio.run(sources.enrich_cves(["CVE-2024-3333"], session=None))
    assert enr["kev_available"] is False     # sinal "nao consultado"
    assert enr["any_kev"] is False           # aqui = "nao sei", nao "nao explorado"
    assert enr["kev_source_down"] is True


def test_enrich_kev_consultado_mesmo_sem_match():
    sources._download_kev = _up({"CVE-OUTRO"})
    enr = asyncio.run(sources.enrich_cves(["CVE-2024-4444"], session=None))
    assert enr["kev_available"] is True      # consultado de verdade
    assert enr["any_kev"] is False           # e este CVE realmente nao esta no KEV
    assert enr["kev_as_of"] is not None


def test_epss_result_vazio_e_consultado():
    scores, ok = asyncio.run(sources.fetch_epss_result([]))
    assert scores == {} and ok is True


# --- texto de explorabilidade do stub nao diz "nao explorado" ---------------

def test_stub_nao_diz_nao_explorado_quando_kev_fora_do_ar():
    from app.ai.agent import _stub_assessment
    fact = {"service": "http", "target": "h", "port": 80,
            "data": {"cve_ids": ["CVE-2024-5555"], "cvss": 7.5},
            "correlation": {"max_cvss": 7.5, "cve_ids": ["CVE-2024-5555"]}}
    enr = {"any_kev": False, "max_epss": 0.0, "kev_available": False,
           "epss_available": True}
    a = _stub_assessment(fact, enr)
    assert "nao consultado" in a.exploitability.lower()
