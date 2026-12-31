"""REQ-36 — Severidade reflete o CVE (DEF-11).

Com ou sem chave de IA, um CVE casado por versão dá ao achado NO MÍNIMO a faixa
do CVSS (9 crítica, 7 alta, 4 média, abaixo baixa); KEV é sempre crítica; o texto
nunca diz "sem CVE" quando há CVE; achado antigo que sobe de severidade conta o
prazo a partir da mudança. Antes, _stub_assessment ignorava o CVSS.
    cd backend && python3 -m pytest tests/test_req36_severity.py -q
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.ai.agent import _stub_assessment
from app.severity import apply_cvss_floor, cvss_band, cvss_floor_severity
from app.sla import due_for


# --- faixa do CVSS e piso ---------------------------------------------------

def test_faixa_do_cvss():
    assert cvss_band(9.0) == "critical"
    assert cvss_band(8.8) == "high"
    assert cvss_band(7.0) == "high"
    assert cvss_band(4.0) == "medium"
    assert cvss_band(3.9) == "low"
    assert cvss_band(0.0) is None
    assert cvss_band(None) is None


def test_piso_kev_sempre_critico():
    assert cvss_floor_severity(5.0, in_kev=True) == "critical"
    assert cvss_floor_severity(None, in_kev=True) == "critical"
    assert cvss_floor_severity(5.0, in_kev=False) == "medium"


def test_piso_so_sobe_nunca_abaixa():
    assert apply_cvss_floor("info", 8.8, False) == ("high", True)
    assert apply_cvss_floor("critical", 8.8, False) == ("critical", False)
    assert apply_cvss_floor("low", None, False) == ("low", False)   # sem CVE, mantém
    assert apply_cvss_floor("medium", 2.0, True) == ("critical", True)  # KEV


# --- o stub (SEM IA) não ignora mais o CVSS ---------------------------------

def _fact(**data):
    base = {"service": "http", "target": "10.0.0.1", "port": 443,
            "title": "Serviço HTTP"}
    base["data"] = data
    return base


def test_stub_cvss_8_8_sem_ia_vira_alta():
    a = _stub_assessment(_fact(cve_ids=["CVE-2020-1"], cvss=8.8),
                         {"any_kev": False, "max_epss": 0.0})
    assert a.severity == "high"           # 8.8 -> alta, mesmo sem chave de IA
    assert a.model == "stub"


def test_stub_kev_vira_critico():
    a = _stub_assessment(_fact(cve_ids=["CVE-2020-2"], cvss=5.0),
                         {"any_kev": True, "max_epss": 0.0})
    assert a.severity == "critical"


def test_stub_nunca_diz_sem_cve_quando_ha_cve():
    a = _stub_assessment(_fact(cve_ids=["CVE-2020-3"], cvss=8.8),
                         {"any_kev": False, "max_epss": 0.0})
    assert "sem cve" not in a.exploitability.lower()


def test_stub_sem_cve_mantem_texto_de_superficie():
    a = _stub_assessment(_fact(), {"any_kev": False, "max_epss": 0.0})
    assert "sem cve" in a.exploitability.lower()


# --- prazo conta da subida de severidade (não nasce vencido) ----------------

def test_prazo_conta_da_subida_de_severidade():
    sev = SimpleNamespace(value="high")  # SLA high = 15 dias
    criado = datetime(2026, 1, 1, tzinfo=timezone.utc)
    subiu = datetime(2026, 6, 1, tzinfo=timezone.utc)
    f = SimpleNamespace(severity=sev, created_at=criado, reopened_at=None,
                        severity_raised_at=subiu)
    assert due_for(f, None) == subiu + timedelta(days=15)
