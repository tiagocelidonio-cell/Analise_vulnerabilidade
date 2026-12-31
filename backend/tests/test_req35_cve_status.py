"""REQ-35 (DEF-10) — CVE por versao sem ZERO FALSO.

"Zero CVE" nunca pode mascarar "nao consegui consultar": base local vazia,
produto nao identificado, versao ausente ou consulta externa fora do ar viram
estado explicito "nao_consultado" (com motivo), nao info silencioso.

    cd backend && python3 -m pytest tests/test_req35_cve_status.py -q
"""
from __future__ import annotations

from app.enrichment.cve_match import parse_banner
from app.enrichment.local_cve import classify_cve_status, product_to_cpe


# --- classificacao de estado -------------------------------------------------

def test_base_vazia_e_nao_consultado_nao_limpo():
    # Produto+versao OK, mas a base local nao esta pronta (sem CPE) -> NAO
    # consultado, e NAO "consultado sem CVE".
    st, reason = classify_cve_status(
        has_cve=False, product="postgresql", version="9.6.0",
        base_ready=False, lookup_error=False)
    assert st == "nao_consultado"
    assert "base" in reason.lower()


def test_base_pronta_sem_cve_e_consultado_sem_cve():
    st, _ = classify_cve_status(
        has_cve=False, product="openssh", version="7.2",
        base_ready=True, lookup_error=False)
    assert st == "consultado_sem_cve"   # consultado de verdade, 0 CVE honesto


def test_cve_encontrado():
    st, reason = classify_cve_status(
        has_cve=True, product="apache tomcat", version="8.5.0",
        base_ready=True, lookup_error=False)
    assert st == "encontrado" and reason is None


def test_produto_nao_identificado_e_nao_consultado():
    st, reason = classify_cve_status(
        has_cve=False, product=None, version=None,
        base_ready=True, lookup_error=False)
    assert st == "nao_consultado"
    assert "identificado" in reason.lower()


def test_versao_nao_detectada():
    st, _ = classify_cve_status(
        has_cve=False, product="postgresql", version=None,
        base_ready=True, lookup_error=False)
    assert st == "versao_nao_identificada"


def test_consulta_externa_fora_do_ar_e_nao_consultado():
    st, reason = classify_cve_status(
        has_cve=False, product="nginx", version="1.18.0",
        base_ready=True, lookup_error=True)
    assert st == "nao_consultado"
    assert "externa" in reason.lower()


def test_exposicao_nao_aplicavel():
    st, reason = classify_cve_status(
        has_cve=False, product=None, version=None,
        base_ready=True, lookup_error=False, is_exposure=True)
    assert st == "nao_aplicavel" and reason is None


# --- banners do criterio reconhecidos (habilita fallback NVD) ----------------

def test_banner_postgres_tomcat_openssh_reconhecidos():
    assert parse_banner("PostgreSQL 9.6.0 on x86_64") == ("postgresql", "9.6.0")
    assert parse_banner("Apache-Tomcat/8.5.0")[0] == "apache tomcat"
    assert parse_banner("OpenSSH_7.2 Debian")[0] == "openssh"
    # e esses produtos mapeiam para CPE da base local
    assert product_to_cpe("postgresql") == "postgresql:postgresql"
    assert product_to_cpe("apache tomcat") == "apache:tomcat"
