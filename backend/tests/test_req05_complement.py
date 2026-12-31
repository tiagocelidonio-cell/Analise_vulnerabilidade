"""REQ-05 complemento — alvos próprios, sem valor inicial e pausa na atualização.

Cobre as regras do worker/migração que faltavam (os 9 testes anteriores cobriam
API e filtro). Falha antes (não existia app/monitoring.py) e passa depois.
    cd backend && python3 -m pytest tests/test_req05_complement.py -q
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.monitoring import monitor_scan_plan, monitor_should_autopause


def _eng(**kw):
    base = dict(monitor_enabled=True, monitor_collectors=["port_scan"],
                scope=["10.0.0.1", "exemplo.cliente.com"])
    base.update(kw)
    return SimpleNamespace(**base)


# --- pausa na atualização (idempotente) -------------------------------------

def test_autopause_so_ligado_sem_conteudo():
    assert monitor_should_autopause(True, []) is True
    assert monitor_should_autopause(True, None) is True


def test_autopause_nao_pega_quem_configurou():
    # quem já tem conteúdo nunca casa -> repetir a migração não o pausa
    assert monitor_should_autopause(True, ["port_scan"]) is False


def test_autopause_nao_pega_desligado():
    # depois de pausado (enabled=False) não volta a casar
    assert monitor_should_autopause(False, []) is False
    assert monitor_should_autopause(False, ["port_scan"]) is False


# --- plano do re-scan: alvos e etapas PRÓPRIOS ------------------------------

def test_plano_usa_alvos_do_engagement_nao_do_ultimo_scan():
    plan = monitor_scan_plan(_eng())
    assert plan is not None
    assert plan["targets"] == ["10.0.0.1", "exemplo.cliente.com"]  # escopo próprio
    assert plan["collectors"] == ["port_scan"]
    assert plan["ports"] == []        # não copia portas do último scan
    assert plan["profile"] == "full"


def test_plano_none_sem_conteudo():
    assert monitor_scan_plan(_eng(monitor_collectors=[])) is None


def test_plano_none_sem_escopo():
    assert monitor_scan_plan(_eng(scope=[])) is None


def test_plano_sanitiza_conteudo_proibido():
    # defesa em profundidade: exploração/validação forçados no banco caem fora
    plan = monitor_scan_plan(_eng(
        monitor_collectors=["port_scan", "web_exploit", "validate_intrusive"]))
    assert plan is not None
    assert plan["collectors"] == ["port_scan"]


def test_plano_so_proibido_vira_none():
    assert monitor_scan_plan(_eng(monitor_collectors=["web_exploit"])) is None


# --- escopo: curinga e faixa passam pela MESMA validacao/expansao do manual ---

def test_curinga_e_faixa_entram_verbatim_e_ficam_no_escopo():
    from app.scope import validate_targets
    from app.targets import expand_targets
    scope = ["*.cliente.com", "10.0.0.0/24", "host.cliente.com"]
    plan = monitor_scan_plan(_eng(scope=scope))
    # os alvos entram verbatim -> passam pela MESMA validacao/expansao do manual
    assert plan["targets"] == scope
    # como targets == escopo, nada cai fora do escopo (monitoramento nunca
    # escaneia fora do autorizado)
    assert validate_targets(plan["targets"], scope) == []
    # a faixa expande igual ao manual (CIDR -> IPs); curinga/dominio ficam
    expanded = expand_targets(plan["targets"])
    assert "10.0.0.1" in expanded and "10.0.0.254" in expanded
    assert "*.cliente.com" in expanded and "host.cliente.com" in expanded


def test_faixa_gigante_barrada_igual_ao_manual():
    # faixa grande demais estoura o MESMO teto do scan manual (sem DoS)
    from app.targets import expand_targets
    plan = monitor_scan_plan(_eng(scope=["10.0.0.0/8"]))
    with pytest.raises(ValueError):
        expand_targets(plan["targets"])
