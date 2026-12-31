"""REQ-46 — monitoramento de cliente com escopo acima do teto de hosts/varredura
auto-pausa (motivo visível, 1x) em vez de gerar scan falho a cada ciclo, e retoma
sozinho quando o escopo volta a caber.

    cd backend && python3 -m pytest tests/test_req46_monitor_cap.py -q
"""
from __future__ import annotations

from types import SimpleNamespace

from app.monitoring import (
    monitor_over_cap,
    monitor_over_cap_reason,
    monitor_scope_transition,
)
from app.targets import MAX_HOSTS, count_scope_hosts


def _eng(scope):
    return SimpleNamespace(scope=scope, monitor_collectors=["port_scan"])


# --- contagem barata do escopo ----------------------------------------------

def test_count_scope_hosts_nao_expande_range_gigante():
    # /8 ~ 16M hosts: a contagem NÃO pode expandir (seria inviável).
    assert count_scope_hosts(["10.0.0.0/8"]) > MAX_HOSTS
    assert count_scope_hosts(["192.168.1.0/24"]) == 254   # /24 usáveis
    assert count_scope_hosts(["1.2.3.4"]) == 1
    assert count_scope_hosts(["exemplo.com", "1.2.3.4"]) == 2


# --- decisão de teto ---------------------------------------------------------

def test_escopo_acima_do_teto():
    over, n = monitor_over_cap(_eng(["10.0.0.0/8"]))
    assert over is True and n > MAX_HOSTS


def test_escopo_dentro_do_teto():
    over, n = monitor_over_cap(_eng(["192.168.0.0/24", "10.1.1.1"]))
    assert over is False and n <= MAX_HOSTS


def test_escopo_vazio_nao_e_over():
    over, n = monitor_over_cap(_eng([]))
    assert over is False and n == 0


def test_texto_do_aviso_tem_n_e_teto():
    msg = monitor_over_cap_reason(70000)
    assert "70000" in msg and str(MAX_HOSTS) in msg
    assert "pausado" in msg.lower()


# --- transição pausa/retoma (audita 1x) -------------------------------------

def test_transicao_pausa_uma_vez_e_retoma():
    # ainda não pausado + acima do teto -> pausa
    assert monitor_scope_transition(scope_paused=False, over_cap=True) == "pause"
    # já pausado + continua acima -> nada (não repete o aviso/scan)
    assert monitor_scope_transition(scope_paused=True, over_cap=True) == "none"
    # já pausado + voltou a caber -> retoma sozinho
    assert monitor_scope_transition(scope_paused=True, over_cap=False) == "resume"
    # não pausado + dentro do teto -> nada
    assert monitor_scope_transition(scope_paused=False, over_cap=False) == "none"
