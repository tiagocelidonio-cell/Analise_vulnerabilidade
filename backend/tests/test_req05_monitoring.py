"""REQ-05 — Monitoramento contínuo: configurável por cliente (conteúdo e
frequência), sem valor inicial, e NUNCA executa exploração, teste de senhas ou
validação (intrusiva ou não).

Falha antes da correção (não existia o conjunto proibido/sanitizador nem a
regra de ligar só com os dois escolhidos) e passa depois.

Roda sem Postgres/Redis: usa objetos falsos no lugar do engagement e da sessão.
    cd backend && python3 -m pytest tests/test_req05_monitoring.py -q
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.collectors import (
    MONITOR_ALLOWED_COLLECTORS,
    MONITOR_FORBIDDEN_COLLECTORS,
    sanitize_monitor_collectors,
)
from app.api.ctem import MonitorBody, set_monitor

# Tudo que o monitoramento jamais pode rodar.
_FORBIDDEN = ["web_exploit", "cred_attack", "api_exploit", "ai_app_scan",
              "mcp_probe", "validate", "validate_intrusive"]


def _fake_eng(**kw):
    # "Sem valor inicial" (REQ-05): a frequência nasce NULA (sem default 168).
    base = dict(monitor_enabled=False, monitor_interval_hours=None,
                monitor_collectors=[], monitor_last_run=None,
                monitor_autopaused=False)
    base.update(kw)
    return SimpleNamespace(**base)


class _FakeSession:
    def __init__(self):
        self.committed = False

    async def commit(self):
        self.committed = True


# ---------- conjunto proibido / sanitizador (funções puras) ----------

def test_forbidden_cobre_exploracao_senha_e_validacao():
    for c in _FORBIDDEN:
        assert c in MONITOR_FORBIDDEN_COLLECTORS, c
    # exploração e senha nunca estão entre os permitidos
    assert MONITOR_ALLOWED_COLLECTORS.isdisjoint(MONITOR_FORBIDDEN_COLLECTORS)
    # mas sobra conteúdo legítimo para escolher
    assert "port_scan" in MONITOR_ALLOWED_COLLECTORS
    assert MONITOR_ALLOWED_COLLECTORS


def test_sanitize_remove_todos_os_proibidos():
    entrada = ["port_scan", *_FORBIDDEN, "web_vuln"]
    out = sanitize_monitor_collectors(entrada)
    assert out == ["port_scan", "web_vuln"]
    assert not (set(out) & MONITOR_FORBIDDEN_COLLECTORS)


def test_sanitize_dedup_ordem_e_desconhecidos():
    out = sanitize_monitor_collectors(
        ["web_vuln", "port_scan", "web_vuln", "coletor_inexistente"])
    assert out == ["web_vuln", "port_scan"]


# ---------- regra do endpoint (REQ-05) ----------

def test_ligar_sem_conteudo_e_recusado():
    eng, sess = _fake_eng(), _FakeSession()
    with pytest.raises(HTTPException) as e:
        asyncio.run(set_monitor(MonitorBody(enabled=True, interval_hours=24,
                                            collectors=[]), eng, sess))
    assert e.value.status_code == 400
    assert eng.monitor_enabled is False
    assert sess.committed is False


def test_ligar_sem_frequencia_e_recusado():
    eng, sess = _fake_eng(), _FakeSession()
    with pytest.raises(HTTPException) as e:
        asyncio.run(set_monitor(MonitorBody(enabled=True, interval_hours=None,
                                            collectors=["port_scan"]), eng, sess))
    assert e.value.status_code == 400
    assert eng.monitor_enabled is False


def test_aviso_pausado_fica_ate_escolher_os_dois():
    # REQ-05: o aviso de "pausado na atualização" nao pode sumir ao escolher SO
    # o conteudo; fica ate escolher conteudo E frequencia (ou ligar).
    eng = _fake_eng(monitor_autopaused=True, monitor_prev_interval_hours=168)
    sess = _FakeSession()
    asyncio.run(set_monitor(MonitorBody(enabled=False, collectors=["port_scan"]),
                            eng, sess))
    assert eng.monitor_autopaused is True   # so conteudo: aviso continua
    asyncio.run(set_monitor(MonitorBody(enabled=False, interval_hours=24),
                            eng, sess))
    assert eng.monitor_autopaused is False  # os dois escolhidos: aviso sai


def test_ligar_com_conteudo_proibido_e_recusado():
    eng, sess = _fake_eng(), _FakeSession()
    with pytest.raises(HTTPException) as e:
        asyncio.run(set_monitor(
            MonitorBody(enabled=True, interval_hours=24,
                        collectors=["port_scan", "cred_attack"]), eng, sess))
    assert e.value.status_code == 400
    assert eng.monitor_enabled is False


def test_ligar_com_conteudo_e_frequencia_ok():
    eng, sess = _fake_eng(), _FakeSession()
    out = asyncio.run(set_monitor(
        MonitorBody(enabled=True, interval_hours=24,
                    collectors=["port_scan", "web_vuln"]), eng, sess))
    assert eng.monitor_enabled is True
    assert eng.monitor_interval_hours == 24
    assert eng.monitor_collectors == ["port_scan", "web_vuln"]
    assert out["enabled"] is True
    assert out["interval_hours"] == 24
    assert sess.committed is True


def test_configurar_conteudo_desligado_persiste():
    # escolher conteúdo e frequência ANTES de ligar (fluxo "sem valor inicial")
    eng, sess = _fake_eng(), _FakeSession()
    out = asyncio.run(set_monitor(
        MonitorBody(enabled=False, interval_hours=72,
                    collectors=["port_scan", "tech_detect"]), eng, sess))
    assert eng.monitor_enabled is False
    assert eng.monitor_collectors == ["port_scan", "tech_detect"]
    assert eng.monitor_interval_hours == 72
    assert out["collectors"] == ["port_scan", "tech_detect"]


def test_desligar_preserva_config():
    eng = _fake_eng(monitor_enabled=True, monitor_interval_hours=24,
                    monitor_collectors=["port_scan"])
    sess = _FakeSession()
    out = asyncio.run(set_monitor(MonitorBody(enabled=False), eng, sess))
    assert eng.monitor_enabled is False
    # a configuração escolhida continua guardada
    assert eng.monitor_collectors == ["port_scan"]
    assert out["collectors"] == ["port_scan"]
