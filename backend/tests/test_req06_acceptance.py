"""REQ-06 — Aceite de risco vencido reabre sozinho.

No vencimento, o achado aceito volta a 'aberto', registra na auditoria e aparece
em destaque; o painel avisa 7 dias antes. Reusa a rotina única reopen_finding
(mesma do REQ-01). Falha antes (não havia reabertura por aceite nem o aviso dos
7 dias) e passa depois.
    cd backend && python3 -m pytest tests/test_req06_acceptance.py -q
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.findings_reopen import reopen_finding
from app.sla import acceptance_expired, acceptance_expiring_soon

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


class _FakeSession:
    def add(self, *_a, **_k):
        pass


def _fake_finding(**kw):
    base = dict(id="f1", status="accepted", fixed_at=None, reopened_at=None,
                reopen_count=0, data={}, target="10.0.0.1", title="Serviço exposto",
                accepted_until=NOW - timedelta(days=1))
    base.update(kw)
    return SimpleNamespace(**base)


# --- aviso 7 dias antes -----------------------------------------------------

def test_aviso_7_dias_antes():
    soon = NOW + timedelta(days=5)
    assert acceptance_expiring_soon(soon, "accepted", NOW) is True


def test_nao_avisa_se_falta_muito():
    longe = NOW + timedelta(days=20)
    assert acceptance_expiring_soon(longe, "accepted", NOW) is False


def test_nao_avisa_se_ja_venceu():
    # já vencido é "a revisar/reabrir", não "vencendo em breve"
    venceu = NOW - timedelta(days=1)
    assert acceptance_expiring_soon(venceu, "accepted", NOW) is False
    assert acceptance_expired(venceu, "accepted", NOW) is True


def test_aviso_so_para_aceite():
    soon = NOW + timedelta(days=3)
    assert acceptance_expiring_soon(soon, "open", NOW) is False


# --- reabertura no vencimento ----------------------------------------------

def test_aceite_vencido_reabre_e_registra():
    f = _fake_finding()
    assert acceptance_expired(f.accepted_until, f.status, NOW) is True
    prev = asyncio.run(reopen_finding(_FakeSession(), f, reason="aceite_vencido",
                                      when=NOW))
    assert prev == "accepted"
    assert f.status == "open"            # volta a aberto
    assert f.reopened_at == NOW          # prazo conta daqui
    assert f.reopen_count == 1
    hist = f.data["reopen_history"][-1]
    assert hist["from"] == "accepted"
    assert hist["reason"] == "aceite_vencido"
    # depois de reaberto não é mais "aceite vencido" (status mudou)
    assert acceptance_expired(f.accepted_until, f.status, NOW) is False
