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
from app.sla import (
    acceptance_expired,
    acceptance_expiring_soon,
    counts_as_acceptance_review,
)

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


def test_aviso_usa_timedelta_nao_dias_truncados():
    # 7,5 dias NÃO deve avisar (antes .days truncava para 7 e dava verdadeiro)
    assert acceptance_expiring_soon(NOW + timedelta(days=7, hours=12), "accepted", NOW) is False
    assert acceptance_expiring_soon(NOW + timedelta(days=6), "accepted", NOW) is True


# --- "a revisar" não some quando o job reabre (contagem compartilhada) ------

def test_conta_a_revisar_inclui_reaberto_por_aceite():
    # 1) aceite ainda vencido
    f1 = _fake_finding(status="accepted", accepted_until=NOW - timedelta(days=1), data={})
    assert counts_as_acceptance_review(f1, NOW) is True
    # 2) já reaberto pelo job (status open, última reabertura = aceite_vencido)
    f2 = SimpleNamespace(status="open", accepted_until=None,
                         data={"reopen_history": [{"reason": "aceite_vencido"}]})
    assert counts_as_acceptance_review(f2, NOW) is True
    # 3) reaberto por regressão NÃO conta como aceite a revisar
    f3 = SimpleNamespace(status="open", accepted_until=None,
                         data={"reopen_history": [{"reason": "regressao"}]})
    assert counts_as_acceptance_review(f3, NOW) is False
    # 4) aceite ainda vigente (futuro) não conta
    f4 = _fake_finding(status="accepted", accepted_until=NOW + timedelta(days=30), data={})
    assert counts_as_acceptance_review(f4, NOW) is False


def test_reabrir_limpa_aceite_e_guarda_anterior():
    # REQ-06 ajuste: reabrir limpa accepted_until (senão o job reabriria de novo
    # após re-aceite só de status) e guarda a data anterior no histórico.
    venc = NOW - timedelta(days=1)
    f = _fake_finding(status="accepted", accepted_until=venc, data={})
    asyncio.run(reopen_finding(_FakeSession(), f, reason="aceite_vencido", when=NOW))
    assert f.accepted_until is None
    assert f.data["reopen_history"][-1]["prev_accepted_until"] == venc.isoformat()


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
