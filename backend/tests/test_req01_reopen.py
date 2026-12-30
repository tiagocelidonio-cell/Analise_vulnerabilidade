"""REQ-01 — Regressão reabre o achado.

Achado CORRIGIDO visto de novo volta a 'aberto', limpa a data de correção, conta
a reabertura e entra na auditoria; o prazo conta da reabertura (reopened_at) e a
data original (created_at) fica no histórico. Falso-positivo, mitigado e aceite
vigente NÃO reabrem.

Falha antes (não existia a rotina nem a regra) e passa depois.
    cd backend && python3 -m pytest tests/test_req01_reopen.py -q
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace

from app.findings_reopen import reopen_finding, should_reopen_on_regression
from app.sla import due_for

WHEN = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


class _FakeSession:
    def add(self, *_a, **_k):
        pass


def _fake_finding(**kw):
    base = dict(id="f1", status="fixed",
                fixed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
                reopened_at=None, reopen_count=0, data={},
                target="10.0.0.1", title="Serviço exposto")
    base.update(kw)
    return SimpleNamespace(**base)


def test_so_corrigido_reabre_na_regressao():
    assert should_reopen_on_regression("fixed") is True
    for s in ("false_positive", "mitigated", "accepted", "open",
              "confirmed", "in_progress", None):
        assert should_reopen_on_regression(s) is False, s


def test_reabre_limpa_data_conta_e_registra_historico():
    f, sess = _fake_finding(), _FakeSession()
    prev = asyncio.run(reopen_finding(sess, f, reason="regressao", when=WHEN))
    assert prev == "fixed"
    assert f.status == "open"
    assert f.fixed_at is None              # limpa a data de correção
    assert f.reopened_at == WHEN           # prazo conta daqui
    assert f.reopen_count == 1             # conta a reabertura
    hist = f.data["reopen_history"]
    assert len(hist) == 1
    assert hist[0]["from"] == "fixed"
    assert hist[0]["reason"] == "regressao"
    assert hist[0]["at"] == WHEN.isoformat()


def test_created_at_original_preservado():
    # a data original NÃO é tocada (fica no histórico do achado)
    f = _fake_finding()
    f.created_at = datetime(2025, 5, 1, tzinfo=timezone.utc)
    asyncio.run(reopen_finding(_FakeSession(), f, reason="regressao", when=WHEN))
    assert f.created_at == datetime(2025, 5, 1, tzinfo=timezone.utc)


def test_due_for_conta_da_reabertura():
    # fonte única do prazo: overview e painel usam due_for -> nunca divergem.
    sev = SimpleNamespace(value="high")  # SLA high = 15 dias (padrão)
    criado = datetime(2026, 1, 1, tzinfo=timezone.utc)
    reaberto = datetime(2026, 6, 1, tzinfo=timezone.utc)
    f_novo = SimpleNamespace(severity=sev, created_at=criado, reopened_at=None)
    f_reab = SimpleNamespace(severity=sev, created_at=criado, reopened_at=reaberto)
    from datetime import timedelta
    assert due_for(f_novo, None) == criado + timedelta(days=15)
    assert due_for(f_reab, None) == reaberto + timedelta(days=15)  # conta da reabertura


def test_reabrir_de_novo_incrementa():
    f, sess = _fake_finding(), _FakeSession()
    asyncio.run(reopen_finding(sess, f, reason="regressao", when=WHEN))
    # some tempo depois, corrigido e reaberto outra vez
    f.status = "fixed"
    later = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    asyncio.run(reopen_finding(sess, f, reason="regressao", when=later))
    assert f.reopen_count == 2
    assert len(f.data["reopen_history"]) == 2
