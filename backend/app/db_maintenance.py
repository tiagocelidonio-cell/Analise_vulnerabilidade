"""Manutenção do banco: detecta e corrige inconsistências.

Uso (dentro do container do backend):
    python -m app.db_maintenance                 # só relatório (não altera nada)
    python -m app.db_maintenance --fix           # aplica correções SEGURAS
    python -m app.db_maintenance --destructive   # seguras + remove órfãos
    python -m app.db_maintenance --stale-min 45  # limiar de inatividade (min)

Classificação das correções:
  - SEGURA: não apaga dado de ninguém (reseta scan travado, desliga referência
    quebrada, recalcula contador).
  - DESTRUTIVA: remove linhas órfãs (pai inexistente). Só roda com --destructive.

Saída em linhas com tag ([OK]/[WARN]/[FIX]/[ERR]/[INFO]) para o script de
manutenção colorir. Sai 0 se nada pendente; 1 se sobra inconsistência.
"""
from __future__ import annotations

import argparse
import asyncio

from sqlalchemy import text

from app.db import SessionLocal, engine, init_db

# Estados "ativos": um scan parado nesses estados, sem batimento recente, está
# travado (worker morreu/reiniciou). Os demais são terminais.
_ACTIVE = ("queued", "running", "paused")

# Cada checagem: (chave, rótulo, SQL de contagem, classe, SQL de correção).
# :m = limiar de minutos. A correção pode ser None (só relatório).
_STALE_WHERE = (
    "status IN ('queued','running','paused') "
    "AND (heartbeat < now() - make_interval(mins => :m) "
    "     OR (heartbeat IS NULL AND created_at < now() - make_interval(mins => :m)))"
)

_CHECKS = [
    {
        "key": "stuck",
        "label": "Scans travados (worker inativo)",
        "klass": "safe",
        "count": f"SELECT count(*) FROM scan_jobs WHERE {_STALE_WHERE}",
        "fix": (
            "UPDATE scan_jobs SET status='failed', finished_at=now(), "
            "pause_requested=false, cancel_requested=false, "
            "error = COALESCE(NULLIF(error,''),'') || ' [manutenção: resetado, worker inativo]' "
            f"WHERE {_STALE_WHERE}"
        ),
        "fix_label": "Scans travados resetados para 'failed'",
    },
    {
        "key": "dangling_scan",
        "label": "Achados com scan inexistente",
        "klass": "safe",
        "count": (
            "SELECT count(*) FROM findings f WHERE f.scan_id IS NOT NULL "
            "AND NOT EXISTS (SELECT 1 FROM scan_jobs s WHERE s.id = f.scan_id)"
        ),
        "fix": (
            "UPDATE findings SET scan_id = NULL WHERE scan_id IS NOT NULL "
            "AND NOT EXISTS (SELECT 1 FROM scan_jobs s WHERE s.id = findings.scan_id)"
        ),
        "fix_label": "Referência de scan quebrada desligada",
    },
    {
        "key": "count_drift",
        "label": "Divergência em findings_count",
        "klass": "safe",
        "count": (
            "SELECT count(*) FROM scan_jobs s WHERE s.findings_count <> "
            "(SELECT count(*) FROM findings f WHERE f.scan_id = s.id)"
        ),
        "fix": (
            "UPDATE scan_jobs s SET findings_count = "
            "(SELECT count(*) FROM findings f WHERE f.scan_id = s.id) "
            "WHERE s.findings_count <> (SELECT count(*) FROM findings f WHERE f.scan_id = s.id)"
        ),
        "fix_label": "findings_count recalculado",
    },
    {
        "key": "orphan_findings",
        "label": "Achados órfãos (engagement inexistente)",
        "klass": "destructive",
        "count": (
            "SELECT count(*) FROM findings f "
            "WHERE NOT EXISTS (SELECT 1 FROM engagements e WHERE e.id = f.engagement_id)"
        ),
        "fix": (
            "DELETE FROM findings WHERE NOT EXISTS "
            "(SELECT 1 FROM engagements e WHERE e.id = findings.engagement_id)"
        ),
        "fix_label": "Achados órfãos removidos",
    },
    {
        "key": "orphan_evidences",
        "label": "Evidências órfãs (achado inexistente)",
        "klass": "destructive",
        "count": (
            "SELECT count(*) FROM evidences ev "
            "WHERE NOT EXISTS (SELECT 1 FROM findings f WHERE f.id = ev.finding_id)"
        ),
        "fix": (
            "DELETE FROM evidences WHERE NOT EXISTS "
            "(SELECT 1 FROM findings f WHERE f.id = evidences.finding_id)"
        ),
        "fix_label": "Evidências órfãs removidas",
    },
    {
        "key": "orphan_scans",
        "label": "Scans órfãos (engagement inexistente)",
        "klass": "destructive",
        "count": (
            "SELECT count(*) FROM scan_jobs s "
            "WHERE NOT EXISTS (SELECT 1 FROM engagements e WHERE e.id = s.engagement_id)"
        ),
        "fix": (
            "DELETE FROM scan_jobs WHERE NOT EXISTS "
            "(SELECT 1 FROM engagements e WHERE e.id = scan_jobs.engagement_id)"
        ),
        "fix_label": "Scans órfãos removidos",
    },
]


def _say(tag: str, msg: str) -> None:
    print(f"[{tag}] {msg}", flush=True)


async def _scalar(conn, sql: str, **params) -> int:
    res = await conn.execute(text(sql), params)
    return int(res.scalar() or 0)


async def run(do_fix: bool, do_destructive: bool, stale_min: int) -> int:
    # 1) Schema: migrações idempotentes (cria tabelas/colunas que faltarem).
    try:
        await init_db()
        _say("OK", "Schema: migrações idempotentes aplicadas.")
    except Exception as exc:  # noqa: BLE001
        _say("ERR", f"Schema: falha ao aplicar migrações — {type(exc).__name__}: {exc}")
        return 2

    _say("INFO", f"Limiar de inatividade para 'travado': {stale_min} min.")

    pending = 0  # inconsistências que sobram ao final
    async with SessionLocal() as session:
        conn = await session.connection()
        for c in _CHECKS:
            try:
                n = await _scalar(conn, c["count"], m=stale_min)
            except Exception as exc:  # noqa: BLE001
                _say("ERR", f"{c['label']}: não foi possível checar — {type(exc).__name__}.")
                continue

            if n == 0:
                _say("OK", f"{c['label']}: 0.")
                continue

            is_destr = c["klass"] == "destructive"
            will_fix = do_fix and (do_destructive or not is_destr)

            if will_fix and c.get("fix"):
                try:
                    res = await conn.execute(text(c["fix"]), {"m": stale_min})
                    await session.commit()
                    _say("FIX", f"{c['fix_label']}: {res.rowcount if res.rowcount is not None else n}.")
                except Exception as exc:  # noqa: BLE001
                    await session.rollback()
                    pending += n
                    _say("ERR", f"{c['label']}: falha ao corrigir — {type(exc).__name__}.")
            else:
                pending += n
                extra = " — DESTRUTIVO (requer --destructive)" if is_destr else " — corrigível (seguro, use --fix)"
                _say("WARN", f"{c['label']}: {n}{extra}.")

    # 2) Veredito
    if pending == 0:
        _say("OK", "Banco consistente — nada pendente.")
        return 0
    _say("WARN", f"{pending} inconsistência(s) ainda pendente(s).")
    return 1


def main() -> None:
    ap = argparse.ArgumentParser(description="Manutenção do banco EXPOZ.")
    ap.add_argument("--fix", action="store_true", help="aplica correções seguras")
    ap.add_argument("--destructive", action="store_true",
                    help="também remove linhas órfãs (implica --fix)")
    ap.add_argument("--stale-min", type=int, default=30,
                    help="minutos sem batimento para considerar um scan travado")
    args = ap.parse_args()
    do_fix = args.fix or args.destructive
    rc = asyncio.run(run(do_fix, args.destructive, args.stale_min))
    raise SystemExit(rc)


if __name__ == "__main__":
    main()
