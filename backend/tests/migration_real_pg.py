#!/usr/bin/env python3
"""Teste de MIGRAÇÃO em Postgres REAL (obrigatório p/ mudança de modelo/migração).

Reproduz o caso do SM: banco criado pela versão ANTIGA -> init_db da versão nova
-> criar cliente no fim. SimpleNamespace não pega NotNullViolation nem default
herdado; só o Postgres de verdade pega.

Sobe um cluster PG efêmero (não precisa de banco rodando), monta o schema ANTIGO
do monitoramento, roda o init_db novo e confere o REQ-05:
  1. criar cliente novo funciona (sem NotNullViolation em monitor_interval_hours);
  2. ligado-sem-conteúdo é pausado (enabled=false, autopaused, freq -> referência,
     atual NULA);
  3. desligado-sem-conteúdo perde o 168 herdado (atual NULA);
  4. quem já tinha conteúdo não é tocado;
  5. roda UMA vez: frequência escolhida DEPOIS da atualização não é apagada.

Uso:
    cd backend && python3 tests/migration_real_pg.py
Precisa do Postgres em /usr/lib/postgresql/16/bin (ou no PATH).
"""
from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time

# backend/ no path para `import app` ao rodar como script solto
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PG_BIN_CANDIDATES = ["/usr/lib/postgresql/16/bin", "/usr/lib/postgresql/15/bin"]


def _pg_bin() -> str | None:
    for d in PG_BIN_CANDIDATES:
        if os.path.exists(os.path.join(d, "initdb")):
            return d
    if shutil.which("initdb"):
        return os.path.dirname(shutil.which("initdb"))
    return None


def _as_pg(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    """Postgres recusa rodar como root; se formos root, roda como 'postgres'."""
    if os.geteuid() == 0:
        cmd = ["runuser", "-u", "postgres", "--"] + cmd
    return subprocess.run(cmd, **kw)


def _start_cluster(bindir: str, datadir: str, port: int) -> subprocess.Popen:
    sock = tempfile.mkdtemp(prefix="pgsock-")
    if os.geteuid() == 0:  # datadir/sock precisam pertencer ao 'postgres'
        import pwd
        pg = pwd.getpwnam("postgres")
        for d in (datadir, sock):
            os.chown(d, pg.pw_uid, pg.pw_gid)
    r = _as_pg([os.path.join(bindir, "initdb"), "-D", datadir, "-U", "postgres",
                "-A", "trust"], capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("initdb falhou: " + r.stderr.decode(errors="replace"))
    cmd = [os.path.join(bindir, "postgres"), "-D", datadir, "-p", str(port),
           "-k", sock, "-c", "listen_addresses=127.0.0.1"]
    if os.geteuid() == 0:
        cmd = ["runuser", "-u", "postgres", "--"] + cmd
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # espera aceitar conexão
    isready = os.path.join(bindir, "pg_isready")
    for _ in range(60):
        r = _as_pg([isready, "-h", "127.0.0.1", "-p", str(port)], capture_output=True)
        if r.returncode == 0:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("Postgres não subiu a tempo")
    _as_pg([os.path.join(bindir, "createdb"), "-h", "127.0.0.1",
            "-p", str(port), "-U", "postgres", "vulnscope"], check=True)
    return proc


async def _run(port: int) -> None:
    os.environ["DATABASE_URL"] = (
        f"postgresql+asyncpg://postgres@127.0.0.1:{port}/vulnscope")
    # importa só depois de setar a URL (settings é cacheada no import)
    from sqlalchemy import text

    from app.db import Base, engine, init_db
    from app.models import Engagement, PlatformConfig
    from app.db import SessionLocal

    # 1) schema ATUAL e insere linhas via ORM
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    async with SessionLocal() as s:
        s.add_all([
            Engagement(id="a", client_name="A", name="lig-sem-conteudo",
                       monitor_enabled=True, monitor_collectors=[],
                       monitor_interval_hours=168),
            Engagement(id="b", client_name="B", name="desl-sem-conteudo",
                       monitor_enabled=False, monitor_collectors=[],
                       monitor_interval_hours=168),
            Engagement(id="c", client_name="C", name="ja-configurado",
                       monitor_enabled=True, monitor_collectors=["port_scan"],
                       monitor_interval_hours=24),
        ])
        await s.commit()

    # 2) REBAIXA para o schema ANTIGO (como a main criou): sem as colunas novas,
    #    e monitor_interval_hours NOT NULL DEFAULT 168.
    async with engine.begin() as c:
        await c.execute(text("ALTER TABLE engagements DROP COLUMN monitor_autopaused"))
        await c.execute(text("ALTER TABLE engagements DROP COLUMN monitor_prev_interval_hours"))
        await c.execute(text("ALTER TABLE platform_config DROP COLUMN monitor_initial_cleanup_done"))
        await c.execute(text("ALTER TABLE engagements ALTER COLUMN monitor_interval_hours SET DEFAULT 168"))
        await c.execute(text("ALTER TABLE engagements ALTER COLUMN monitor_interval_hours SET NOT NULL"))
        # REQ-36: schema antigo tambem nao tinha a coluna de subida de severidade
        await c.execute(text("ALTER TABLE findings DROP COLUMN severity_raised_at"))
        # REQ-38: schema antigo nao tinha a tabela do catalogo KEV
        await c.execute(text("DROP TABLE IF EXISTS kev_catalog"))
        # REQ-46: schema antigo nao tinha as colunas de pausa por escopo
        await c.execute(text("ALTER TABLE engagements DROP COLUMN monitor_scope_paused"))
        await c.execute(text("ALTER TABLE engagements DROP COLUMN monitor_scope_reason"))
    await engine.dispose()

    # 3) init_db da versão NOVA (migrações + limpeza one-time)
    await init_db()

    # 4) CRIAR CLIENTE NOVO (o bloqueante): sem informar a frequência -> NULL
    async with SessionLocal() as s:
        s.add(Engagement(id="novo", client_name="N", name="cliente-novo"))
        await s.commit()  # falhava com NotNullViolation antes do DROP NOT NULL

    def ok(cond, msg):
        print(("  OK  " if cond else " FALHA ") + msg)
        if not cond:
            raise SystemExit(1)

    async with SessionLocal() as s:
        a = await s.get(Engagement, "a")
        b = await s.get(Engagement, "b")
        c = await s.get(Engagement, "c")
        novo = await s.get(Engagement, "novo")
        cfg = await s.get(PlatformConfig, "main")
        ok(novo is not None and novo.monitor_interval_hours is None,
           "1. cliente novo criado com frequência NULA (bloqueante resolvido)")
        ok(a.monitor_enabled is False and a.monitor_autopaused is True
           and a.monitor_interval_hours is None and a.monitor_prev_interval_hours == 168,
           "2. ligado-sem-conteúdo pausado; freq 168 virou referência; atual NULA")
        ok(b.monitor_interval_hours is None and b.monitor_enabled is False
           and b.monitor_autopaused is False,
           "3. desligado-sem-conteúdo perdeu o 168 herdado (atual NULA)")
        ok(c.monitor_enabled is True and c.monitor_interval_hours == 24
           and list(c.monitor_collectors) == ["port_scan"],
           "4. quem já tinha conteúdo não foi tocado")
        ok(cfg is not None and cfg.monitor_initial_cleanup_done is True,
           "   flag de limpeza one-time marcada")

    # 4b) REQ-36: a coluna findings.severity_raised_at foi RE-adicionada pela
    #     migracao (schema antigo nao tinha) e aceita escrita.
    async with engine.begin() as c:
        exists = await c.scalar(text(
            "SELECT 1 FROM information_schema.columns WHERE table_name='findings' "
            "AND column_name='severity_raised_at'"))
    ok(exists == 1, "6. findings.severity_raised_at re-adicionada pela migracao (REQ-36)")

    # 4c) REQ-38: a tabela kev_catalog (ausente no schema antigo) foi RE-criada
    #     pelo init_db (create_all) e aceita escrita.
    async with engine.begin() as c:
        kev_exists = await c.scalar(text(
            "SELECT 1 FROM information_schema.tables WHERE table_name='kev_catalog'"))
    ok(kev_exists == 1, "7. kev_catalog re-criada pela migracao (REQ-38)")

    # 4d) REQ-46: colunas de pausa por escopo re-adicionadas e aceitam escrita.
    async with engine.begin() as c:
        sp = await c.scalar(text(
            "SELECT 1 FROM information_schema.columns WHERE table_name='engagements' "
            "AND column_name='monitor_scope_paused'"))
    ok(sp == 1, "8. engagements.monitor_scope_paused re-adicionada (REQ-46)")

    # 5) frequência escolhida DEPOIS da atualização não é apagada no 2º boot
    async with SessionLocal() as s:
        b = await s.get(Engagement, "b")
        b.monitor_interval_hours = 24  # desligado, sem conteúdo, escolheu só a freq
        await s.commit()
    await init_db()  # roda de novo: não deve mexer (flag já marcada)
    async with SessionLocal() as s:
        b = await s.get(Engagement, "b")
        ok(b.monitor_interval_hours == 24,
           "5. 2º boot NÃO apagou a frequência escolhida depois da atualização")
    await engine.dispose()
    print("TODOS OS CHECKS PASSARAM")


def main() -> int:
    bindir = _pg_bin()
    if not bindir:
        print("SKIP: Postgres não encontrado (precisa de initdb)")
        return 0
    datadir = tempfile.mkdtemp(prefix="pgdata-")
    port = 55432
    proc = None
    try:
        proc = _start_cluster(bindir, datadir, port)
        asyncio.run(_run(port))
        return 0
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(datadir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
