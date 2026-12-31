"""Engine e sessao assincrona do SQLAlchemy."""
from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.config import settings

# Desliga o cache de prepared statements do asyncpg: rodamos ALTER TYPE/ALTER
# TABLE no boot (migracoes leves), e o cache fica INVALIDO apos mudanca de
# schema -> "cached statement plan is invalid" / erros de enum (500). Sem cache,
# cada query e replanejada e sempre valida. (So aplica ao driver asyncpg.)
_connect_args = {}
if settings.database_url.startswith("postgresql+asyncpg"):
    _connect_args = {"statement_cache_size": 0}

engine = create_async_engine(
    settings.database_url, echo=False, pool_pre_ping=True,
    connect_args=_connect_args,
)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


async def get_session() -> AsyncIterator[AsyncSession]:
    """Dependencia FastAPI: uma sessao por request."""
    async with SessionLocal() as session:
        yield session


# Migracoes leves: adiciona colunas novas em bancos ja existentes (idempotente).
# Em producao recomenda-se Alembic; isto evita perda de dados entre versoes.
_MIGRATIONS = [
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS owner_id VARCHAR",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS allow_intrusive BOOLEAN DEFAULT false",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS engagement_type VARCHAR DEFAULT 'vuln_analysis'",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS allow_exploitation BOOLEAN DEFAULT false",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS auto_recon BOOLEAN DEFAULT false",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS topology_png TEXT",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS egress_proxy VARCHAR",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS source_ips VARCHAR",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS monitor_collectors JSONB DEFAULT '[]'::jsonb",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS reopen_count INTEGER DEFAULT 0",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS severity_raised_at TIMESTAMPTZ",
    # REQ-05: frequencia "sem valor inicial" -> sem default E nullable (o schema
    # antigo criou a coluna NOT NULL DEFAULT 168; sem o DROP NOT NULL, criar
    # cliente novo falha com NotNullViolation, pois a nova linha grava NULL).
    "ALTER TABLE engagements ALTER COLUMN monitor_interval_hours DROP DEFAULT",
    "ALTER TABLE engagements ALTER COLUMN monitor_interval_hours DROP NOT NULL",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS monitor_autopaused BOOLEAN DEFAULT false",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS monitor_prev_interval_hours INTEGER",
    # REQ-46: pausa automatica por escopo acima do teto (retoma sozinha).
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS monitor_scope_paused BOOLEAN DEFAULT false",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS monitor_scope_reason TEXT",
    "ALTER TABLE platform_config ADD COLUMN IF NOT EXISTS monitor_initial_cleanup_done BOOLEAN DEFAULT false",
    "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS action VARCHAR",
    "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS detail JSON",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS monitor_enabled BOOLEAN DEFAULT false",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS monitor_interval_hours INTEGER DEFAULT 168",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS monitor_last_run TIMESTAMPTZ",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS auto_level INTEGER DEFAULT 0",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS collectors JSON DEFAULT '[]'",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS progress INTEGER DEFAULT 0",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS phase VARCHAR DEFAULT ''",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS findings_count INTEGER DEFAULT 0",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS summary VARCHAR DEFAULT ''",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS cancel_requested BOOLEAN DEFAULT false",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS pause_requested BOOLEAN DEFAULT false",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS profile VARCHAR DEFAULT 'full'",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS heartbeat TIMESTAMPTZ",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS stages JSON DEFAULT '[]'",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS substeps JSON DEFAULT '[]'",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS log JSON DEFAULT '[]'",
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS params JSON DEFAULT '{}'",
    "ALTER TABLE cve_remediation ADD COLUMN IF NOT EXISTS published TIMESTAMPTZ",
    "ALTER TABLE cve_remediation ADD COLUMN IF NOT EXISTS products JSON DEFAULT '[]'",
    "ALTER TABLE cve_remediation ADD COLUMN IF NOT EXISTS cpe JSON DEFAULT '[]'",
    "ALTER TABLE cve_import_status ADD COLUMN IF NOT EXISTS log JSON DEFAULT '[]'",
    "ALTER TABLE platform_config ADD COLUMN IF NOT EXISTS audit_enabled BOOLEAN DEFAULT true",
    # Converte status de enum nativo do PG -> VARCHAR (fim dos erros de enum).
    # Idempotente: se ja for varchar, o USING ::text e inofensivo.
    "ALTER TABLE scan_jobs ALTER COLUMN status DROP DEFAULT",
    "ALTER TABLE scan_jobs ALTER COLUMN status TYPE VARCHAR USING status::text",
    "ALTER TABLE scan_jobs ALTER COLUMN status SET DEFAULT 'queued'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS data JSON DEFAULT '{}'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS status VARCHAR DEFAULT 'open'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS assignee VARCHAR",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS notes TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS signature VARCHAR DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS times_seen INTEGER DEFAULT 1",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS fixed_at TIMESTAMPTZ",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS accepted_until TIMESTAMPTZ",
    "ALTER TABLE platform_config ADD COLUMN IF NOT EXISTS sla_days JSONB DEFAULT '{}'::jsonb",
    "ALTER TABLE engagements ADD COLUMN IF NOT EXISTS business_value VARCHAR DEFAULT 'medium'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS mitigation TEXT",
]

# Valores novos do enum nativo do Postgres precisam entrar FORA de transacao
# (autocommit). Idempotente via IF NOT EXISTS. Em bancos nao-PG, o except ignora.
_ENUM_MIGRATIONS = [
    "ALTER TYPE scanstatus ADD VALUE IF NOT EXISTS 'paused'",
]


async def init_db() -> None:
    """Cria as tabelas e aplica migracoes leves no boot."""
    from sqlalchemy import text

    from app import models  # noqa: F401  garante registro dos modelos

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Cada migracao em SUA transacao: uma falha nao aborta as demais (no PG,
    # um erro poe a transacao inteira em estado abortado).
    for stmt in _MIGRATIONS:
        try:
            async with engine.begin() as conn:
                await conn.execute(text(stmt))
        except Exception:  # noqa: BLE001  coluna ja existe / variacao de engine
            pass

    # ALTER TYPE ... ADD VALUE nao roda dentro de transacao -> autocommit.
    for stmt in _ENUM_MIGRATIONS:
        try:
            async with engine.connect() as conn:
                conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
                await conn.execute(text(stmt))
        except Exception:  # noqa: BLE001  valor ja existe / engine sem enum nativo
            pass

    await _monitor_initial_migration()


async def _monitor_initial_migration() -> None:
    """REQ-05, UMA VEZ SO (guardada por platform_config.monitor_initial_cleanup_done):

    - Monitoramento que ficou LIGADO sem conteudo escolhido (versao antiga) e
      pausado, SEM rodar nada: enabled=false, autopaused=true, a frequencia vai
      para monitor_prev_interval_hours (referencia) e a atual fica NULA; a pausa
      fica na auditoria.
    - Cliente DESLIGADO e sem conteudo que herdou 168 do default antigo: a
      frequencia atual e zerada (NULA), para o painel nao mostrar "7 dias" ja
      escolhido ("sem valor inicial").

    Roda uma unica vez para NAO apagar uma frequencia escolhida DEPOIS da
    atualizacao (ex.: cliente desligado que escolheu so a frequencia).
    """
    from sqlalchemy import select

    from app.models import Engagement, PlatformConfig

    def _empty(cols) -> bool:
        return not (cols or [])

    try:
        async with SessionLocal() as session:
            cfg = await session.get(PlatformConfig, "main")
            if cfg is None:
                cfg = PlatformConfig(id="main")
                session.add(cfg)
            if getattr(cfg, "monitor_initial_cleanup_done", False):
                return  # ja rodou -> nunca mexe de novo
            rows = (await session.execute(select(Engagement))).scalars().all()
            for eng in rows:
                if not _empty(eng.monitor_collectors):
                    continue  # quem ja configurou nunca e tocado
                if eng.monitor_enabled:
                    eng.monitor_prev_interval_hours = eng.monitor_interval_hours
                    eng.monitor_interval_hours = None
                    eng.monitor_enabled = False
                    eng.monitor_autopaused = True
                    try:  # auditoria best-effort: nao derruba o boot
                        from app.api.audit import record_event
                        await record_event(
                            session, None, "monitor.autopause", {
                                "engagement_id": eng.id,
                                "prev_interval_hours": eng.monitor_prev_interval_hours,
                                "summary": ("monitoramento pausado na atualizacao "
                                            "(sem conteudo escolhido); freq anterior "
                                            "so como referencia")})
                    except Exception:  # noqa: BLE001
                        pass
                else:
                    # desligado sem conteudo: zera o 168 herdado do default antigo
                    eng.monitor_interval_hours = None
            cfg.monitor_initial_cleanup_done = True
            await session.commit()
    except Exception:  # noqa: BLE001  engine sem as tabelas/colunas ainda
        pass
