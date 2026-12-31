"""Modelo de dados. Tudo gira em torno de Engagement (cliente + escopo + autorizacao)."""
from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, enum.Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ScanStatus(str, enum.Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"
    paused = "paused"


class User(Base):
    """Usuario do sistema. Senha guardada apenas como hash."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String, unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String, default="")
    hashed_password: Mapped[str] = mapped_column(String, nullable=False)
    role: Mapped[str] = mapped_column(String, default="analyst")  # admin | analyst
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Engagement(Base):
    """Um trabalho para um cliente. Carrega o escopo e a autorizacao assinada."""

    __tablename__ = "engagements"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    # Consultor dono deste cliente (multi-tenant). Admin ve todos.
    owner_id: Mapped[str | None] = mapped_column(String, index=True, nullable=True)
    client_name: Mapped[str] = mapped_column(String, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    # Modalidade: vuln_analysis | pentest_blackbox/graybox/whitebox |
    # pentest_internal | wireless | red_team.
    engagement_type: Mapped[str] = mapped_column(String, default="vuln_analysis")
    # Escopo autorizado: lista de hosts, IPs, CIDRs e dominios.
    scope: Mapped[list] = mapped_column(JSON, default=list)
    # Gate de autorizacao: sem isso, nenhum scan roda.
    authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    authorized_by: Mapped[str | None] = mapped_column(String, nullable=True)
    # Opt-in para sondas intrusivas (ativas, nao-destrutivas). Padrao: desligado.
    allow_intrusive: Mapped[bool] = mapped_column(Boolean, default=False)
    # Opt-in para EXPLORACAO (gated; operador-no-loop). Configuravel por engagement.
    allow_exploitation: Mapped[bool] = mapped_column(Boolean, default=False)
    # Opt-in para RECON RECURSIVO (nivel 1): apos descobrir subdominios, varre-os
    # automaticamente (portas+web+tecnologias). So subdominios no escopo; sem IPs.
    auto_recon: Mapped[bool] = mapped_column(Boolean, default=False)
    # Saída autorizada: proxy pelo qual o tráfego dos scans sai (evita bloqueio
    # de IP único em teste autorizado). Ex.: http://host:porta ou socks5://host:porta.
    egress_proxy: Mapped[str | None] = mapped_column(String, nullable=True)
    # IP(s) de origem do teste, para pedir allowlist ao cliente.
    source_ips: Mapped[str | None] = mapped_column(String, nullable=True)
    # CTEM contínuo: re-scan agendado. Quando ligado, o worker reexecuta o último
    # scan do engagement a cada intervalo, para acompanhar a exposição no tempo.
    # Valor de negócio do ativo/cliente (Prioritize "Assign value" da Gartner):
    # low|medium|high|critical. Pondera a priorização entre clientes.
    business_value: Mapped[str] = mapped_column(String, default="medium")
    monitor_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # REQ-05 "sem valor inicial": a frequencia e NULA ate ser escolhida (sem
    # default 168, senao marcar so o conteudo gravaria 168 sem escolha).
    monitor_interval_hours: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    # REQ-05: conteudo do monitoramento, ESCOLHIDO por cliente (sem valor
    # inicial). So' liga quando conteudo E frequencia foram definidos. Nunca
    # guarda coletor de exploracao/senha/validacao (filtrado na API).
    monitor_collectors: Mapped[list] = mapped_column(JSON, default=list)
    # REQ-05: ligado antes da mudanca e pausado na atualizacao por nao ter
    # conteudo. O painel avisa e mostra a frequencia anterior so como referencia.
    monitor_autopaused: Mapped[bool] = mapped_column(Boolean, default=False)
    # REQ-05: frequencia ANTERIOR guardada so como REFERENCIA (campo proprio), para
    # a atual (monitor_interval_hours) poder ficar NULA e nao religar sozinha ao
    # escolher so o conteudo.
    monitor_prev_interval_hours: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    # REQ-46: pausa AUTOMATICA por escopo acima do teto de hosts/varredura. Difere
    # do autopause do REQ-05 (sem conteudo, religa manual): este RETOMA sozinho
    # quando o escopo volta a caber. Campo proprio para nao reabrir o REQ-05.
    monitor_scope_paused: Mapped[bool] = mapped_column(Boolean, default=False)
    monitor_scope_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    monitor_last_run: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    # Imagem (data URI PNG) da topologia capturada no painel, para o relatório.
    # deferred: não carrega nas consultas comuns (pode ser grande).
    topology_png: Mapped[str | None] = mapped_column(
        Text, nullable=True, deferred=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    scans: Mapped[list[ScanJob]] = relationship(
        back_populates="engagement", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="engagement", cascade="all, delete-orphan"
    )


class ScanJob(Base):
    """Uma execucao de coleta. Roda em background no worker."""

    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"))
    targets: Mapped[list] = mapped_column(JSON, default=list)
    ports: Mapped[list] = mapped_column(JSON, default=list)
    collectors: Mapped[list] = mapped_column(JSON, default=list)
    profile: Mapped[str] = mapped_column(String, default="full")  # basic | full
    # Nivel do recon recursivo: 0 = semente (manual); 1 = aprofundamento
    # automatico. So scans nivel 0 disparam auto-recon (evita recursao infinita).
    auto_level: Mapped[int] = mapped_column(Integer, default=0)
    # Texto puro (NAO enum nativo do PG): enum nativo quebra ao adicionar valores
    # ("invalid input value for enum"). Os valores vem de ScanStatus (str enum),
    # entao atribuicoes e comparacoes com ScanStatus continuam funcionando.
    status: Mapped[str] = mapped_column(String, default=ScanStatus.queued.value)
    # Progresso para acompanhamento em tempo real.
    progress: Mapped[int] = mapped_column(Integer, default=0)   # 0..100
    phase: Mapped[str] = mapped_column(String, default="")      # etapa atual
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(String, default="")    # resumo (ex: "4 subdominios")
    # Status por ETAPA do pipeline: [{key,label,status,found,created,error}].
    # Permite mostrar no painel o andamento etapa a etapa e as falhas.
    stages: Mapped[list] = mapped_column(JSON, default=list)
    # Sub-passos selecionados ("<collector>:<passo>"). Vazio = roda tudo.
    substeps: Mapped[list] = mapped_column(JSON, default=list)
    # Log de execução ao vivo (terminal): [{ts, level, msg}]. Ultimas ~500.
    log: Mapped[list] = mapped_column(JSON, default=list)
    # Parâmetros extras por scan (ex.: ataque de credenciais -> listas/modo).
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    pause_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    # Batimento: atualizado enquanto o scan trabalha (inclusive durante um
    # processo longo). O painel usa para dizer "atualizado ha Xs" e alertar.
    heartbeat: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    engagement: Mapped[Engagement] = relationship(back_populates="scans")
    findings: Mapped[list[Finding]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class Finding(Base):
    """Um achado. Sempre ligado a uma evidencia e a uma avaliacao da IA."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"))
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id"))

    target: Mapped[str] = mapped_column(String, nullable=False)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    service: Mapped[str | None] = mapped_column(String, nullable=True)
    title: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.info)
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    in_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    cve_ids: Mapped[list] = mapped_column(JSON, default=list)

    # Dados estruturados do fato coletado (tecnologias, IPs, portas, etc.) —
    # alimenta a superficie de ataque, o mapa de tecnologias e a topologia.
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    # Saida da camada de IA (raciocinio sobre os fatos).
    ai_assessment: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Confianca 0..1 do achado, para o analista filtrar ruido.
    confidence: Mapped[float] = mapped_column(Float, default=0.5)

    # Ciclo de vida (texto, nao enum nativo):
    # open|confirmed|in_progress|mitigated|fixed|accepted|false_positive
    # "mitigated" = risco REDUZIDO por controle compensatorio (WAF, segmentacao,
    # autenticacao) sem corrigir a falha -> distincao Gartner remediar x mitigar.
    status: Mapped[str] = mapped_column(String, default="open")
    assignee: Mapped[str | None] = mapped_column(String, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Controle compensatorio registrado quando status = mitigated.
    mitigation: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Quando entrou em "fixed" -> permite calcular o MTTR (tempo de correcao).
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # REQ-01: quando o achado foi REABERTO (regressao ou aceite vencido). O prazo
    # de SLA conta daqui; created_at (original) fica no historico. reopen_count =
    # quantas vezes reabriu.
    reopened_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reopen_count: Mapped[int] = mapped_column(Integer, default=0)
    # REQ-36: quando a severidade SUBIU (ex.: CVE elevou a faixa). O prazo de SLA
    # conta daqui para o achado antigo nao "nascer vencido" na severidade nova.
    severity_raised_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Aceite de risco com expiracao (fluxo Gartner: exceção com revisão na data).
    accepted_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Deduplicacao/persistencia entre scans.
    signature: Mapped[str] = mapped_column(String, index=True, default="")
    times_seen: Mapped[int] = mapped_column(Integer, default=1)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    engagement: Mapped[Engagement] = relationship(back_populates="findings")
    scan: Mapped[ScanJob | None] = relationship(back_populates="findings")
    evidences: Mapped[list[Evidence]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class Evidence(Base):
    """Prova bruta e imutavel de um achado. Nunca e regerada pela IA."""

    __tablename__ = "evidences"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"))
    kind: Mapped[str] = mapped_column(String, default="raw")  # raw | http | screenshot
    # Conteudo curto inline; blobs grandes vao pro S3 e guardamos a chave.
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    s3_key: Mapped[str | None] = mapped_column(String, nullable=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    finding: Mapped[Finding] = relationship(back_populates="evidences")


class CveRemediation(Base):
    """Cache local de remediacao da NVD por CVE (herdado do tihacks).

    Vira a BASE LOCAL: apos a 1a busca, as consultas seguintes nao dependem
    mais de internet. Guarda texto de solucao, links de patch e CVSS.
    """

    __tablename__ = "cve_remediation"

    cve_id: Mapped[str] = mapped_column(String, primary_key=True)
    solution: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[list] = mapped_column(JSON, default=list)
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Produtos afetados (vendor+product do CPE, normalizados) -> permite cruzar
    # CVE x tecnologias detectadas ("Relevantes para voce").
    products: Mapped[list] = mapped_column(JSON, default=list)
    # Regras CPE com FAIXA DE VERSAO afetada [{prod, ver, vs, vsi, ve, vei}] ->
    # permite associar CVE ao achado por produto+versao detectados (offline).
    cpe: Mapped[list] = mapped_column(JSON, default=list)
    # Data de publicacao (NVD) -> permite o feed de "CVEs recentes".
    published: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), index=True, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class CveScheduleConfig(Base):
    """Configuracao (editavel no painel) da atualizacao automatica da base CVE.

    Linha unica (id='cve'). O worker le daqui a cada ciclo do cron, entao
    ligar/desligar e mudar o intervalo tem efeito SEM reiniciar o container.
    """

    __tablename__ = "cve_schedule_config"

    id: Mapped[str] = mapped_column(String, primary_key=True, default="cve")
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    full: Mapped[bool] = mapped_column(Boolean, default=False)  # True = bundle oficial
    last_run: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    last_result: Mapped[str | None] = mapped_column(String, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class PlatformConfig(Base):
    """Configuracao global da plataforma (linha unica id='main'):
    nome, logo, identidade visual (cores/fontes) e fuso horario."""

    __tablename__ = "platform_config"

    id: Mapped[str] = mapped_column(String, primary_key=True, default="main")
    platform_name: Mapped[str] = mapped_column(String, default="EXPOZ")
    logo: Mapped[str | None] = mapped_column(Text, nullable=True)  # data URI
    colors: Mapped[dict] = mapped_column(JSON, default=dict)       # overrides
    font: Mapped[str | None] = mapped_column(String, nullable=True)
    heading_font: Mapped[str | None] = mapped_column(String, nullable=True)
    timezone: Mapped[str] = mapped_column(String, default="America/Sao_Paulo")
    # Política de SLA por severidade (dias para corrigir). {} usa o padrão.
    sla_days: Mapped[dict] = mapped_column(JSON, default=dict)
    # Trilha de auditoria ligada? (admin pode desabilitar).
    audit_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # REQ-05: a limpeza inicial do monitoramento (pausar os ligados sem conteudo
    # e zerar a frequencia 168 herdada) roda UMA VEZ so; esta flag garante isso
    # sem apagar uma frequencia escolhida depois da atualizacao.
    monitor_initial_cleanup_done: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class CveImportStatus(Base):
    """Status monitoravel do download da base de CVE (linha unica id='main').
    O worker escreve o progresso; a API/painel le para exibir a evolucao."""

    __tablename__ = "cve_import_status"

    id: Mapped[str] = mapped_column(String, primary_key=True, default="main")
    # idle | connecting | downloading | done | error | cancelled
    state: Mapped[str] = mapped_column(String, default="idle")
    phase: Mapped[str] = mapped_column(String, default="")
    total: Mapped[int] = mapped_column(Integer, default=0)       # CVEs a baixar
    processed: Mapped[int] = mapped_column(Integer, default=0)   # CVEs lidos
    imported: Mapped[int] = mapped_column(Integer, default=0)    # gravados/atualizados
    source: Mapped[str] = mapped_column(String, default="NVD 2.0 API")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Log de execução ao vivo (terminal): [{ts, level, msg}]. Ultimas ~200.
    log: Mapped[list] = mapped_column(JSON, default=list)


class KevCatalog(Base):
    """REQ-38: ultima copia boa do catalogo CISA KEV (linha unica id='main').
    Persiste para o scan funcionar offline com a copia anterior e para o painel
    mostrar a data da base. A falha de rede NUNCA sobrescreve esta copia."""

    __tablename__ = "kev_catalog"

    id: Mapped[str] = mapped_column(String, primary_key=True, default="main")
    cves: Mapped[list] = mapped_column(JSON, default=list)        # lista de CVE IDs
    count: Mapped[int] = mapped_column(Integer, default=0)
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class ApiCredential(Base):
    """Chaves/segredos de integracao, editaveis pelo admin no painel.
    Sobrepoem o .env quando a linha existe. O valor nunca e devolvido ao front."""

    __tablename__ = "api_credentials"

    key_name: Mapped[str] = mapped_column(String, primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class CustomIntegration(Base):
    """Integracao personalizada do admin (Fase 2 — configurador universal).

    ADITIVA: tabela separada, NAO interfere nas 4 integracoes fixas
    (api_credentials). O segredo nunca e devolvido ao front (so 'configured')."""

    __tablename__ = "custom_integrations"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    base_url: Mapped[str] = mapped_column(String, default="")
    # header | bearer | basic | query
    auth_type: Mapped[str] = mapped_column(String, default="header")
    auth_name: Mapped[str] = mapped_column(String, default="")   # nome do header/param
    secret: Mapped[str] = mapped_column(Text, default="")        # chave (ou "user:senha" p/ basic)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class EngagementDocument(Base):
    """Documento anexado a um engagement (NDA, autorizacao, carta, relatorio
    anterior). Opcional, mas importante para auditoria e relatorio."""

    __tablename__ = "engagement_documents"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), index=True)
    kind: Mapped[str] = mapped_column(String, default="other")  # nda|authorization|goocj|prior_report|other
    filename: Mapped[str] = mapped_column(String, default="arquivo")
    content_type: Mapped[str] = mapped_column(String, default="application/octet-stream")
    size: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[bytes] = mapped_column(LargeBinary)
    uploaded_by: Mapped[str | None] = mapped_column(String, nullable=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditLog(Base):
    """Trilha de auditoria: toda acao de mutacao (POST/PUT/PATCH/DELETE)."""

    __tablename__ = "audit_log"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    user_id: Mapped[str | None] = mapped_column(String, index=True, nullable=True)
    method: Mapped[str] = mapped_column(String, default="")
    path: Mapped[str] = mapped_column(String, default="")
    status: Mapped[int] = mapped_column(Integer, default=0)
    # Evento semântico (ex.: "scan.aprovado") + detalhe estruturado, para a
    # trilha de decisões do agente e aprovações humanas (governança/APTS).
    action: Mapped[str | None] = mapped_column(String, nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, default=_now)


class ExposureSnapshot(Base):
    """Foto da exposição do engagement em um instante, para a TENDÊNCIA no tempo.

    Gravada ao fim de cada scan. counts guarda a contagem por nível de exposição
    (confirmado/exposto/mitigado/inferido/informativo), por severidade, o total e
    quantos estão confirmados. Alimenta o CTEM contínuo e o 'o que mudou'."""

    __tablename__ = "exposure_snapshots"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    engagement_id: Mapped[str] = mapped_column(String, index=True)
    counts: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, default=_now)


class CredentialList(Base):
    """Biblioteca de credenciais para o ataque de credenciais (gated).

    kind: 'passwords' (uma senha por linha), 'users' (um usuario por linha) ou
    'pairs' (user:pass por linha). 'builtin' marca listas publicas embutidas.
    """

    __tablename__ = "credential_lists"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String, nullable=False)
    kind: Mapped[str] = mapped_column(String, default="passwords")
    content: Mapped[str] = mapped_column(Text, default="")
    builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    count: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AssetValue(Base):
    """Valor de negócio atribuído MANUALMENTE a um ativo (host/alvo) do engagement.

    Gartner 'Prioritize — Assign value', mas por ATIVO (não pelo cliente inteiro).
    Quem não estiver aqui fica PENDENTE (sem classificação) — nunca um default
    silencioso. Pondera o impacto no cálculo de risco (impacto +/- pelo valor).
    """

    __tablename__ = "asset_values"
    __table_args__ = (UniqueConstraint("engagement_id", "target", name="uq_asset_value"),)

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), index=True)
    target: Mapped[str] = mapped_column(String, index=True)
    value: Mapped[str] = mapped_column(String)  # critical | high | medium | low
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
