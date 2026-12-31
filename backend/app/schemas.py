"""Schemas de entrada/saida da API (Pydantic v2)."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class LoginIn(BaseModel):
    email: str
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserCreate(BaseModel):
    email: str
    name: str = ""
    password: str
    role: str = "analyst"


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    email: str
    name: str
    role: str
    is_active: bool


ENGAGEMENT_TYPES = {
    "vuln_analysis", "pentest_blackbox", "pentest_graybox", "pentest_whitebox",
    "pentest_internal", "wireless", "red_team",
}


class EngagementCreate(BaseModel):
    client_name: str
    name: str
    engagement_type: str = "vuln_analysis"
    scope: list[str] = Field(default_factory=list)
    authorized: bool = False
    authorized_by: str | None = None
    allow_intrusive: bool = False
    allow_exploitation: bool = False
    auto_recon: bool = False
    egress_proxy: str | None = None
    source_ips: str | None = None
    business_value: str = "medium"


class EngagementUpdate(BaseModel):
    client_name: str | None = None
    name: str | None = None
    engagement_type: str | None = None
    scope: list[str] | None = None
    authorized: bool | None = None
    authorized_by: str | None = None
    allow_intrusive: bool | None = None
    allow_exploitation: bool | None = None
    auto_recon: bool | None = None
    egress_proxy: str | None = None
    source_ips: str | None = None
    business_value: str | None = None


class EngagementOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    owner_id: str | None
    owner_name: str | None = None
    client_name: str
    name: str
    engagement_type: str = "vuln_analysis"
    scope: list[str]
    authorized: bool
    authorized_by: str | None
    allow_intrusive: bool
    allow_exploitation: bool = False
    auto_recon: bool = False
    egress_proxy: str | None = None
    source_ips: str | None = None
    business_value: str = "medium"
    created_at: datetime


class ScanCreate(BaseModel):
    targets: list[str]
    ports: list[int] = Field(default_factory=list)
    collectors: list[str] = Field(default_factory=list)  # vazio = todos os padrao
    profile: str = "full"  # basic | full
    # Sub-passos selecionados ("<collector>:<passo>"). Vazio = roda tudo.
    steps: list[str] = Field(default_factory=list)
    # Parâmetros extras (ex.: ataque de credenciais: {cred_lists, cred_extra, cred_mode}).
    params: dict = Field(default_factory=dict)


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    engagement_id: str
    targets: list[str]
    ports: list[int]
    collectors: list[str]
    profile: str = "full"
    auto_level: int = 0
    status: str
    progress: int
    phase: str
    findings_count: int
    summary: str
    stages: list = Field(default_factory=list)
    error: str | None
    created_at: datetime
    heartbeat: datetime | None = None
    finished_at: datetime | None


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    kind: str
    content: str | None
    s3_key: str | None
    collected_at: datetime


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    target: str
    port: int | None
    service: str | None
    title: str
    description: str | None
    severity: str
    cvss: float | None
    epss: float | None
    in_kev: bool
    cve_ids: list[str]
    ai_assessment: dict | None
    data: dict = Field(default_factory=dict)
    confidence: float
    status: str = "open"
    assignee: str | None = None
    notes: str | None = None
    mitigation: str | None = None
    fixed_at: datetime | None = None
    accepted_until: datetime | None = None
    reopened_at: datetime | None = None
    reopen_count: int = 0
    severity_raised_at: datetime | None = None
    times_seen: int
    last_seen: datetime | None
    created_at: datetime
    evidences: list[EvidenceOut] = Field(default_factory=list)


FINDING_STATUSES = {
    "open", "confirmed", "in_progress", "mitigated", "fixed", "accepted", "false_positive",
}


class FindingUpdate(BaseModel):
    status: str | None = None
    assignee: str | None = None
    notes: str | None = None
    mitigation: str | None = None  # controle compensatório (quando mitigated)
    accepted_until: datetime | None = None  # data de revisão do aceite de risco
