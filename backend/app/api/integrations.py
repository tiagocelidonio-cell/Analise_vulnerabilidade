"""Chaves de API / integracoes — geridas pelo admin no painel.

As chaves ficam no banco (api_credentials) e SOBREPOEM o .env. O valor nunca e
devolvido ao front (so o status "configurada"). Cada processo chama
apply_db_keys() para sincronizar o objeto settings a partir do banco.
"""
from __future__ import annotations

from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import get_current_user, require_admin
from app.config import settings
from app.db import get_session
from app.models import ApiCredential, CustomIntegration, User

router = APIRouter(tags=["integrations"])

_AUTH_TYPES = {"header", "bearer", "basic", "query"}

# Catalogo das integracoes. `attr` = campo em settings; `fields` = chaves no banco.
INTEGRATIONS = [
    {
        "id": "nvd", "label": "NVD (base de CVE)", "required": False,
        "help": "Acelera o download da base de CVE (sem chave: 5 req/30s; com "
                "chave: 50 req/30s). Gratuita.",
        "link": "https://nvd.nist.gov/developers/request-an-api-key",
        "fields": [{"name": "nvd_api_key", "label": "API Key"}],
    },
    {
        "id": "anthropic", "label": "Claude API (análise por IA)", "required": False,
        "help": "Sem chave, a análise usa um modo heurístico (stub). Com a chave "
                "da Anthropic, a IA raciocina sobre os achados.",
        "link": "https://console.anthropic.com/settings/keys",
        "fields": [{"name": "anthropic_api_key", "label": "API Key"}],
    },
    {
        "id": "google_cse", "label": "Google Programmable Search (Dorks/OSINT)", "required": False,
        "help": "Liga a busca REAL dos Google Dorks e a coleta de e-mails do OSINT. "
                "Crie o mecanismo (CX) e a chave (API key). Cota grátis 100/dia.",
        "link": "https://programmablesearchengine.google.com",
        "fields": [{"name": "google_cse_key", "label": "API Key"},
                   {"name": "google_cse_cx", "label": "CX (ID do mecanismo)"}],
    },
    {
        "id": "hibp", "label": "Have I Been Pwned (vazamentos)", "required": False,
        "help": "Liga a ferramenta de Vazamentos (checa e-mails/domínios em "
                "breaches conhecidos). A API de conta do HIBP é paga.",
        "link": "https://haveibeenpwned.com/API/Key",
        "fields": [{"name": "hibp_api_key", "label": "API Key"}],
    },
]
_ALL_FIELDS = {f["name"] for it in INTEGRATIONS for f in it["fields"]}


async def apply_db_keys(session: AsyncSession) -> None:
    """Sincroniza o settings a partir do banco (linha existente SOBREPOE o env)."""
    rows = await session.scalars(select(ApiCredential))
    for r in rows:
        if r.key_name in _ALL_FIELDS:
            setattr(settings, r.key_name, r.value or "")


class IntegrationsBody(BaseModel):
    # {nome_do_campo: valor}. Valor vazio limpa. Campos ausentes nao mudam.
    updates: dict[str, str]


def _status() -> list[dict]:
    out = []
    for it in INTEGRATIONS:
        fields = [{
            "name": f["name"], "label": f["label"],
            "configured": bool(getattr(settings, f["name"], "")),
        } for f in it["fields"]]
        out.append({
            "id": it["id"], "label": it["label"], "required": it["required"],
            "help": it["help"], "link": it["link"],
            "fields": fields,
            "configured": all(f["configured"] for f in fields),
        })
    return out


def _custom_dict(ci: CustomIntegration) -> dict:
    """Serializa uma integracao personalizada SEM devolver o segredo."""
    return {
        "id": ci.id, "name": ci.name, "description": ci.description,
        "base_url": ci.base_url, "auth_type": ci.auth_type, "auth_name": ci.auth_name,
        "enabled": ci.enabled, "configured": bool(ci.secret),
        "updated_at": ci.updated_at.isoformat() if ci.updated_at else None,
    }


async def _list_custom(session: AsyncSession) -> list[dict]:
    rows = await session.scalars(
        select(CustomIntegration).order_by(CustomIntegration.created_at))
    return [_custom_dict(c) for c in rows]


@router.get("/integrations")
async def get_integrations(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> dict:
    if user.role != "admin":
        raise HTTPException(403, "Apenas admin.")
    await apply_db_keys(session)
    return {"integrations": _status(), "custom": await _list_custom(session)}


@router.put("/integrations")
async def put_integrations(
    body: IntegrationsBody,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> dict:
    if user.role != "admin":
        raise HTTPException(403, "Apenas admin pode alterar as chaves.")
    for name, value in body.updates.items():
        if name not in _ALL_FIELDS:
            continue
        row = await session.get(ApiCredential, name)
        if row is None:
            row = ApiCredential(key_name=name)
            session.add(row)
        row.value = value or ""
        row.updated_at = datetime.now(timezone.utc)
    await session.commit()
    await apply_db_keys(session)   # reflete ja no settings deste processo (API)
    return {"integrations": _status()}


# --------------------------------------------------------------------------
# Fase 2 — Integracoes personalizadas (configurador universal). ADITIVO:
# tabela propria (custom_integrations); as 4 fixas acima NAO sao tocadas.
# --------------------------------------------------------------------------

class CustomIn(BaseModel):
    name: str
    description: str = ""
    base_url: str = ""
    auth_type: str = "header"
    auth_name: str = ""
    # Opcional no update: None/omitido mantem o segredo atual; valor novo substitui.
    secret: str | None = None


def _validate(body: CustomIn) -> None:
    if not (body.name or "").strip():
        raise HTTPException(422, "Dê um nome à integração.")
    if body.auth_type not in _AUTH_TYPES:
        raise HTTPException(422, f"Tipo de autenticação inválido: {body.auth_type}.")
    if body.auth_type in ("header", "query") and not (body.auth_name or "").strip():
        raise HTTPException(
            422, "Informe o nome do header/parâmetro para esse tipo de autenticação.")


def _apply_auth(ci_type: str, ci_name: str, secret: str):
    """Monta (headers, params, auth) para uma requisição com a credencial."""
    headers: dict[str, str] = {}
    params: dict[str, str] = {}
    auth = None
    if ci_type == "header" and ci_name:
        headers[ci_name] = secret
    elif ci_type == "bearer":
        headers[ci_name or "Authorization"] = (
            secret if (ci_name and ci_name.lower() != "authorization") else f"Bearer {secret}")
    elif ci_type == "query" and ci_name:
        params[ci_name] = secret
    elif ci_type == "basic":
        user, _, pw = (secret or "").partition(":")
        auth = httpx.BasicAuth(user, pw)
    return headers, params, auth


async def _probe(base_url: str, auth_type: str, auth_name: str, secret: str) -> dict:
    url = (base_url or "").strip()
    if not url:
        return {"ok": False, "detail": "URL base vazia."}
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    headers, params, auth = _apply_auth(auth_type, auth_name, secret)
    try:
        async with httpx.AsyncClient(timeout=12, follow_redirects=True, verify=False) as cli:
            r = await cli.get(url, headers=headers, params=params, auth=auth)
        ok = r.status_code < 400
        return {"ok": ok, "status": r.status_code,
                "detail": f"HTTP {r.status_code}" + ("" if ok else " — verifique URL/credencial.")}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": f"Falha ao conectar: {type(e).__name__}."}


@router.post("/integrations/custom")
async def create_custom(
    body: CustomIn,
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
) -> dict:
    _validate(body)
    ci = CustomIntegration(
        name=body.name.strip(), description=body.description or "",
        base_url=body.base_url or "", auth_type=body.auth_type,
        auth_name=body.auth_name or "", secret=body.secret or "")
    session.add(ci)
    await session.commit()
    return _custom_dict(ci)


@router.put("/integrations/custom/{item_id}")
async def update_custom(
    item_id: str,
    body: CustomIn,
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
) -> dict:
    _validate(body)
    ci = await session.get(CustomIntegration, item_id)
    if ci is None:
        raise HTTPException(404, "Integração não encontrada.")
    ci.name = body.name.strip()
    ci.description = body.description or ""
    ci.base_url = body.base_url or ""
    ci.auth_type = body.auth_type
    ci.auth_name = body.auth_name or ""
    # Só troca o segredo quando um valor novo é enviado; vazio/omitido mantém.
    if body.secret:
        ci.secret = body.secret
    ci.updated_at = datetime.now(timezone.utc)
    await session.commit()
    return _custom_dict(ci)


@router.delete("/integrations/custom/{item_id}")
async def delete_custom(
    item_id: str,
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
) -> dict:
    ci = await session.get(CustomIntegration, item_id)
    if ci is not None:
        await session.delete(ci)
        await session.commit()
    return {"ok": True}


@router.post("/integrations/custom/test")
async def test_custom(
    body: CustomIn,
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Testa a conexão ANTES de salvar, usando o que está no formulário."""
    if body.auth_type not in _AUTH_TYPES:
        raise HTTPException(422, f"Tipo de autenticação inválido: {body.auth_type}.")
    return await _probe(body.base_url, body.auth_type, body.auth_name, body.secret or "")


@router.post("/integrations/custom/{item_id}/test")
async def test_custom_saved(
    item_id: str,
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Testa uma integração já salva, usando o segredo guardado no banco."""
    ci = await session.get(CustomIntegration, item_id)
    if ci is None:
        raise HTTPException(404, "Integração não encontrada.")
    return await _probe(ci.base_url, ci.auth_type, ci.auth_name, ci.secret)
