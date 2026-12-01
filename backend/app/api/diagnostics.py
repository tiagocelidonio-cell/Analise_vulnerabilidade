"""Diagnóstico do motor (operador): testa as ferramentas externas de verdade."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from app.auth import require_admin
from app.diagnostics import tool_diagnostics
from app.models import User

router = APIRouter(tags=["diagnostics"])


@router.get("/diagnostics/tools")
async def diagnostics_tools(_: User = Depends(require_admin)) -> dict:
    """Executa cada ferramenta (nmap, subfinder, nuclei, amass, chromium…) e
    reporta presença/versão/impacto. Operador-only (expõe nomes de binários,
    como o console de depuração)."""
    return await tool_diagnostics()
