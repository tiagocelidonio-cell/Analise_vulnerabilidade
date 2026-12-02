"""Diagnóstico do motor (operador): testa as ferramentas externas de verdade."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from app.auth import require_admin
from app.diagnostics import tool_diagnostics
from app.diagnostics_func import functional_diagnostics
from app.models import User

router = APIRouter(tags=["diagnostics"])


@router.get("/diagnostics/tools")
async def diagnostics_tools(_: User = Depends(require_admin)) -> dict:
    """Executa cada ferramenta (nmap, subfinder, nuclei, amass, chromium…) e
    reporta presença/versão/impacto. Operador-only (expõe nomes de binários,
    como o console de depuração)."""
    return await tool_diagnostics()


@router.get("/diagnostics/functional")
async def diagnostics_functional(_: User = Depends(require_admin)) -> dict:
    """Teste FUNCIONAL: roda cada motor contra um alvo local controlado e diz se
    está operacional. Mais lento — executado sob demanda. Operador-only."""
    return await functional_diagnostics()
