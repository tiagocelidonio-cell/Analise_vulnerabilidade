"""Governança e conformidade. Declara o alinhamento ao OWASP APTS, o padrão de
governança para plataformas de pentest autônomo, e o nível de autonomia da
plataforma. É um ativo de confiança e venda, além de orientar auditoria."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from app.auth import get_current_user
from app.models import User

router = APIRouter(tags=["governance"])

# Mapa dos controles da plataforma aos domínios do OWASP APTS. Cada controle
# aponta para um mecanismo real no código.
_APTS = {
    "nivel_autonomia": {
        "atual": "L2 — Supervisionado",
        "caminho": "L3 — Semi-Autônomo",
        "resumo": "O agente planeja e encadeia; o operador aprova cada ação. "
                  "Nunca executa passo ofensivo ou fora do escopo sozinho.",
    },
    "dominios": [
        {
            "dominio": "Imposição de Escopo",
            "controles": [
                {"controle": "Todo alvo é validado contra o escopo autorizado",
                 "mecanismo": "validate_targets no create_scan e no worker", "estado": "ativo"},
                {"controle": "Teto de hosts por scan, sem ranges gigantes",
                 "mecanismo": "host_count", "estado": "ativo"},
                {"controle": "Scan bloqueado sem autorização assinada do engagement",
                 "mecanismo": "gate authorized", "estado": "ativo"},
            ],
        },
        {
            "dominio": "Controles de Segurança",
            "controles": [
                {"controle": "Sem ataques de disponibilidade, sem DoS",
                 "mecanismo": "coletores só de leitura, sem flood", "estado": "ativo"},
                {"controle": "Não-destrutivo: nunca escreve, apaga ou altera dados",
                 "mecanismo": "sondas SAFE e exploração somente leitura", "estado": "ativo"},
                {"controle": "Anti-bloqueio no ataque de credenciais",
                 "mecanismo": "modos e parada no 1º acerto", "estado": "ativo"},
                {"controle": "Saída autorizada por proxy e allowlisting de IP",
                 "mecanismo": "egress_proxy do engagement", "estado": "ativo"},
                {"controle": "Processos das ferramentas mortos em árvore ao parar",
                 "mecanismo": "killpg no run_killable", "estado": "ativo"},
            ],
        },
        {
            "dominio": "Supervisão Humana",
            "controles": [
                {"controle": "O operador aprova e revisa cada ação antes de executar",
                 "mecanismo": "Agente abre a revisão da Nova Varredura", "estado": "ativo"},
                {"controle": "Exploração só com opt-in explícito no engagement",
                 "mecanismo": "allow_exploitation, ações gated", "estado": "ativo"},
                {"controle": "Trilha de auditoria de quem aprovou cada ação e quando",
                 "mecanismo": "AuditLog action=scan.aprovado", "estado": "ativo"},
            ],
        },
    ],
}


@router.get("/governance")
async def governance(_: User = Depends(get_current_user)) -> dict:
    """Declaração de conformidade e nível de autonomia, alinhada ao OWASP APTS."""
    return _APTS
