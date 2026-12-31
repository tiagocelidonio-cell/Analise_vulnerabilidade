"""Regras do monitoramento contínuo (REQ-05), em funções puras para o worker
usar e os testes cobrirem sem banco.

- Alvos e etapas PRÓPRIOS do engagement (escopo autorizado), nunca copiados do
  último scan.
- Pausa, na atualização, os monitoramentos que ficaram ligados SEM conteúdo
  escolhido (o cliente pensava estar monitorado e não estava).
"""
from __future__ import annotations

from app.collectors import sanitize_monitor_collectors
from app.targets import MAX_HOSTS, count_scope_hosts


def monitor_should_autopause(enabled, collectors) -> bool:
    """True se um monitoramento ligado deve ser pausado por não ter conteúdo
    escolhido. Idempotente no efeito: depois de pausado (enabled=False) não volta
    a casar; quem já configurou (tem conteúdo) nunca casa."""
    return bool(enabled) and not (collectors or [])


def monitor_scan_plan(eng) -> dict | None:
    """Plano do re-scan de monitoramento: alvos e etapas próprios do engagement,
    dentro do escopo autorizado. Devolve None quando não há conteúdo escolhido
    ou não há escopo — nesses casos o monitoramento não roda nada.

    O conteúdo é sempre sanitizado (defesa em profundidade): exploração, teste de
    senhas e validação nunca entram, mesmo que algo tenha sido forçado no banco.
    """
    cols = sanitize_monitor_collectors(getattr(eng, "monitor_collectors", None))
    if not cols:
        return None
    targets = [t for t in (getattr(eng, "scope", None) or []) if t]
    if not targets:
        return None
    return {"targets": targets, "ports": [], "collectors": cols, "profile": "full"}


def monitor_over_cap(eng, max_hosts: int = MAX_HOSTS) -> tuple[bool, int]:
    """REQ-46: (passou_do_teto, N). Quando o escopo do cliente geraria mais de
    `max_hosts` por varredura, o monitoramento DAQUELE cliente auto-pausa (motivo
    visível) em vez de gerar scan falho a cada ciclo, e retoma sozinho quando o
    escopo volta a caber. N é a contagem estimada de hosts do escopo."""
    targets = [t for t in (getattr(eng, "scope", None) or []) if t]
    if not targets:
        return False, 0
    n = count_scope_hosts(targets)
    return n > max_hosts, n


def monitor_over_cap_reason(n: int, max_hosts: int = MAX_HOSTS) -> str:
    """Texto do aviso (definido pelo PO)."""
    return (f"Monitoramento pausado: o escopo tem {n} hosts, acima do limite de "
            f"{max_hosts} por varredura. Reduza o escopo ou divida em faixas "
            f"menores para retomar.")


def monitor_scope_transition(scope_paused: bool, over_cap: bool) -> str:
    """Decide a transição do pause-por-escopo (REQ-46), para AUDITAR/avisar UMA
    vez só. Retorna 'pause' (entrar em pausa), 'resume' (voltar sozinho) ou
    'none' (sem mudança)."""
    if over_cap and not scope_paused:
        return "pause"
    if not over_cap and scope_paused:
        return "resume"
    return "none"
