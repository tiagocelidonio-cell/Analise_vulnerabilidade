"""Regras do monitoramento contínuo (REQ-05), em funções puras para o worker
usar e os testes cobrirem sem banco.

- Alvos e etapas PRÓPRIOS do engagement (escopo autorizado), nunca copiados do
  último scan.
- Pausa, na atualização, os monitoramentos que ficaram ligados SEM conteúdo
  escolhido (o cliente pensava estar monitorado e não estava).
"""
from __future__ import annotations

from app.collectors import sanitize_monitor_collectors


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
