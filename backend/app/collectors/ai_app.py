"""Coletor de PENTEST DE APLICAÇÃO DE IA (gated).

Testa um endpoint de LLM/agente do cliente contra injeção de prompt e vazamento
(OWASP Top 10 para Aplicações de IA). Não-destrutivo. Só roda com autorização de
exploração no engagement (gate no worker).
"""
from __future__ import annotations

from app.collectors.base import CollectedFact


class AiAppCollector:
    name = "ai_app_scan"

    async def run(self, targets: list[str], ports: list[int] | None = None,
                  **kwargs) -> list[CollectedFact]:
        from app.exploitation.aiscan import ai_app_scan
        return await ai_app_scan(
            targets,
            params=kwargs.get("params") or {},
            cancel_check=kwargs.get("cancel_check"),
            on_tick=kwargs.get("on_tick"),
            on_log=kwargs.get("on_log"),
        )
