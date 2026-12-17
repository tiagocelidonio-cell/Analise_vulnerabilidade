"""Coletor de PENTEST DE SERVIDOR MCP (gated).

Fala o Model Context Protocol com o servidor do cliente, lista as ferramentas e
aponta as arriscadas e a exposição sem autenticação. Somente leitura, não invoca
nenhuma ferramenta. Gate de exploração no worker.
"""
from __future__ import annotations

from app.collectors.base import CollectedFact


class McpProbeCollector:
    name = "mcp_probe"

    async def run(self, targets: list[str], ports: list[int] | None = None,
                  **kwargs) -> list[CollectedFact]:
        from app.exploitation.mcpscan import mcp_probe
        return await mcp_probe(
            targets,
            params=kwargs.get("params") or {},
            cancel_check=kwargs.get("cancel_check"),
            on_tick=kwargs.get("on_tick"),
            on_log=kwargs.get("on_log"),
        )
