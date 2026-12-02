"""Saída autorizada: proxy de egress para o tráfego ativo dos coletores.

O proxy é configurado por engagement e injetado em params pelo worker. Suporta
http://, https:// e socks5:// (socks exige httpx[socks], já no requirements).
Rotear por uma saída autorizada evita o bloqueio de um IP único em teste legítimo.
"""
from __future__ import annotations


def proxy_from(params: dict | None) -> str | None:
    """URL do proxy de saída, ou None. Pronto para httpx AsyncClient(proxy=...)."""
    p = (params or {}).get("egress_proxy")
    p = (p or "").strip()
    return p or None
