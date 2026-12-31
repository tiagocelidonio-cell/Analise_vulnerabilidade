"""Enriquecimento com fontes publicas e gratuitas.

- EPSS (FIRST): probabilidade de exploracao nos proximos 30 dias.
- CISA KEV: catalogo do que ja esta sendo explorado na vida real.
- NVD: detalhes/CVSS do CVE (stub de interface aqui).

Tudo isso transforma "tem um CVE" em "isso e explorado ativamente agora".
Mantido resiliente: se a rede falhar, degrada sem derrubar o scan.

REQ-38 (DEF-12): fonte indisponivel NAO vira "nao explorado" em silencio. O KEV
distingue "consultado" (copia real, mesmo que o CVE nao esteja nela) de "NAO
consultado" (fonte fora do ar e sem copia guardada). A falha NUNCA grava um
conjunto vazio como se fosse o catalogo: a proxima chamada re-tenta, e se ja
houver copia boa (memoria ou banco) ela e servida marcada como desatualizada.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --- EPSS -------------------------------------------------------------------

async def fetch_epss_result(cve_ids: list[str]) -> tuple[dict[str, float], bool]:
    """Retorna ({cve: score}, consultado?). consultado=False => fonte indisponivel
    (NAO confundir com "sem score")."""
    if not cve_ids:
        return {}, True
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(EPSS_URL, params={"cve": ",".join(cve_ids)})
            resp.raise_for_status()
            data = resp.json().get("data", [])
            return {row["cve"]: float(row["epss"]) for row in data}, True
    except (httpx.HTTPError, ValueError, KeyError):
        return {}, False


async def fetch_epss(cve_ids: list[str]) -> dict[str, float]:
    """Compatibilidade: so os scores (sem o sinal de disponibilidade)."""
    scores, _ = await fetch_epss_result(cve_ids)
    return scores


# --- CISA KEV ---------------------------------------------------------------

@dataclass
class KevSnapshot:
    """Estado do catalogo KEV servido ao pipeline."""
    cves: set[str] = field(default_factory=set)
    as_of: datetime | None = None   # quando esta copia foi baixada da CISA
    available: bool = False         # True = temos catalogo real (fresco ou guardado)
    stale: bool = False             # True = fonte fora do ar, servindo copia antiga
    source_down: bool = False       # True = a ultima tentativa de rede falhou


# Copia em memoria (processo do worker). None = nunca obtida com sucesso.
_kev_mem: KevSnapshot | None = None


def _reset_kev_cache_for_tests() -> None:
    global _kev_mem
    _kev_mem = None


async def _download_kev() -> set[str]:
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.get(KEV_URL)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        return {v["cveID"] for v in vulns}


async def _load_kev_db(session) -> KevSnapshot | None:
    """Ultima copia boa persistida (sobrevive a reinicio do worker)."""
    if session is None:
        return None
    try:
        from app.models import KevCatalog
        row = await session.get(KevCatalog, "main")
    except Exception:  # noqa: BLE001
        return None
    if not row or not row.cves:
        return None
    return KevSnapshot(cves=set(row.cves), as_of=row.fetched_at, available=True)


async def _save_kev_db(session, cves: set[str], when: datetime) -> None:
    if session is None:
        return
    try:
        from app.models import KevCatalog
        row = await session.get(KevCatalog, "main")
        if row is None:
            row = KevCatalog(id="main")
            session.add(row)
        row.cves = sorted(cves)
        row.count = len(cves)
        row.fetched_at = when
        row.last_attempt_at = when
        row.last_error = None
        await session.commit()
    except Exception:  # noqa: BLE001  nunca derruba o scan por causa do cache
        try:
            await session.rollback()
        except Exception:  # noqa: BLE001
            pass


async def refresh_kev(session=None) -> KevSnapshot:
    """Tenta baixar o KEV. Sucesso -> atualiza memoria (e banco, se houver sessao).
    Falha -> NUNCA grava vazio: serve a ultima copia boa (memoria/banco) marcada
    como desatualizada; sem copia nenhuma, devolve available=False (NAO consultado)."""
    global _kev_mem
    try:
        cves = await _download_kev()
        snap = KevSnapshot(cves=cves, as_of=_now(), available=True)
        _kev_mem = snap
        await _save_kev_db(session, cves, snap.as_of)
        return snap
    except (httpx.HTTPError, ValueError, KeyError):
        prev = _kev_mem
        if (prev is None or not prev.available) and session is not None:
            prev = await _load_kev_db(session)
            if prev is not None:
                _kev_mem = prev
        if prev is not None and prev.available:
            return KevSnapshot(cves=prev.cves, as_of=prev.as_of,
                               available=True, stale=True, source_down=True)
        # Nada guardado: NAO envenena o cache (fica None -> re-tenta na proxima).
        return KevSnapshot(available=False, source_down=True)


async def get_kev(session=None) -> KevSnapshot:
    """KEV atual sem forcar rede quando ja ha copia (memoria ou banco). So busca
    na rede quando nao ha nada guardado (primeira vez / apos falha sem copia)."""
    global _kev_mem
    if _kev_mem is not None and _kev_mem.available:
        return _kev_mem
    db = await _load_kev_db(session)
    if db is not None and db.available:
        _kev_mem = db
        return db
    return await refresh_kev(session)


async def fetch_kev_set(session=None) -> set[str]:
    """Compatibilidade: so o conjunto de CVEs (sem o sinal de disponibilidade)."""
    return (await get_kev(session)).cves


# --- Juncao -----------------------------------------------------------------

async def enrich_cves(cve_ids: list[str], session=None) -> dict:
    """Junta EPSS + KEV para uma lista de CVEs, com sinais de disponibilidade.

    kev_available=False => KEV NAO consultado (fonte fora do ar, sem copia): o
    any_kev=False deste caso significa "nao sei", nao "nao explorado"."""
    epss, epss_ok = await fetch_epss_result(cve_ids)
    kev = await get_kev(session)
    return {
        "epss": epss,
        "epss_available": epss_ok,
        "kev": {cve: (cve in kev.cves) for cve in cve_ids},
        "max_epss": max(epss.values(), default=0.0),
        "any_kev": any(cve in kev.cves for cve in cve_ids),
        "kev_available": kev.available,
        "kev_as_of": kev.as_of.isoformat() if kev.as_of else None,
        "kev_stale": kev.stale,
        "kev_source_down": kev.source_down,
    }
