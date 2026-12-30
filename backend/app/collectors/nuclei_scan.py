"""Scanner de vulnerabilidades com nuclei (ProjectDiscovery).

nuclei tem milhares de templates (CVEs, misconfig, exposicoes, etc.). E o que
da profundidade real de analise de vulnerabilidade web. Gera achados com
severidade e CVE ja prontos.

Precisa dos templates (nuclei baixa na 1a execucao ou no build da imagem).
Sem nuclei instalado, retorna vazio (os coletores web proprios continuam).
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import shutil
import tempfile

from app.collectors.base import CollectedFact


# Mesma regra de esquema do coletor de reconhecimento web (http_probe).
_HTTPS_PORTS = {443, 8443}


def _scheme_for_port(p: int) -> str:
    return "https" if p in _HTTPS_PORTS else "http"


# Teto de portas não-padrão por host: evita multiplicar os alvos do nuclei (e o
# tempo da etapa) quando o scan trouxe uma lista LARGA de portas (varredura ampla).
# Até este nº, expande porta a porta; acima, fica só nas padrão (80/443).
_MAX_EXPAND_PORTS = 30


def _urls_for(target: str, ports: list | None = None) -> list[str]:
    """URLs que o nuclei vai varrer para um host. Além de http/https nas portas
    padrão (80/443 — comportamento preservado), monta URLs para as PORTAS web
    descobertas (ex.: 8080/8443/8899), senão o serviço web em porta não-padrão
    nunca seria varrido. Com lista de portas muito grande, não expande (perf)."""
    t = target.strip()
    if t.startswith("http://") or t.startswith("https://"):
        return [t]
    urls: list[str] = []
    plist = list(ports or [])
    if 0 < len(plist) <= _MAX_EXPAND_PORTS:
        for p in plist:
            try:
                p = int(p)
            except (TypeError, ValueError):
                continue
            if p == 80:
                urls.append(f"http://{t}")
            elif p == 443:
                urls.append(f"https://{t}")
            else:
                urls.append(f"{_scheme_for_port(p)}://{t}:{p}")
    # Sempre cobre as portas padrão (preserva o comportamento anterior).
    urls.append(f"http://{t}")
    urls.append(f"https://{t}")
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _parse_line(line: str) -> CollectedFact | None:
    try:
        d = json.loads(line)
    except ValueError:
        return None
    info = d.get("info", {}) or {}
    name = info.get("name") or d.get("template-id", "nuclei")
    severity = (info.get("severity") or "info").lower()
    if severity == "unknown":
        severity = "info"
    matched = d.get("matched-at") or d.get("host") or ""
    host = d.get("host") or matched
    classification = info.get("classification") or {}
    cves = classification.get("cve-id") or []
    if isinstance(cves, str):
        cves = [cves]
    cvss = classification.get("cvss-score")
    # alvo "limpo" (host sem esquema)
    tgt = host.replace("https://", "").replace("http://", "").split("/")[0] or matched
    return CollectedFact(
        target=tgt, service="vuln",
        title=f"[Vuln] {name}",
        raw=f"{d.get('template-id', '')}  ->  {matched}",
        data={"severity_hint": severity, "cve_ids": cves,
              "cvss": cvss, "template": d.get("template-id"),
              "matched_at": matched, "source": "nuclei"},
    )


class NucleiCollector:
    name = "web_vuln"

    async def run(self, targets: list[str], **kwargs) -> list[CollectedFact]:
        if not shutil.which("nuclei"):
            return []
        ports = kwargs.get("ports")
        urls: list[str] = []
        for t in targets:
            # ignora ranges (nuclei trabalha com hosts/urls)
            try:
                net = ipaddress.ip_network(t, strict=False)
                if net.num_addresses > 1:
                    continue
            except ValueError:
                pass
            urls += _urls_for(t, ports)
        if not urls:
            return []

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("\n".join(urls))
            list_path = f.name

        # Perfil: basico foca no que importa (alto/critico, mais rapido);
        # completo cobre todas as severidades.
        profile = kwargs.get("profile") or "full"
        severity = "high,critical" if profile == "basic" else "low,medium,high,critical"
        args = [
            "nuclei", "-l", list_path, "-silent", "-jsonl",
            "-severity", severity,
            "-rate-limit", "150", "-timeout", "8", "-retries", "1",
            "-disable-update-check",
        ]
        from app.collectors.proc import run_killable
        try:
            out = await run_killable(args, cancel_check=kwargs.get("cancel_check"),
                                     on_tick=kwargs.get("on_tick"),
                                     on_log=kwargs.get("on_log"))
        finally:
            with contextlib.suppress(OSError):
                os.unlink(list_path)
        if not out:  # None (nao iniciou) ou b"" (abortado)
            return []

        facts = []
        for line in out.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line:
                continue
            fact = _parse_line(line)
            if fact is not None:
                facts.append(fact)
        return facts
