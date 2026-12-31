"""Camada de IA isolada e provider-agnostica.

Contrato: a IA SO raciocina sobre fatos que os coletores ja provaram e
sobre o enriquecimento. Ela nunca inventa um fato, nunca "descobre" uma
porta. Entrada = fatos estruturados. Saida = avaliacao com confianca.

Sem ANTHROPIC_API_KEY, cai num stub deterministico para o sistema rodar
de ponta a ponta mesmo sem credencial.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from app.config import settings
from app.severity import apply_cvss_floor

SYSTEM_PROMPT = """Voce e um analista de seguranca ofensiva assistindo um pentester \
autorizado. Voce recebe FATOS ja coletados e enriquecidos sobre um alvo.

Regras inviolaveis:
- Raciocine APENAS sobre os fatos fornecidos. Nunca invente portas, versoes, \
CVEs ou respostas que nao estejam nos fatos.
- Se a evidencia for insuficiente, diga isso e baixe a confianca.
- Priorize por risco real: exposicao + explorabilidade (EPSS/KEV) + impacto.

Responda SOMENTE com um objeto JSON valido, sem texto ao redor, com as chaves:
  severity: "info"|"low"|"medium"|"high"|"critical"
  confidence: numero 0..1
  exploitability: string curta (como/por que seria exploravel, ou "n/a")
  risk_summary: string (1-2 frases para o relatorio executivo)
  recommendation: string curta (acao de remediacao)
"""


@dataclass
class AiAssessment:
    severity: str
    confidence: float
    exploitability: str
    risk_summary: str
    recommendation: str
    model: str = "stub"

    def to_dict(self) -> dict:
        return asdict(self)


def _coverage_assessment(fact: dict) -> AiAssessment:
    """Avaliacao determinista para fatos de COBERTURA/diagnostico (o que foi
    testado), NUNCA tratados como vulnerabilidade. Vale para stub e IA."""
    data = fact.get("data") or {}
    note = data.get("note") or "teste executado."
    found = int(data.get("found", 0) or 0)
    return AiAssessment(
        severity="info",
        confidence=0.9,
        exploitability="Cobertura de teste — não é uma vulnerabilidade.",
        risk_summary=("Cobertura do teste (o que foi verificado): " + note),
        recommendation=(
            "Nenhuma ação necessária: o resultado negativo é evidência de "
            "robustez do alvo para este vetor de ataque."
            if not found else
            "Veja os achados confirmados desta etapa, listados à parte."),
        model="cobertura",
    )


def _is_coverage(fact: dict) -> bool:
    data = fact.get("data") or {}
    return (data.get("kind") == "coverage"
            or (fact.get("service") or "") in ("diag",)
            or str(data.get("source") or "").endswith("_diag"))


def _stub_assessment(fact: dict, enrichment: dict) -> AiAssessment:
    """Heuristica deterministica usada quando nao ha chave de IA."""
    any_kev = enrichment.get("any_kev", False)
    max_epss = enrichment.get("max_epss", 0.0)
    kev_consulted = enrichment.get("kev_available", True)   # REQ-38
    epss_consulted = enrichment.get("epss_available", True)
    service = (fact.get("service") or "").lower()
    hint = (fact.get("data") or {}).get("severity_hint")
    _order = ["info", "low", "medium", "high", "critical"]

    if any_kev:
        sev = "critical"
    elif max_epss >= 0.5:
        sev = "high"
    elif service in {"telnet", "ftp", "smb", "rdp", "redis", "mongodb"}:
        sev = "medium"
    else:
        sev = "info"

    # Respeita a dica do coletor (ex: header ausente, cert vencido) se for mais alta.
    if hint in _order and _order.index(hint) > _order.index(sev):
        sev = hint

    # Confianca derivada da FORCA da evidencia (nao mais fixa em 0.4):
    data = fact.get("data") or {}
    source = data.get("source")
    has_cve = bool(data.get("cve_ids") or (fact.get("correlation") or {}).get("cve_ids"))
    has_cvss = bool(data.get("cvss") or (fact.get("correlation") or {}).get("max_cvss"))

    # REQ-36 (DEF-11): o stub NAO ignora o CVSS. Severidade no minimo a faixa do
    # CVE casado por versao (KEV -> critica). Antes, CVSS 8.8 sem IA virava info.
    _cvss_val = data.get("cvss") or (fact.get("correlation") or {}).get("max_cvss")
    sev, _ = apply_cvss_floor(sev, _cvss_val, any_kev)
    if any_kev:
        conf = 0.95                       # exploracao ativa confirmada (KEV)
    elif source == "nuclei":
        conf = 0.90                       # template do nuclei casou diretamente
    elif has_cve and has_cvss:
        conf = 0.85                       # versao -> CVE (vulners/nmap)
    elif has_cve:
        conf = 0.70
    elif max_epss >= 0.5:
        conf = 0.75
    elif hint in ("high", "critical"):
        conf = 0.65                       # dica forte do coletor
    elif service in {"telnet", "ftp", "smb", "rdp", "redis", "mongodb", "http", "https"}:
        conf = 0.60                       # servico exposto, com banner
    else:
        conf = 0.50

    # Resumo de risco: para servicos de REDE (porta aberta) descreve a exposicao;
    # para achados web/exploracao/conteudo (sem porta) usa o TITULO do achado, que
    # ja e' descritivo — evita o confuso "Servico content exposto em host:None".
    port = fact.get("port")
    title = (fact.get("title") or "").strip()
    note = (data.get("note") or "").strip()
    if port:
        risk_summary = (f"Servico {service or 'desconhecido'} exposto em "
                        f"{fact.get('target')}:{port}.")
    else:
        risk_summary = note or title or f"Exposicao detectada em {fact.get('target')}."
    return AiAssessment(
        severity=sev,
        confidence=conf,
        exploitability=(
            "Explorado ativamente (KEV)." if any_kev
            else f"EPSS max={max_epss:.2f}." if max_epss
            # REQ-38: fonte fora do ar NAO vira "nao explorado" em silencio.
            else "KEV nao consultado (fonte indisponivel); explorabilidade nao avaliada."
                 if has_cve and not kev_consulted
            # REQ-36: nunca dizer "sem CVE" quando HA CVE casado.
            else "CVE associado por versao; avaliar exploracao." if has_cve
            else "KEV/EPSS nao consultados (fonte indisponivel)."
                 if not kev_consulted and not epss_consulted
            else "Sem CVE associado; exposicao/observacao de superficie."
        ),
        risk_summary=risk_summary,
        recommendation="Revisar exposicao, restringir acesso e atualizar o servico.",
        model="stub",
    )


IMPLICATIONS_PROMPT = """Voce e um analista de seguranca senior redigindo a secao \
de IMPLICACOES de um relatorio profissional de analise de vulnerabilidades e \
pentest, para um publico executivo do cliente.

Voce recebe um JSON com os ACHADOS reais da avaliacao (contagens por severidade, \
vulnerabilidades exploradas, sinais presentes como credenciais fracas, injecao, \
IDOR/BOLA, arquivos sensiveis, APIs expostas, e-mails expostos, CVEs) e bullets \
deterministicos de apoio.

REGRAS INVIOLAVEIS:
- Baseie-se SOMENTE nos achados fornecidos. NUNCA invente vulnerabilidades, CVEs, \
tecnologias ou impactos que nao tenham base nos dados.
- Mantenha EXATAMENTE as quatro dimensoes: confidencialidade, integridade, \
disponibilidade e privacidade.
- Para cada dimensao, 1 a 3 frases, tom profissional e objetivo, focado no risco \
de negocio e no que um atacante poderia obter (alem do que ja foi explorado).
- Mencione a LGPD apenas quando houver indicio de dados pessoais/e-mails expostos.
- NUNCA afirme que houve teste ou risco de negacao de servico (DoS) comprovado: \
DoS esta FORA do escopo; no maximo mencione que software vulneravel PODERIA afetar \
a continuidade, sem afirmar teste de DoS.
- Se a evidencia for fraca para uma dimensao, declare o risco como residual, sem \
exagerar.

Responda SOMENTE com um objeto JSON valido, sem texto ao redor, com as chaves:
  confidencialidade, integridade, disponibilidade, privacidade (todas strings).
"""


class AiAnalyst:
    """Fachada unica para o resto do sistema. Trocar de provider mora aqui."""

    def __init__(self) -> None:
        self._client = None
        self._key = None

    def _get_client(self):
        """Cria/recria o cliente conforme a chave ATUAL (pode vir do painel)."""
        key = settings.anthropic_api_key or ""
        if not key:
            self._client = None
            self._key = ""
            return None
        if self._client is None or self._key != key:
            from anthropic import AsyncAnthropic
            self._client = AsyncAnthropic(api_key=key)
            self._key = key
        return self._client

    async def write_implications(self, context: dict) -> dict | None:
        """Redige as 4 dimensoes de IMPLICACOES a partir dos achados (seguindo as
        regras). Retorna dict com as 4 chaves, ou None (sem chave de IA / erro /
        resposta invalida) para o relatorio cair no texto deterministico."""
        client = self._get_client()
        if client is None:
            return None
        import json as _json
        keys = ("confidencialidade", "integridade", "disponibilidade", "privacidade")
        try:
            msg = await client.messages.create(
                model=settings.ai_model, max_tokens=900,
                system=IMPLICATIONS_PROMPT,
                messages=[{"role": "user",
                           "content": _json.dumps(context, ensure_ascii=False)}],
            )
            text = "".join(b.text for b in msg.content if b.type == "text")
            data = _json.loads(text)
            if all(isinstance(data.get(k), str) and data[k].strip() for k in keys):
                return {k: data[k].strip() for k in keys}
        except Exception:  # noqa: BLE001  nunca derruba o relatorio
            return None
        return None

    async def assess(self, fact: dict, enrichment: dict) -> AiAssessment:
        # Fatos de cobertura/diagnostico nunca viram "vulnerabilidade": recebem
        # uma avaliacao informativa clara, sem passar pela IA.
        if _is_coverage(fact):
            return _coverage_assessment(fact)
        client = self._get_client()
        if client is None:
            return _stub_assessment(fact, enrichment)

        payload = json.dumps(
            {"fact": fact, "enrichment": enrichment}, ensure_ascii=False
        )
        try:
            msg = await client.messages.create(
                model=settings.ai_model,
                max_tokens=1024,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": payload}],
            )
            text = "".join(
                block.text for block in msg.content if block.type == "text"
            )
            data = json.loads(text)
            return AiAssessment(
                severity=data.get("severity", "info"),
                confidence=float(data.get("confidence", 0.5)),
                exploitability=data.get("exploitability", "n/a"),
                risk_summary=data.get("risk_summary", ""),
                recommendation=data.get("recommendation", ""),
                model=settings.ai_model,
            )
        except Exception:
            # Falha de IA nunca derruba o pipeline: degrada pro stub.
            return _stub_assessment(fact, enrichment)


analyst = AiAnalyst()
