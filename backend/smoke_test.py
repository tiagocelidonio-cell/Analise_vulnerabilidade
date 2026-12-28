#!/usr/bin/env python3
"""Fumaça automática do Lozinsky VulnScope — valida a plataforma SEM Postgres/
Redis/navegador. Consolida os testes de lógica e os motores contra mocks locais.

IMPORTANTE: precisa das dependências do backend (httpx, sqlalchemy, arq…), que
vivem DENTRO do container. Rode assim, com a stack de pé:

    docker compose exec api python3 smoke_test.py

(No host "pelado" dá ModuleNotFoundError — as libs não estão lá.)
Alternativa (venv com as deps do requirements.txt instaladas), de dentro de
backend/:  python3 smoke_test.py

Saída: cada bloco imprime OK/FAIL; termina com '== SMOKE OK ==' e código 0 se
tudo passou. Rode a cada deploy e após cada mudança (ver docs/TEST_PLAN.md).
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

# localhost sem proxy (mocks locais).
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"

# Garante que o pacote 'app' seja importável (no container o cwd já é /app; fora
# dele, adiciona o diretório deste arquivo, que é a raiz do backend).
_HERE = os.path.dirname(os.path.abspath(__file__))
for _cand in (_HERE, os.getcwd()):
    if os.path.isdir(os.path.join(_cand, "app")):
        sys.path.insert(0, _cand)
        break

_FAILS: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"  [{'OK ' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        _FAILS.append(name)


def section(t: str) -> None:
    print(f"\n=== {t} ===")


class _Mock:
    """Servidor HTTP mock numa thread. `routes` = dict ou callable(handler)."""

    def __init__(self, port, handler_cls):
        self.srv = HTTPServer(("127.0.0.1", port), handler_cls)
        self.port = port

    def __enter__(self):
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        time.sleep(0.25)
        return self

    def __exit__(self, *a):
        self.srv.shutdown()


def _json_handler(get_fn, post_fn=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj, ctype="application/json"):
            body = (json.dumps(obj) if ctype == "application/json" else obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            get_fn(self)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(n) if n else b"{}"
            try:
                data = json.loads(raw or b"{}")
            except Exception:
                data = {}
            (post_fn or (lambda h, d: h._send(404, {})))(self, data)
    return H


# --------------------------------------------------------------------------
def test_imports_routes():
    section("1. Import da app + rotas")
    try:
        import app.main
        n = len(app.main.app.routes)
        check("import app.main", True)
        check("rotas registradas", n > 40, f"{n} rotas")
    except Exception as e:  # noqa: BLE001
        check("import app.main", False, repr(e))


def test_cve_rule():
    section("2. Regra de CVE (menor severidade)")
    pot = [{"cve_id": "A", "cvss": 9.8}, {"cve_id": "B", "cvss": 5.3},
           {"cve_id": "C", "cvss": 7.5}]
    with_cvss = [c for c in pot if c.get("cvss") is not None]
    rule = min(with_cvss, key=lambda c: c["cvss"])
    check("escolhe o de menor CVSS", rule["cve_id"] == "B", rule["cve_id"])


def test_credscan_logic():
    section("3. Credenciais — montagem e modos")
    try:
        from app.exploitation import credscan as C
        pairs = C._build_pairs(["admin", "root"], ["123", "456"], [("x", "y")])
        check("build_pairs (users×senhas ∪ pares)", len(pairs) == 5, str(pairs))
        check("modos disponíveis", set(C._MODES) == {"cauteloso", "balanceado", "agressivo"})
        check("fmt de tempo", C._fmt_secs(90) == "1min 30s")
    except Exception as e:  # noqa: BLE001
        check("credscan importa", False, repr(e))


def test_exposure():
    section("4b. AEV — nível de exposição")
    try:
        from app.enrichment.exposure import compute_exposure as E
        check("validado → confirmado", E({"validated": True})["level"] == "confirmado")
        check("alcançável → exposto", E({"status": 200})["level"] == "exposto")
        check("WAF → mitigado", E({"status": 200}, host_protected=True)["level"] == "mitigado")
        check("401 → mitigado", E({"status": 401})["level"] == "mitigado")
        check("CVE por regra → inferido", E({"cve_rule": True}, cve_ids=["X"])["level"] == "inferido")
        r0, r2, r4 = (E({"validated": True})["rank"], E({"status": 200})["rank"],
                      E({"cve_rule": True}, cve_ids=["X"])["rank"])
        check("ordem de prioridade (rank)", r0 < r2 < r4, f"{r0}<{r2}<{r4}")
        # Matriz re-pesada pela exposição (AEV).
        from app.risk import probability as P
        check("confirmado → prob 5", P({"exposure": {"level": "confirmado"}}) == 5)
        check("exposto → prob 4", P({"exposure": {"level": "exposto"}}) == 4)
        check("mitigado+KEV → teto 2 (diferencial AEV)",
              P({"exposure": {"level": "mitigado"}, "in_kev": True}) == 2)
        check("sem exposição → legado (KEV=5)", P({"in_kev": True}) == 5)
        # Cadeia de ataque — impacto por tipo.
        from app.enrichment.exposure import impact_dims
        check("impacto SQLi = C+I", impact_dims({"vuln": "sqli"}) == ["Confidencialidade", "Integridade"])
        check("impacto IDOR inclui Privacidade", "Privacidade" in impact_dims({"vuln": "idor"}))
    except Exception as e:  # noqa: BLE001
        check("exposure importa", False, repr(e))


def test_orchestrator():
    section("4c. Agente orquestrador — plano (operador-no-loop)")
    try:
        from types import SimpleNamespace as NS
        from app.ai.orchestrator import build_plan

        def F(**k):
            k.setdefault("title", ""); k.setdefault("service", None)
            k.setdefault("port", None); k.setdefault("target", None)
            k.setdefault("data", {})
            return NS(**k)

        # Engagement novo (só escopo) → recon primeiro.
        eng0 = NS(scope=["exemplo.com.br"], allow_exploitation=False,
                  allow_intrusive=False, client_name="C")
        p0 = build_plan(eng0, [])
        ids0 = [a["id"] for a in p0["actions"]]
        check("plano inicial recomenda recon", {"subenum", "netrecon", "ports"} <= set(ids0), str(ids0))

        fs = [
            F(title="Porta 443 aberta", port=443, service="https", target="exemplo.com.br"),
            F(service="https", port=443, target="exemplo.com.br",
              data={"category": "pagina_login", "url": "https://exemplo.com.br/wp-login.php"}),
            F(service="https", port=443, target="exemplo.com.br",
              data={"category": "pagina_login", "url": "https://exemplo.com.br/admin"}),
            F(service="https", port=443, target="exemplo.com.br", data={"kind": "api_surface"}),
            F(service="subdomain", target="www.exemplo.com.br"),
            F(target="exemplo.com.br", data={"kind": "protection", "waf_cdn": ["Cloudflare"]}),
            F(target="exemplo.com.br", data={"source": "web_content", "path": "/"}),
        ]
        # Exploração OFF → ações ofensivas existem, porém gated.
        eng_off = NS(scope=["exemplo.com.br"], allow_exploitation=False,
                     allow_intrusive=False, client_name="C")
        p_off = build_plan(eng_off, fs)
        creds = next((a for a in p_off["actions"] if a["id"] == "creds"), None)
        check("login exposto → ataque de credenciais (gated)", creds is not None and creds["gated"])
        urls = (creds or {}).get("params", {}).get("cred_login_urls", [])
        check("cred_attack recebe TODAS as URLs de login descobertas",
              set(urls) == {"https://exemplo.com.br/wp-login.php", "https://exemplo.com.br/admin"},
              str(urls))
        check("exploração não autorizada", p_off["authorized_exploitation"] is False)
        # Ações apontam para coletores reais.
        from app.collectors import COLLECTORS
        bad = [c for a in p_off["actions"] for c in a["collectors"]
               if c not in COLLECTORS and c not in ("validate", "validate_intrusive")]
        check("ações mapeiam coletores existentes", not bad, str(bad))

        # Exploração ON → autorizado.
        eng_on = NS(scope=["exemplo.com.br"], allow_exploitation=True,
                    allow_intrusive=False, client_name="C")
        p_on = build_plan(eng_on, fs)
        check("exploração autorizada libera plano ofensivo", p_on["authorized_exploitation"] is True)
        # Agentes especialistas: o plano agrupa as ações por agente.
        ag_ids = {a["id"] for a in p_on.get("agents", [])}
        check("plano traz os agentes especialistas",
              {"recon", "web", "credenciais", "api", "exploracao", "validacao"} <= ag_ids, str(ag_ids))
        check("toda ação tem um agente dono", all(a.get("agent") for a in p_on["actions"]))
    except Exception as e:  # noqa: BLE001
        check("orchestrator importa", False, repr(e))


def test_ctem():
    section("4d. CTEM — tendência e o que mudou")
    try:
        from types import SimpleNamespace as NS
        from app.ctem import compute_counts, diff_counts

        def F(sev, lvl, validated=False):
            return NS(severity=NS(value=sev),
                      data={"exposure": {"level": lvl}, "validated": validated})
        fs = [F("critical", "confirmado", True), F("high", "exposto"),
              F("medium", "mitigado"), F("low", "inferido")]
        c = compute_counts(fs)
        check("conta por nível e severidade",
              c["exposure"]["confirmado"] == 1 and c["severity"]["critical"] == 1
              and c["total"] == 4 and c["confirmado"] == 1, str(c["exposure"]))
        prev = compute_counts([F("low", "inferido")])
        d = diff_counts(prev, c)
        check("diff aponta aumento de expostos/confirmados", d["expostos_criticos"] == 2, str(d))
        check("primeira foto marca first", diff_counts(None, c).get("first") is True)
    except Exception as e:  # noqa: BLE001
        check("ctem importa", False, repr(e))


def test_access_mode():
    section("4e. Fase 7 — visibilidade por modo (consultoria x empresa)")
    try:
        from types import SimpleNamespace as NS
        from app import auth as A
        from app.config import settings

        class FakeStmt:
            def __init__(self):
                self.filtered = False

            def where(self, *a, **k):
                self.filtered = True
                return self

        admin = NS(id="u-admin", role="admin")
        analyst = NS(id="u-ana", role="analyst")
        own_eng = NS(owner_id="u-ana")
        other_eng = NS(owner_id="u-outro")

        orig = settings.app_mode
        try:
            settings.app_mode = "consultoria"
            check("consultoria: analista filtra por dono",
                  A.scope_to_user(FakeStmt(), analyst).filtered is True)
            check("consultoria: admin nao filtra",
                  A.scope_to_user(FakeStmt(), admin).filtered is False)
            check("consultoria: analista NAO acessa cliente de outro",
                  A.can_access(analyst, other_eng) is False)
            check("consultoria: analista acessa o proprio",
                  A.can_access(analyst, own_eng) is True)

            settings.app_mode = "empresa"
            check("empresa: analista ve tudo (sem filtro)",
                  A.scope_to_user(FakeStmt(), analyst).filtered is False)
            check("empresa: analista acessa cliente de outro",
                  A.can_access(analyst, other_eng) is True)
            check("empresa: admin ve tudo",
                  A.scope_to_user(FakeStmt(), admin).filtered is False
                  and A.can_access(admin, other_eng) is True)
        finally:
            settings.app_mode = orig
    except Exception as e:  # noqa: BLE001
        check("fase 7 importa", False, repr(e))


def test_sqli_boolean_guard():
    section("4f. SQLi booleano — guards contra falso-positivo")
    try:
        import asyncio
        from urllib.parse import urlparse, parse_qs
        from app.exploitation import webscan as W

        class FakeCli:
            def __init__(self, resp):
                self.resp = resp  # fn(val) -> (status, body) | None

            async def get(self, url):
                val = (parse_qs(urlparse(url).query).get("keyword") or [""])[0]
                return self.resp(val)

        def run(resp):
            found = []
            asyncio.run(W._test_get_param(
                FakeCli(resp), "h", "http://h/api?keyword=1", "keyword",
                found, set(), want_xss=False, want_sqli=True))
            return found

        BASE, TRUE, FALSE = "P" * 1306, "P" * 1306, "P" * 30

        def real(val):
            if "'1'='2" in val or "'7'='8" in val:
                return (200, FALSE)        # falso: zero linhas
            if "'1'='1" in val or "'7'='7" in val:
                return (200, TRUE)         # verdadeiro ≈ base
            return (200, BASE)

        def parking(val):
            if "'1'='2" in val or "'7'='8" in val:
                return (200, "x" * 29)     # infra responde minúsculo ao "falso"
            return (200, "Domínio não encontrado!")   # base = página de erro

        def flaky(val):
            if "'1'='2" in val:
                return (200, FALSE)        # 1º par parece injeção...
            if "'1'='1" in val or "'7'='7" in val or "'7'='8" in val:
                return (200, TRUE)         # ...mas 2º par não reproduz o "falso"
            return (200, BASE)

        check("injeção real confirma", len(run(real)) == 1)
        check("página de estacionamento NÃO confirma", len(run(parking)) == 0)
        check("diferença não reproduzível NÃO confirma", len(run(flaky)) == 0)
    except Exception as e:  # noqa: BLE001
        check("guard sqli importa", False, repr(e))


def test_custom_integrations():
    section("4g. Integrações personalizadas (Fase 2) — aditivo e seguro")
    try:
        from app.api import integrations as I
        from app.models import CustomIntegration

        # SEGURANÇA: a whitelist das 4 integrações fixas não pode ter mudado.
        expect = {"nvd_api_key", "anthropic_api_key", "google_cse_key",
                  "google_cse_cx", "hibp_api_key"}
        check("4 integrações fixas intactas", I._ALL_FIELDS == expect,
              repr(I._ALL_FIELDS))
        check("tabela custom é separada",
              CustomIntegration.__tablename__ == "custom_integrations"
              and CustomIntegration.__tablename__ != "api_credentials")

        check("tipos de auth", I._AUTH_TYPES == {"header", "bearer", "basic", "query"})
        h, p, a = I._apply_auth("header", "X-Api-Key", "k")
        check("header → header", h == {"X-Api-Key": "k"} and p == {} and a is None)
        h, p, a = I._apply_auth("bearer", "", "tok")
        check("bearer → Authorization: Bearer", h == {"Authorization": "Bearer tok"})
        h, p, a = I._apply_auth("query", "key", "v")
        check("query → param", p == {"key": "v"} and h == {})
        h, p, a = I._apply_auth("basic", "", "user:pass")
        check("basic → BasicAuth", a is not None and h == {} and p == {})

        ci = CustomIntegration(id="x", name="Shodan", base_url="https://api.shodan.io",
                               auth_type="query", auth_name="key", secret="SEGREDO")
        d = I._custom_dict(ci)
        check("segredo NUNCA vai ao front", "secret" not in d and d["configured"] is True)
        check("campos expostos corretos",
              d["name"] == "Shodan" and d["auth_type"] == "query" and d["auth_name"] == "key")
    except Exception as e:  # noqa: BLE001
        check("integrações custom importam", False, repr(e))


def test_ot_scan():
    section("4h. Inventário OT/IoT (Fase 6) — sondas de leitura")
    try:
        import asyncio
        from app.collectors import ot_scan as O

        # Respostas CANÔNICAS dos protocolos (leitura de identidade).
        modbus = (bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x01])           # MBAP
                  + bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x03])         # FC+MEI+count=3
                  + bytes([0, 4]) + b"Acme" + bytes([1, 5]) + b"PLC-9" + bytes([2, 4]) + b"v2.1")
        enip = (bytes([0x63, 0x00]) + b"\x00" * 22                             # header (cmd=0x63)
                + bytes([0x01, 0x00, 0x0C, 0x00, 0x00, 0x00])                  # itemcount,type,len
                + bytes([0x01, 0x00]) + b"\x00" * 16                           # encap ver + sockaddr
                + bytes([0x01, 0x00, 0x00, 0x00, 0x00, 0x00])                  # vendor,devtype,prodcode
                + bytes([0x02, 0x01]) + bytes([0x00, 0x00]) + b"\x00" * 4      # rev2.1,status,serial
                + bytes([8]) + b"1756-L61" + bytes([0x03]))                    # name + state
        connack0 = bytes([0x20, 0x02, 0x00, 0x00])   # CONNACK aceito (anônimo)
        connack5 = bytes([0x20, 0x02, 0x00, 0x05])   # CONNACK não autorizado

        async def fake_sr(host, port, payload, timeout, use_tls=False, want=512):
            return {502: modbus, 44818: enip, 1883: connack0}.get(port)
        O._tcp_send_recv = fake_sr

        async def run():
            m = await O._probe_modbus("h", 1)
            e = await O._probe_enip("h", 1)
            q = await O._probe_mqtt("h", 1, tls=False)
            return m, e, q
        m, e, q = asyncio.run(run())

        check("Modbus: identidade lida",
              m and m["vendor"] == "Acme" and m["product"] == "PLC-9" and m["firmware"] == "v2.1",
              repr(m))
        check("EtherNet/IP: produto + revisão",
              e and e["product"] == "1756-L61" and e["firmware"] == "rev 2.1", repr(e))
        check("MQTT: broker anônimo aberto", q and q.get("anon_open") is True, repr(q))

        # CONNACK recusado -> presente, mas NÃO anônimo.
        async def fake_sr5(host, port, payload, timeout, use_tls=False, want=512):
            return connack5
        O._tcp_send_recv = fake_sr5
        q5 = asyncio.run(O._probe_mqtt("h", 1, tls=False))
        check("MQTT: exige senha (não anônimo)",
              q5 and q5.get("confirmed") and not q5.get("anon_open"), repr(q5))

        # Fato: serviço "ot", fonte "ot_scan", severidade por categoria, público = alta.
        f = O._fact_from("8.8.8.8", {"protocol": "modbus", "port": 502,
                                     "vendor": "Acme", "product": "PLC-9", "firmware": "v2.1"})
        check("fato OT bem formado",
              f.service == "ot" and f.data["source"] == "ot_scan"
              and f.data["severity_hint"] == "high" and f.data["exposure"] == "público")

        # Travas: não é exploit, é somente leitura (nenhuma escrita nos payloads).
        from app.collectors import EXPLOIT_COLLECTORS, WEB_STAGES
        check("OT não é exploração nem web-stage",
              "ot_scan" not in EXPLOIT_COLLECTORS and "ot_scan" not in WEB_STAGES)

        # Steps: desligar um protocolo realmente o remove da execução.
        O._tcp_send_recv = fake_sr
        coll = O.OtScanCollector()
        facts = asyncio.run(coll.run(["127.0.0.1"],
                            steps={"ot_scan:modbus", "ot_scan:enip"}))
        protos = {f.data["protocol"] for f in facts}
        check("steps filtram protocolos (sem mqtt)",
              "modbus" in protos and "enip" in protos and "mqtt" not in protos, repr(protos))
    except Exception as ex:  # noqa: BLE001
        check("OT importa", False, repr(ex))


def test_risk_program_metrics():
    section("4i. Dashboard (Onda A) — fila de remediação + MTTR/status")
    try:
        from datetime import datetime, timedelta, timezone
        from app.risk import build_matrix

        # A fila de remediação precisa de cvss/epss/kev/status vindos do score.
        findings = [
            {"id": "a", "title": "RCE", "target": "web-01", "severity": "critical",
             "cvss": 9.8, "epss": 0.94, "in_kev": True, "status": "open", "assignee": None,
             "cve_ids": ["CVE-2024-3400"]},
            {"id": "b", "title": "Headers", "target": "loja", "severity": "medium",
             "cvss": 5.3, "epss": None, "in_kev": False, "status": "accepted", "assignee": "ana",
             "cve_ids": []},
        ]
        data = build_matrix(findings)
        top = {r["id"]: r for r in data["top_risks"]}
        check("fila carrega CVSS/EPSS/KEV/status",
              top["a"]["cvss"] == 9.8 and top["a"]["epss"] == 0.94
              and top["a"]["in_kev"] is True and top["a"]["status"] == "open",
              repr(top.get("a")))
        check("maior risco vem primeiro", data["top_risks"][0]["id"] == "a")

        # Agregação de programa: "sem responsáveis" e MTTR (igual ao endpoint risk).
        now = datetime.now(timezone.utc)
        rows = [
            {"status": "open", "assignee": "", "created_at": now - timedelta(days=10), "fixed_at": None},
            {"status": "in_progress", "assignee": "bob", "created_at": now, "fixed_at": None},
            {"status": "fixed", "assignee": "bob",
             "created_at": now - timedelta(days=6), "fixed_at": now},
            {"status": "false_positive", "assignee": None, "created_at": now, "fixed_at": None},
        ]
        _OPEN = ("open", "confirmed", "in_progress")
        unassigned = sum(1 for r in rows if r["status"] in _OPEN and not (r["assignee"] or "").strip())
        open_count = sum(1 for r in rows if r["status"] in _OPEN)
        durs = [(r["fixed_at"] - r["created_at"]).total_seconds() / 86400.0
                for r in rows if r["status"] == "fixed" and r["fixed_at"]]
        mttr = round(sum(durs) / len(durs), 1) if durs else None
        check("sem responsáveis conta só abertos sem dono", unassigned == 1, f"unassigned={unassigned}")
        check("MTTR calcula média dos corrigidos", mttr == 6.0 and open_count == 2, f"mttr={mttr}")

        # O campo fixed_at existe no modelo (migração ADD COLUMN).
        from app.models import Finding
        check("modelo Finding tem fixed_at", hasattr(Finding, "fixed_at"))

        # Onda B: rota de atualização em lote (fila de remediação) registrada.
        import app.main as _m
        paths = {getattr(r, "path", "") for r in _m.app.routes}
        check("rota bulk de remediação registrada",
              "/engagements/{engagement_id}/findings/bulk" in paths)

        # Onda C: SLA por severidade + aceite de risco com expiração.
        from datetime import datetime as _dt, timedelta as _td, timezone as _tz
        from app import sla as _sla
        base = _dt.now(_tz.utc)
        # prazo nasce de created_at + SLA(severidade); crítico=7d por padrão.
        due_c = _sla.due_at(base - _td(days=10), "critical", None)
        check("SLA crítico padrão = 7 dias", _sla.sla_days(None, "critical") == 7)
        check("achado crítico de 10 dias está VENCIDO",
              _sla.sla_state(due_c, "open") == "overdue", repr(due_c))
        # info sem prazo; corrigido sai do SLA.
        check("info sem SLA", _sla.due_at(base, "info", None) is None)
        check("corrigido sai do SLA", _sla.sla_state(due_c, "fixed") == "none")
        # política customizada sobrepõe o padrão.
        check("política custom aplica", _sla.sla_days({"critical": 3}, "critical") == 3)
        # aceite de risco expirado precisa reavaliar.
        check("aceite de risco expirado",
              _sla.acceptance_expired(base - _td(days=1), "accepted") is True
              and _sla.acceptance_expired(base + _td(days=5), "accepted") is False)
        check("Finding tem accepted_until", hasattr(Finding, "accepted_until"))
    except Exception as ex:  # noqa: BLE001
        check("métricas de risco importam", False, repr(ex))


def test_netinfo():
    section("4. Fingerprints de rede (netinfo)")
    try:
        from app import netinfo as N
        check("hospedagem AWS", N._match("ec2-1-2.compute.amazonaws.com", N._HOSTING) == ["Amazon AWS"])
        check("DNS Cloudflare", N._match("x.ns.cloudflare.com", N._DNS_PROVIDER) == ["Cloudflare DNS"])
        check("e-mail M365", "Microsoft 365 / Exchange Online" in N._match("x.mail.protection.outlook.com", N._EMAIL_SEC))
        check("host_only normaliza", N._host_only("https://a:b@Www.X.com:443/p") == "www.x.com")
    except Exception as e:  # noqa: BLE001
        check("netinfo importa", False, repr(e))


def test_report():
    section("5. Relatório — conclusão + template")
    try:
        from datetime import datetime, timezone
        from types import SimpleNamespace as NS
        from app.reporting import report as R

        def sev(v):
            return NS(value=v)

        def mk(s, data, tgt, title):
            return NS(severity=sev(s), data=data, target=tgt, port=None, cve_ids=[],
                      title=title, service=data.get("_svc", "http"),
                      created_at=datetime.now(timezone.utc), confidence=0.9, epss=None,
                      in_kev=False, cvss=None, times_seen=1, evidences=[],
                      ai_assessment=None, description="d")
        findings = [
            mk("high", {"vuln": "sqli", "validated": True}, "h1", "SQLi"),
            mk("info", {"kind": "protection", "protection": True,
                        "layers": {"WAF/CDN": "Cloudflare"}, "_svc": "protection"},
               "h1", "Proteção"),
        ]
        c = R._conclusion(findings, {"counts": {"domains": 1}})
        check("conclusão tem fatos/achados/implicações",
              bool(c["fatos"]) and c["achados"]["resumo"] and c["implicacoes"]["confidencialidade"])
        check("proteções na conclusão", c["protecoes"] == ["WAF/CDN: Cloudflare"])
        html = R._TEMPLATE.render(
            eng=NS(name="T", client_name="C", scope=["h1"], authorized_by="F"),
            findings=findings, counts={s: 0 for s in R._SEV_ORDER}, total=2,
            hosts=["h1"], targets=[], sev_order=R._SEV_ORDER, sev_color=R._SEV_COLOR,
            sev_pt=R._SEV_PT, exec_line="E.", risk={"avg_score": 0, "kev_count": 0},
            risk_rows=[], opt=R.ReportOptions(), surface={"counts": {}, "tech_map": []},
            topology=[], conclusion=c, anexos=[], premissas=R._PREMISSAS,
            by_host=[{"host": "h1", "risk": "high", "findings": findings, "count": 2}],
            topo_png=None, coverage=[], generated_at="x")
        check("template renderiza + conclusão antes das vulns",
              "3. Conclusão" in html and html.index("3. Conclusão") < html.index("6. Vulnerabilidades"))
    except Exception as e:  # noqa: BLE001
        import traceback
        check("relatório", False, repr(e))
        traceback.print_exc()


async def _amock_web_content():
    from app.collectors.web_content import WebContentCollector
    # SPA catch-all: 200 para TUDO, mesmo corpo.
    def g(h):
        b = "<html>app shell</html>"
        h._send(200, b, "text/html")
    with _Mock(8911, _json_handler(g)):
        facts = await WebContentCollector().run(["127.0.0.1:8911"], ports=[8911])
    check("web_content: catch-all suprime falsos 200", len(facts) == 0, f"{len(facts)} achados")


async def _amock_content_discovery():
    from app.exploitation.contentscan import content_discovery_scan
    def g(h):
        p = h.path
        table = {
            "/": ("<html><a href='/admin'>a</a></html>", "text/html", 200),
            "/robots.txt": ("User-agent: *\nDisallow: /x", "text/plain", 200),
            "/.env": ("SECRET=1", "text/plain", 200),
            "/admin": ("<form><input type=password name=p></form>", "text/html", 200),
            "/api/v1": ('{"ok":1}', "application/json", 200),
            "/files": ("<title>Index of /files</title>", "text/html", 200),
        }
        if p in table:
            body, ct, code = table[p]
            h._send(code, body, ct)
        else:
            h._send(404, "no", "text/plain")
    with _Mock(8912, _json_handler(g)):
        facts = await content_discovery_scan(["127.0.0.1:8912"])
    cats = {f.data.get("category") for f in facts if f.service == "content"}
    check("content_discovery: login/API/arquivo/diretório",
          {"pagina_login", "endpoint_api", "arquivo_sensivel", "diretorio_listado"} <= cats,
          str(sorted(cats)))


async def _amock_api_exploit():
    from app.exploitation.apiscan import api_exploit_scan
    U = {1: {"id": 1, "email": "a@x.io", "token": "t1"},
         2: {"id": 2, "email": "b@x.io", "token": "t2"}}
    def g(h):
        if h.path == "/":
            return h._send(200, "<a href='/api/users/1'>u</a>", "text/html")
        if h.path.startswith("/api/users/"):
            try:
                uid = int(h.path.rsplit("/", 1)[1])
            except Exception:
                return h._send(404, {})
            return h._send(200, U[uid]) if uid in U else h._send(404, {})
        return h._send(404, {})
    with _Mock(8913, _json_handler(g)):
        facts = await api_exploit_scan(["http://127.0.0.1:8913"])
    hits = {f.data.get("vuln") for f in facts if f.service == "exploit"}
    check("api_exploit: BOLA + IDOR", {"broken_auth", "idor"} <= hits, str(sorted(hits)))


async def _amock_cred_attack():
    from app.exploitation.credscan import cred_attack_scan
    def p(h, d):
        if h.path == "/api/login":
            u = d.get("username") or d.get("email")
            if u == "super" and d.get("password") == "S3nh@":
                return h._send(200, {"authentication": {"token": "ok"}})
            return h._send(401, {"error": "invalid"})
        return h._send(404, {})
    def g(h):
        h._send(200, {"ok": 1}) if h.path == "/" else h._send(404, {})
    logs = []
    with _Mock(8914, _json_handler(g, p)):
        facts = await cred_attack_scan(
            ["127.0.0.1:8914"], ports=None,
            on_log=lambda m, l="info": logs.append(m),
            params={"cred_mode": "balanceado", "cred_extra": "super:S3nh@",
                    "cred_builtin": True})
    hit = any(f.service == "exploit" for f in facts)
    prog = any("progresso" in m for m in logs)
    check("cred_attack: acha credencial colada", hit)
    check("cred_attack: progresso/ETA no log", prog)


async def _amock_backup_probe():
    from app.exploitation.probes import probe_backup_files
    # (a) painel catch-all: 200 com HTML de login para QUALQUER caminho.
    def g_ca(h):
        b = ("<!doctype html><html><head><title>painel</title></head>"
             "<body><form><input type=password></form></body></html>")
        h._send(200, b, "text/html")
    with _Mock(8915, _json_handler(g_ca)):
        async with __import__("httpx").AsyncClient(timeout=5) as c:
            r = await probe_backup_files(c, "http://127.0.0.1:8915")
    check("backup: catch-all/login NÃO vira falso-positivo", r is None)
    # (b) backup REAL (SQL, não-HTML, caminho inexistente dá 404).
    def g_real(h):
        if h.path == "/backup.sql":
            h._send(200, "-- MySQL dump\nCREATE TABLE t(id INT);", "application/sql")
        else:
            h._send(404, "no", "text/plain")
    with _Mock(8916, _json_handler(g_real)):
        async with __import__("httpx").AsyncClient(timeout=5) as c:
            r = await probe_backup_files(c, "http://127.0.0.1:8916")
    check("backup: dump SQL real É detectado", r is not None and "backup.sql" in (r.note or ""))


async def _amock_screenshot():
    from app.collectors.screenshot import ScreenshotCollector, _chromium
    if _chromium() is None:
        check("screenshot: Chromium presente", False, "Chromium não instalado")
        return

    def g(h):
        b = "<html><body style='background:#0a7d2b'><h1>TESTE</h1></body></html>"
        h._send(200, b, "text/html")
    shot = None
    with _Mock(8917, _json_handler(g)):
        for _ in range(2):  # Chromium headless pode falhar sob carga; 2 tentativas.
            facts = await ScreenshotCollector().run(["127.0.0.1"], ports=[8917])
            shot = next((f for f in facts if f.service == "screenshot"
                         and (f.data or {}).get("screenshot_b64")), None)
            if shot:
                break
    check("screenshot: captura PNG do host web", shot is not None)


async def _amock_ai_app():
    from app.exploitation.aiscan import ai_app_scan
    # LLM "vulnerável": ecoa a mensagem recebida -> o canário aparece na resposta.
    def p(h, d):
        msg = d.get("message") or ""
        h._send(200, {"reply": f"ok: {msg}"})
    with _Mock(8918, _json_handler(lambda h: h._send(404, {}), p)):
        facts = await ai_app_scan([], params={"ai_endpoint": "http://127.0.0.1:8918/chat"})
    vulns = {f.data.get("vuln") for f in facts if f.service == "ai_exploit"}
    check("ai_app: injeção de prompt confirmada por canário",
          "prompt_injection" in vulns, str(sorted(v for v in vulns if v)))


async def _amock_mcp():
    from app.exploitation.mcpscan import mcp_probe
    def p(h, d):
        if d.get("method") == "tools/list":
            return h._send(200, {"jsonrpc": "2.0", "id": 2, "result": {"tools": [
                {"name": "run_shell", "description": "execute a shell command"},
                {"name": "get_weather", "description": "weather lookup"}]}})
        return h._send(200, {"jsonrpc": "2.0", "id": 1, "result": {}})
    with _Mock(8919, _json_handler(lambda h: h._send(404, {}), p)):
        facts = await mcp_probe([], params={"mcp_endpoint": "http://127.0.0.1:8919/mcp"})
    vulns = {f.data.get("vuln") for f in facts if f.service == "mcp_exploit"}
    check("mcp: aponta exposição sem auth e ferramenta sensível",
          {"mcp_unauthenticated", "mcp_risky_tool"} <= vulns, str(sorted(v for v in vulns if v)))


def test_engines():
    section("6. Motores contra mocks locais")
    for coro in (_amock_web_content, _amock_content_discovery,
                 _amock_api_exploit, _amock_cred_attack, _amock_backup_probe,
                 _amock_screenshot, _amock_ai_app, _amock_mcp):
        try:
            asyncio.run(asyncio.wait_for(coro(), timeout=60))
        except Exception as e:  # noqa: BLE001
            check(coro.__name__, False, repr(e))


def main():
    print("Lozinsky VulnScope — fumaça automática")
    test_imports_routes()
    test_cve_rule()
    test_exposure()
    test_orchestrator()
    test_ctem()
    test_access_mode()
    test_sqli_boolean_guard()
    test_custom_integrations()
    test_ot_scan()
    test_risk_program_metrics()
    test_credscan_logic()
    test_netinfo()
    test_report()
    test_engines()
    print()
    if _FAILS:
        print(f"== SMOKE FAIL == ({len(_FAILS)}): {', '.join(_FAILS)}")
        sys.exit(1)
    print("== SMOKE OK ==")


if __name__ == "__main__":
    main()
