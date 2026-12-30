from app.collectors.ai_app import AiAppCollector
from app.collectors.api_exploit import ApiExploitCollector
from app.collectors.content_discovery import ContentDiscoveryCollector
from app.collectors.cred_attack import CredAttackCollector
from app.collectors.google_dorks import GoogleDorksCollector
from app.collectors.host_discovery import HostDiscoveryCollector
from app.collectors.http_probe import HttpProbeCollector
from app.collectors.leaks import LeaksCollector
from app.collectors.mcp_probe import McpProbeCollector
from app.collectors.net_recon import NetReconCollector
from app.collectors.nmap_scan import NmapCollector
from app.collectors.nuclei_scan import NucleiCollector
from app.collectors.osint import OsintCollector
from app.collectors.ot_scan import OtScanCollector
from app.collectors.screenshot import ScreenshotCollector
from app.collectors.subfinder_scan import SubfinderCollector
from app.collectors.tech_detect import TechDetectCollector
from app.collectors.wayback import WaybackCollector
from app.collectors.web_content import WebContentCollector
from app.collectors.web_exploit import WebExploitCollector

# Registro de coletores disponiveis. Ferramentas consagradas com fallback Python:
#   port_scan     -> nmap   (fallback: scanner TCP proprio)
#   subdomain_enum-> subfinder (fallback: crt.sh + wordlist)
#   web_vuln      -> nuclei (sem fallback; vazio se ausente)
COLLECTORS = {
    "host_discovery": HostDiscoveryCollector(),
    "port_scan": NmapCollector(),
    "http_probe": HttpProbeCollector(),
    "web_content": WebContentCollector(),
    "content_discovery": ContentDiscoveryCollector(),
    "web_vuln": NucleiCollector(),
    "subdomain_enum": SubfinderCollector(),
    "net_recon": NetReconCollector(),
    "wayback": WaybackCollector(),
    "google_dorks": GoogleDorksCollector(),
    "tech_detect": TechDetectCollector(),
    "osint": OsintCollector(),
    "screenshot": ScreenshotCollector(),
    "leaks": LeaksCollector(),
    "web_exploit": WebExploitCollector(),
    "cred_attack": CredAttackCollector(),
    "api_exploit": ApiExploitCollector(),
    "ai_app_scan": AiAppCollector(),
    "mcp_probe": McpProbeCollector(),
    "ot_scan": OtScanCollector(),
}
# Coletores de host (recebem IPs expandidos e rodam em lote).
HOST_COLLECTORS = {"host_discovery", "port_scan", "http_probe", "web_content",
                   "content_discovery", "web_vuln", "tech_detect", "screenshot",
                   "web_exploit", "cred_attack", "api_exploit", "ot_scan"}

# Coletores de EXPLORACAO (gated): so' rodam com autorizacao de exploracao.
EXPLOIT_COLLECTORS = {"web_exploit", "cred_attack", "api_exploit", "ai_app_scan", "mcp_probe"}

# REQ-05 — Monitoramento continuo: NUNCA executa exploracao, teste de senhas
# (cred_attack ja esta em EXPLOIT) nem validacao (intrusiva OU nao). O
# monitoramento re-roda apenas a BASE NAO-OFENSIVA, sem operador no loop, entao
# nada que toque/valide o alvo de forma ativa pode entrar "em nenhuma opcao".
# "validate"/"validate_intrusive" nao estao em COLLECTORS (sao fluxo a parte no
# worker), mas ficam listados aqui para barrar se vierem numa lista de scan.
MONITOR_FORBIDDEN_COLLECTORS = EXPLOIT_COLLECTORS | {"validate", "validate_intrusive"}

# Conteudo que o monitoramento PODE executar: todo coletor registrado, menos os
# proibidos. E a lista valida para a configuracao por cliente (REQ-05).
MONITOR_ALLOWED_COLLECTORS = set(COLLECTORS) - MONITOR_FORBIDDEN_COLLECTORS


def sanitize_monitor_collectors(cols) -> list[str]:
    """Filtra uma lista de coletores para o que o monitoramento pode rodar:
    remove exploracao/senha/validacao e qualquer nome desconhecido, preservando
    a ordem e sem duplicar. Fonte unica usada pela API (ao configurar) e pelo
    worker (defesa em profundidade, antes de enfileirar)."""
    seen: set[str] = set()
    out: list[str] = []
    for c in cols or []:
        if c in MONITOR_ALLOWED_COLLECTORS and c not in seen:
            seen.add(c)
            out.append(c)
    return out

# Ordem canonica das ETAPAS do pipeline (quando varias sao selecionadas).
# Cada etapa usa o resultado da anterior (hosts vivos -> portas -> web...).
STAGE_ORDER = [
    "subdomain_enum", "net_recon", "osint", "host_discovery", "port_scan", "http_probe",
    "tech_detect", "web_content", "content_discovery", "web_vuln",
    "web_exploit", "api_exploit", "cred_attack", "ai_app_scan", "mcp_probe", "ot_scan",
    "screenshot", "wayback", "google_dorks", "leaks",
]

# Rotulo funcional (UI nunca ve o nome do binario).
STAGE_LABELS = {
    "subdomain_enum": "Enumeração de ativos",
    "net_recon": "Rede e proteções (DNS/WAF/e-mail)",
    "osint": "OSINT (e-mails, domínios, IPs)",
    "host_discovery": "Descoberta de hosts ativos",
    "port_scan": "Descoberta de portas e serviços",
    "http_probe": "Reconhecimento web",
    "tech_detect": "Detecção de tecnologias",
    "web_content": "Conteúdo exposto",
    "content_discovery": "Mapeamento de conteúdo (login/API/arquivos)",
    "web_vuln": "Verificação de vulnerabilidades",
    "web_exploit": "Exploração web (XSS/SQLi)",
    "api_exploit": "Exploração de API (autorização/IDOR)",
    "cred_attack": "Ataque de credenciais (senhas fracas)",
    "ai_app_scan": "Pentest de aplicação de IA (injeção de prompt)",
    "mcp_probe": "Pentest de servidor MCP (ferramentas de agente)",
    "ot_scan": "Inventário OT/IoT (automação industrial)",
    "screenshot": "Captura de tela",
    "wayback": "Histórico (Wayback)",
    "google_dorks": "Google Dorks",
    "leaks": "Vazamentos de credenciais",
}

# Etapas que consomem a lista de HOSTS WEB (hosts com porta web aberta no
# port_scan). Se o port_scan nao rodou neste scan, caem para hosts vivos / todos.
WEB_STAGES = {"http_probe", "tech_detect", "web_content", "content_discovery",
              "web_vuln", "web_exploit", "api_exploit", "screenshot"}

# Portas consideradas "web" para decidir quais hosts seguem para as etapas web.
WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000, 9000, 8081, 8888, 5000}

# Coletores de host (port/http) sao o padrao. Os de recon (dominio) sao opt-in.
DEFAULT_COLLECTORS = ["port_scan", "http_probe"]
