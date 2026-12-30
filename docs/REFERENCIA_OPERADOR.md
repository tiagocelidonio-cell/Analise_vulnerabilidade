# EXPOZ — Referência do operador

> **DOCUMENTO INTERNO.** Uso do operador/engenharia, via SSH na VM. **NÃO é
> material de cliente.** Aqui aparecem os nomes reais das ferramentas e dos
> motores — o painel do cliente nunca mostra esses nomes, só os rótulos
> funcionais (coluna "Rótulo no painel" das tabelas abaixo).

Sumário:
1. Comandos do operador (scripts e ops)
2. Ferramentas externas (binários)
3. Motores proprietários (Python)
4. Catálogo de capacidades (coletores do pipeline)
5. Camada de IA, enriquecimento e CVE
6. Relatórios
7. Mapa do pipeline

---

## 1. Comandos do operador (scripts e ops)

### `bash scripts/teste.sh` — TESTE dos motores
Entra no container do backend (`docker compose exec`) e roda os binários REAIS
contra um alvo de teste, com progresso ao vivo (barra + ✓/✗), mostrando o
comando exato de cada motor e os achados reais (portas/subdomínios/versões) ou o
erro real na falha. Testa os 9 motores externos + os motores internos (teste
funcional em alvo local de loopback).

| Flag | Efeito |
|------|--------|
| `--ip <host>` | alvo de varredura (default: `scanme.nmap.org`, liberado pelo nmap) |
| `--dom <domínio>` | domínio p/ enumeração (default: `example.com`, reservado p/ teste) |
| `--sim-perguntas` | não pergunta nada; usa os defaults/flags |
| `-v`, `--log`, `--verbose` | saída ao vivo, linha a linha (troubleshooting) |
| `-h` | ajuda |

### `bash scripts/manutencao.sh` — MANUTENÇÃO
Verifica/sobe os serviços (db, redis, api, worker, web), roda os health checks e
checa/corrige inconsistências de banco. Correções que alteram dados pedem
confirmação.

| Flag | Efeito |
|------|--------|
| `--sim` | aplica as correções SEGURAS sem perguntar |
| `--fix` | habilita as correções (pergunta antes de cada uma) |
| `--destructive` | permite remoções de órfãos (apaga dados — só com confirmação) |
| `--stale-min <N>` | minutos sem heartbeat p/ considerar um scan travado |
| `--no-start` | não sobe serviços; só verifica |

### `python -m app.db_maintenance` — manutenção de banco (chamado pelo manutencao.sh)
Roda `init_db()` + checagens via SQL. Flags: `--fix`, `--destructive`,
`--stale-min N`. Checa: scans travados (status ativo + heartbeat velho/nulo →
reseta p/ `failed`, SEGURO), `scan_id` pendurado (SEGURO), `findings_count` fora
de sincronia (recalcula, SEGURO), órfãos de findings/evidences/scans
(DESTRUTIVO, só com `--destructive`).

### Operações Docker na VM
```bash
docker compose ps                     # estado dos serviços
docker compose up -d                  # sobe tudo (sem rebuild)
docker compose up -d --build          # sobe com rebuild
docker compose build --no-cache <svc> # rebuild limpo de um serviço
docker compose restart worker         # reinicia o worker (roda o _startup)
docker compose logs -f worker         # logs ao vivo do worker
docker compose exec worker <cmd>      # roda um comando dentro do container
```

### Health checks (o que o manutencao.sh confere)
```bash
curl -i http://localhost:8000/health      # API viva → 200
curl -i http://localhost:5173/api/health  # proxy do painel → 200
```

### Atualização padrão na VM
```bash
git pull && docker compose up -d --build
```
Exceções sem rebuild (código do backend é montado por volume `./backend:/app`):
- só `scripts/`/frontend → `git pull` basta (web/scripts).
- código do worker (ex.: self-heal de templates) → `git pull && docker compose restart worker`.

---

## 2. Ferramentas externas (binários)

Instaladas no `backend/Dockerfile`. São o "motor real"; cada uma tem fallback
Python próprio (exceto o nuclei).

| Ferramenta | Capacidade | Rótulo no painel | Fallback |
|-----------|-----------|------------------|----------|
| **nmap** | portas + serviço/versão (`-sT -Pn -sV`); CVE via `--script vulners`/`vulscan` no perfil completo | Descoberta de portas e serviços | scanner TCP próprio (`port_scan.py`) |
| **subfinder** | enumeração passiva de subdomínios | Enumeração de ativos | crt.sh + wordlist (`subdomain_enum.py`) |
| **amass** | 2ª fonte de subdomínios (modo PASSIVO); opcional | Enumeração de ativos | segue só com subfinder |
| **nuclei** | vulns/CVEs por template (JSONL); precisa de templates/internet | Verificação de vulnerabilidades | sem fallback (vazio se ausente) |
| **searchsploit** | base LOCAL de exploits (Exploit-DB) por CVE/produto | Exploits públicos | — |
| **chromium** (headless) | captura de tela da página | Captura de tela | — |

Notas:
- **nuclei sem templates** → `[FTL] no templates provided` e `web_vuln` vazio. O
  scan roda com `-disable-update-check`, então NÃO baixa em runtime. Correções:
  (1) worker no boot (`_startup → _ensure_nuclei_templates`) baixa se faltar
  (`git pull && docker compose restart worker`, sem rebuild); (2) o Dockerfile
  baixa no build. NUNCA usar `-disable-update-check` junto de `-update-templates`.
- **amass** passivo é lento; no teste, se já retornou subdomínios antes do tempo,
  conta como OK (a ferramenta funciona), mesmo cortado no limite.

---

## 3. Motores proprietários (Python)

Código próprio da EXPOZ, em `backend/app/exploitation/` e nos coletores de
`backend/app/collectors/`. Os de EXPLORAÇÃO são *gated*: só rodam com autorização
de exploração do engajamento + opt-in (`allow_exploitation`/`allow_intrusive`),
sempre com operador-no-loop (nada roda sozinho).

### Motores de exploração — `app/exploitation/`
| Módulo | Linhas | O que faz | Coletor que o chama |
|--------|-------:|-----------|---------------------|
| `webscan.py` | 606 | Exploração web ativa (DAST): rastreia a app, acha pontos de entrada, testa XSS/SQLi | `web_exploit` |
| `credscan.py` | 619 | Ataque de credenciais (gated): spray de senhas fracas contra serviços | `cred_attack` |
| `apiscan.py` | 292 | Exploração de API (gated): testa endpoints REST/JSON (autorização/IDOR) | `api_exploit` |
| `contentscan.py` | 339 | Mapeamento de conteúdo web: enumeração de superfície (login/API/arquivos) | `content_discovery` |
| `aiscan.py` | 201 | Pentest de aplicações de IA (gated): injeção de prompt | `ai_app_scan` |
| `mcpscan.py` | 164 | Pentest de servidor MCP (gated): ferramentas de agente | `mcp_probe` |
| `engine.py` | 278 | Motor de validação: roda as sondas SAFE sobre os achados web e registra | validação |
| `probes.py` | — | Sondas SAFE: comprovam exposição de informação SEM causar dano | engine |
| `probes_intrusive.py` | — | Sondas INTRUSIVE: enviam entrada manipulada para DETECTAR a falha | engine (gated) |
| `smartcreds.py` | — | Lista de credenciais INTELIGENTE, direcionada ao alvo | credscan |

### Coletores proprietários — `app/collectors/`
| Módulo | Linhas | O que faz | Rótulo no painel |
|--------|-------:|-----------|------------------|
| `ot_scan.py` | 367 | Inventário OT/IoT (automação industrial) — **SOMENTE LEITURA** (nunca escreve em PLC) | Inventário OT/IoT |
| `tech_detect.py` | 180 | Fingerprint de tecnologias (SO/linguagem/framework/CMS/libs/servidor) | Detecção de tecnologias |
| `osint.py` | 152 | Pegada pública: e-mails (site+CSE), domínios (crt.sh), IPs | OSINT |
| `net_recon.py` | — | Rede e proteções (passivo): DNS, hospedagem, provedor DNS, WAF, e-mail | Rede e proteções |
| `host_discovery.py` | — | Etapa 1: descoberta de hosts ativos no range | Descoberta de hosts ativos |
| `http_probe.py` | — | Fingerprint HTTP, TLS e security headers | Reconhecimento web |
| `web_content.py` | — | Varredura de conteúdo web (brute-force de caminhos/arquivos) | Conteúdo exposto |
| `port_scan.py` | — | Port scanner assíncrono em sockets puros (fallback do nmap) | Descoberta de portas |
| `subdomain_enum.py` | — | Enumeração de subdomínios e DNS (passivo + ativo) | Enumeração de ativos |
| `leaks.py` | — | Monitoramento de vazamentos (HIBP; abordagem legítima, não crawler de darkweb) | Vazamentos de credenciais |
| `wayback.py` | — | Histórico via Wayback Machine (CDX API) — OSINT passivo | Histórico (Wayback) |
| `google_dorks.py` | — | Google dorking REAL via Programmable Search API (dentro do ToS) | Google Dorks |
| `screenshot.py` | — | Captura via Chromium → Evidence `kind="screenshot"` (data URI) | Captura de tela |

---

## 4. Catálogo de capacidades (coletores do pipeline)

Registro central: `app/collectors/__init__.py` (`COLLECTORS`). Chave interna →
rótulo funcional que o cliente vê. **HOST** = roda em lote por IP. **GATED** = só
com autorização de exploração.

| Chave interna | Rótulo no painel | Motor | HOST | GATED |
|--------------|------------------|-------|:----:|:-----:|
| `subdomain_enum` | Enumeração de ativos | subfinder (+amass) | | |
| `net_recon` | Rede e proteções (DNS/WAF/e-mail) | próprio | | |
| `osint` | OSINT (e-mails, domínios, IPs) | próprio | | |
| `host_discovery` | Descoberta de hosts ativos | próprio | ✔ | |
| `port_scan` | Descoberta de portas e serviços | nmap | ✔ | |
| `http_probe` | Reconhecimento web | próprio | ✔ | |
| `tech_detect` | Detecção de tecnologias | próprio | ✔ | |
| `web_content` | Conteúdo exposto | próprio | ✔ | |
| `content_discovery` | Mapeamento de conteúdo (login/API/arquivos) | contentscan | ✔ | |
| `web_vuln` | Verificação de vulnerabilidades | nuclei | ✔ | |
| `web_exploit` | Exploração web (XSS/SQLi) | webscan | ✔ | ✔ |
| `api_exploit` | Exploração de API (autorização/IDOR) | apiscan | ✔ | ✔ |
| `cred_attack` | Ataque de credenciais (senhas fracas) | credscan | ✔ | ✔ |
| `ai_app_scan` | Pentest de aplicação de IA (injeção de prompt) | aiscan | | ✔ |
| `mcp_probe` | Pentest de servidor MCP (ferramentas de agente) | mcpscan | | ✔ |
| `ot_scan` | Inventário OT/IoT (automação industrial) | ot_scan (leitura) | ✔ | |
| `screenshot` | Captura de tela | chromium | ✔ | |
| `wayback` | Histórico (Wayback) | próprio | | |
| `google_dorks` | Google Dorks | próprio (CSE) | | |
| `leaks` | Vazamentos de credenciais | próprio (HIBP) | | |

---

## 5. Camada de IA, enriquecimento e CVE

### IA — `app/ai/`
| Módulo | O que faz |
|--------|-----------|
| `agent.py` | Camada de IA isolada e provider-agnóstica (o analista raciocina só sobre o que foi provado) |
| `orchestrator.py` | Agente orquestrador (operador-no-loop) |

### Enriquecimento / CVE — `app/enrichment/`
| Módulo | O que faz |
|--------|-----------|
| `cve_match.py` | Correlação banner → produto/versão → CVE (NVD) |
| `local_cve.py` | CVE por produto+versão usando a BASE LOCAL (offline) |
| `exploits.py` | Disponibilidade de exploit público por CVE (Exploit-DB / searchsploit) |
| `remediation.py` | Remediação por CVE a partir da NVD, com CACHE LOCAL no banco |
| `relevance.py` | Relevância: cruza CVEs recentes com as tecnologias detectadas |
| `exposure.py` | AEV — Validação de Exposição (Adversarial Exposure Validation) |
| `cve_import.py` | Importação do bundle oficial CVE List JSON 5.0 |
| `sources.py` | Fontes de dados de CVE |

Base local de CVE: tabela `cve_remediation` (cache). Atualização:
`POST /cve/update` (`full=false` re-busca os CVEs vistos; `full=true` baixa o
bundle oficial de `CVE_FEED_URL`). Agenda: `CVE_UPDATE_INTERVAL_HOURS` + cron do
ARQ (`scheduled_cve_update`).

### Integrações (chaves — aditivas, nunca remover)
`NVD` · `Anthropic/Claude` · `Google CSE` (`GOOGLE_CSE_KEY`+`GOOGLE_CSE_CX`) ·
`HIBP` (`HIBP_API_KEY`).

---

## 6. Relatórios — `app/reporting/`
| Módulo | O que faz |
|--------|-----------|
| `report.py` | Relatório PDF no formato de pentest profissional |
| `overview_report.py` | Relatórios da Visão Geral |

---

## 7. Mapa do pipeline

Ordem canônica das etapas (`STAGE_ORDER`) — cada etapa usa o resultado da
anterior (ativos → hosts vivos → portas → web → exploração):

```
subdomain_enum → net_recon → osint → host_discovery → port_scan → http_probe
→ tech_detect → web_content → content_discovery → web_vuln
→ web_exploit → api_exploit → cred_attack → ai_app_scan → mcp_probe → ot_scan
→ screenshot → wayback → google_dorks → leaks
```

- `status` de `scan_jobs` é VARCHAR (não enum nativo), valores de `ScanStatus`:
  `queued`, `running`, `completed`, `failed`, `cancelled`, `paused`.
- Validação (SAFE/avançada) roda como SCAN em background: coletores
  `validate`/`validate_intrusive`; o worker desvia para `run_validation`.
