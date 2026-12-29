# EXPOZ — Roadmap de Produto

> De **scanner de vulnerabilidades** para **plataforma de Attack Surface Management
> + Pentest** com governança (autorização, NDA, escopo, auditoria).

Este documento é a visão e o plano. Cada onda entrega valor sozinha; marcamos
os itens conforme forem concluídos. Nada aqui quebra o que já existe.

---

## Princípios (não negociáveis)

- **Governança primeiro.** Nenhuma ação ofensiva sem autorização assinada, escopo
  definido e registro em auditoria. NDA e termo por engagement.
- **Operador no comando.** Exploração e escalonamento são *assistidos* (o operador
  confirma), nunca um "worm" autônomo. Sem DoS. Sem movimento lateral automático
  irrestrito.
- **Transparência de marca, não de ferramenta.** A plataforma mostra *capacidades*
  com nomes funcionais ("Descoberta de Portas"), não o binário por trás ("nmap").
  O mapeamento interno existe só para quem mantém o código.
- **Tudo rastreável.** Cada achado tem evidência bruta reproduzível, data/hora,
  alvo e quem rodou. Relatórios no nível profissional (padrão Lozinsky).
- **Escopo é lei.** Todo alvo é validado contra o escopo autorizado antes de
  qualquer toque.

---

## Estado atual (o que já temos)

- Engagements multi-tenant (admin vê todos; consultor só os seus), escopo + flag
  de autorização, sondas intrusivas opt-in.
- Motor de scan em background (fila ARQ) com Parar/Pausar/Retomar e heartbeat.
- **Pipeline por ETAPAS**: descoberta de hosts vivos → portas → web → tecnologias
  → … Cada etapa usa o resultado da anterior (poda IPs mortos/sem web), **grava
  no banco ao terminar** (achados sobem incrementalmente) e registra status/falha
  por etapa. Etapas selecionáveis (scans incrementais); falha de uma não derruba o scan.
- Coletores: descoberta de subdomínios (2 fontes), portas/serviços, fingerprint
  web, conteúdo exposto, OSINT (e-mails/domínios/IPs), tecnologias, screenshot,
  vulnerabilidades (templates + CVE por versão de serviço), vazamentos.
- Correlação de CVE (local + NVD), EPSS/KEV, remediação cacheada, **base de CVE
  baixável e monitorada** (NVD paginada).
- Validação SAFE/avançada (não-destrutiva) em background.
- Dashboards customizáveis (drag-and-drop), relatórios PDF/CSV, Administração
  (usuários, integrações/API keys, identidade visual, fuso, base de CVE).

---

## Como as ferramentas funcionam (arquitetura de execução)

### As 4 camadas
```
[Capacidade na UI]  ->  [Módulo]  ->  [Motor: ferramenta/script]  ->  [Normalização]  ->  [Achado]
"Descoberta de Portas"   port_scan     nmap (ou fallback Python)      parser p/ CollectedFact   Finding + Evidência
```
- **Capacidade (UI):** nome funcional, neutro ("Descoberta de Portas"). O usuário
  nunca vê o binário.
- **Módulo:** código Python no worker que sabe montar o comando, rodar e ler a saída.
- **Motor:** a ferramenta open-source consagrada **OU** um script Python próprio
  (fallback). Tudo roda como **processo em segundo plano**, na fila (ARQ), dentro
  do container do worker — com **Parar/Pausar**, heartbeat e validação de escopo.
- **Normalização:** cada saída (XML/JSON/texto) é convertida para um formato único
  (`CollectedFact`) e vira `Finding` com evidência bruta reproduzível.

### "Agente" — 4 significados diferentes (para não confundir)
1. **Agente de IA (Claude):** *analisa*, não ataca. Lê os fatos **já provados**,
   avalia severidade, escreve risco/remediação. Nunca executa exploração. (já existe)
2. **Agente de rede (futuro, Onda 3):** um coletor leve que o **cliente roda na
   rede interna dele** e devolve resultados com segurança — alternativa à VPN.
   Varre a rede a partir de dentro.
3. **Agente orquestrador (futuro, Onda 1/5):** o motor que encadeia a descoberta
   (acha um IP → enfileira varredura dele → acha subdomínio → enfileira... ) e
   roda muitos módulos em paralelo. É "automação orquestrada", não IA.
4. **Agente de endpoint (futuro, Onda Endpoint):** software leve instalado **em
   cada servidor/desktop** do cliente, que inventaria SO/software/versões/patch e
   monitora vulnerabilidades **de dentro do host**, continuamente. Difere do *agente
   de rede* (que varre a rede): este vive **no próprio host**. **Somente leitura —
   nunca altera o host.**

### Scripts, sim — e quais ferramentas (mapa técnico interno)
> Na UI tudo aparece como capacidade. Esta tabela é só para quem mantém o código.

| Capacidade (UI) | Motor principal | Fallback / complemento |
|---|---|---|
| Enumeração de Ativos (subdomínios) | subfinder + amass (passivo) | crt.sh, DNS, wordlist própria |
| Descoberta de Portas/Serviços | nmap (`-sT -sV`) | scanner TCP próprio (Python) |
| Detecção de CVE por versão | nmap `vulners`/`vulscan` | correlação NVD por banner |
| Verificação de Vulnerabilidades web | nuclei (templates) | sondas HTTP próprias |
| Fingerprint / Tecnologias | análise de headers/cookies/HTML (Python) | — |
| Conteúdo exposto | brute de caminhos (Python) | Wayback (archive.org) |
| OSINT (e-mails/domínios/IPs) | site + Google CSE + crt.sh | — |
| Captura de tela | Chromium headless | — |
| Vazamentos | Have I Been Pwned | — |
| Validação SAFE/avançada | sondas HTTP não-destrutivas (Python) | — |

**Futuro (candidatos por onda, a confirmar):**
- **Recon (Onda 1):** dnsx, httpx, asnmap, naabu, theHarvester, feeds de CT.
- **Exploração (Onda 4):** nuclei (templates de exploração), sqlmap, nmap NSE,
  e integração opcional com Metasploit (RPC) — **sempre** disparados pelo operador,
  no escopo, com evidência. Sem automação de exploração em massa.
- **Orquestração (Onda 5):** cada ferramenta vira um "módulo" com entrada/saída
  padronizada; a plataforma agenda dezenas em paralelo, deduplica e correlaciona.

### Princípios de execução
- **Tudo em 2º plano, na fila**, isolado por engagement, com Parar/Pausar e heartbeat.
- **Escopo validado** antes de cada toque; nada fora do autorizado.
- **Killable:** qualquer processo externo é interrompível de verdade (não espera o fim).
- **Resiliente:** se a ferramenta consagrada falta/instabiliza, cai no fallback ou
  registra erro legível (sem derrubar o scan).
- **Evidência bruta** sempre guardada (comando + saída), nunca gerada por IA.

---

## Avaliação de ferramentas candidatas

Critério de encaixe: **roda sem interface (CLI/daemon)**, **automatizável em 2º
plano**, **respeita escopo/autorização**, **sem DoS**, e **cabe numa plataforma
cloud** (ou exige presença na rede do cliente). Legenda: ✅ adota · 🔒 gated
(exploração, só Pentest+autorização) · 🏠 interno (precisa VPN/agente) ·
🖥️ ferramenta de operador (não automatiza; integramos por exportação/conceito) ·
❌ não cabe no cloud.

| Ferramenta | Encaixe | Como entra | Onda |
|---|---|---|---|
| **Nmap** | ✅ (já) | Descoberta de Portas/Serviços | — |
| **theHarvester** | ✅ | OSINT (e-mails, subdomínios, hosts) | 1 |
| **Recon-ng** | ✅ | módulos de OSINT/recon web | 1 |
| **ffuf / Gobuster / Dirb** | ✅ | brute de diretórios/arquivos/subdomínios | 1 |
| **Nikto** | ✅ | checagem de servidor web (misconfig) | 1 |
| **OWASP ZAP** | ✅ | scanner web ativo via daemon/API (headless) | 1/4 |
| **SearchSploit (Exploit-DB)** | ✅ | enriquece achado: "existe exploit?" | 1 |
| **Metasploit Framework** | 🔒 | motor de exploração via RPC (operador dispara) | 4 |
| **SQLmap** | 🔒 | exploração de SQLi, no escopo, modo contido | 4 |
| **Hydra** | 🔒 | brute online — rate-limit forte, risco de lockout | 4 |
| **John the Ripper** | 🔒 | quebra de hash offline (pós-exploração, CPU) | 4 |
| **Hashcat** | 🔒 | quebra via GPU — **exige host com GPU** | 4 |
| **Netcat** | 🔒 | reverse shell / transferência (pós-exploração) | 4 |
| **Responder** | 🏠🔒 | AD interno: LLMNR/NBT-NS → captura NTLM | 3/4 |
| **BloodHound (+SharpHound)** | 🏠🔒 | mapa de caminhos de privilégio no AD | 4 |
| **Mimikatz** | 🏠🔒 | extrai credenciais da memória Windows (pós-ex) | 4 |
| **tshark/Wireshark** | 🏠 | captura de tráfego (interno, via agente) | 3 |
| **Burp Suite** | 🖥️ | ferramenta manual do operador; exportamos alvos | — |
| **Maltego** | 🖥️ | replicamos o valor com nossa **topologia** (grafo) | 2 |
| **BeEF** | 🔒 (nicho) | exploração de navegador; opcional/avançado | 4+ |
| **SET (phishing)** | ⚠️ trilha à parte | engenharia social exige autorização própria por campanha | futuro |
| **Aircrack-ng / Wifite / Kismet** | 🏠 (agente no notebook) | wireless pelo **agente local** do operador, com adaptador em modo monitor | 3/4 |

### Leitura rápida
- **Ganho imediato (Onda 1):** theHarvester, Recon-ng, ffuf/Gobuster, Nikto,
  OWASP ZAP (headless), SearchSploit — é o que tira a sensação de "engine fraca"
  e deixa o recon + web realmente fortes.
- **Exploração (Onda 4, 🔒):** Metasploit (RPC), SQLmap, Hydra, John, Hashcat,
  Netcat — operador dispara, no escopo, com evidência. Nada autônomo.
- **AD/interno (Onda 3–4, 🏠):** Responder, BloodHound, Mimikatz, tshark — exigem
  estar na rede do cliente (VPN ou agente). É o coração do pentest interno.
- **Wireless (via agente no notebook):** não roda no cloud, mas **roda no agente
  local do operador** (seu notebook) — captura de handshake WPA/WPA2, WPS, etc.
  Phishing/SET: trilha separada, com autorização própria por campanha.
- **Operador, não módulo:** Burp (manual) e Maltego (cujo valor — grafo de
  relações — a gente entrega com a **topologia** própria).

---

## Pilares

1. **Engagements & Governança** — tipos de trabalho, NDA, autorização, VPN, auditoria.
2. **Reconhecimento (OSINT → descoberta recursiva)** — de um domínio a *tudo*.
3. **Superfície de ataque & Tecnologias** — inventário vivo + mapa de tecnologias.
4. **Gestão de Vulnerabilidades** — ciclo de vida, reteste, priorização.
5. **Exploração & Pós-exploração** — assistida, gated, com escalonamento guiado.
6. **Visualização** — topologia do ambiente colorida por risco.
7. **Orquestração** — muitas ferramentas open-source em 2º plano, resultado normalizado.
8. **Relatórios** — executivo + técnico, no padrão dos slides Lozinsky.
9. **Threat Intelligence & Novidades** — aproveitar a base de CVE como inteligência
   viva: CVEs recentes, exploração ativa (KEV), notícias de ataques e campanhas.

---

## Roadmap em ondas

### Onda 0 — Fundamentos de engagement e marca (curto prazo)
- [x] **Tipos de engagement** (checkbox que habilita capacidades):
  `Análise de Vulnerabilidades`, `Pentest Blackbox`, `Pentest Graybox`,
  `Pentest Whitebox`. O tipo controla o que a ferramenta libera (ex.: exploração
  só em Pentest + autorização).
- [x] **Upload de documentos do engagement**: NDA e Termo de Autorização (PDF).
  Enquanto não houver autorização válida anexada, ações ofensivas ficam bloqueadas.
- [x] **Abstração de nomes de ferramentas**: UI passa a mostrar *capacidades*
  (ex.: "Enumeração de Ativos", "Descoberta de Portas", "Verificação de
  Vulnerabilidades"), nunca `nmap/amass/nuclei`. Mapa técnico só no código.
- [x] **Auditoria**: log imutável de cada ação (quem, o quê, alvo, quando).
- [x] **Gestão de status do achado**: `aberto → confirmado → em correção →
  corrigido → aceito (risco) → falso-positivo`, com reteste e responsável.

### Onda 1 — Motor de reconhecimento recursivo (ASM)
> O coração da sua visão: de um domínio, descobrir *tudo* e ir aprofundando.
- [x] **Pipeline de descoberta em grafo**: cada ativo encontrado (domínio →
  subdomínio → IP → porta → serviço → novo host) **re-alimenta a fila**
  automaticamente, com limite de profundidade e escopo.
- [ ] **OSINT abrangente** (inspirado no osintframework): CT logs, DNS/ASN,
  e-mails, buckets, repositórios, metadados — consolidado por empresa.
- [x] **Superfície de ataque consolidada**: contadores (domínios, subdomínios,
  IPs, serviços) + "o que um atacante vê" (igual aos slides Atvos).
- [x] **Mapa de tecnologias** por categoria (nuvem, web server, ERP, banco, SO),
  com porta e função — exportável para o relatório.

### Onda 2 — Topologia visual com risco
- [x] **Grafo do ambiente** (estilo Zenmap, porém web e moderno): nós = hosts/
  domínios/serviços; cor = risco; tamanho = nº de achados; arestas = relação
  (subdomínio→IP, host→porta). Zoom, filtro por severidade, clicar abre o ativo.
- [ ] Exportar a topologia para o relatório (imagem/ً PDF).

### Onda 3 — Acesso à rede do cliente (pentest interno)
- [ ] **VPN por engagement**: upload de config (WireGuard/OpenVPN); os scans
  daquele engagement roteiam pela VPN, isolados por engagement.
- [ ] **Agente/worker interno opcional** (quando VPN não é viável): um coletor
  que o cliente roda na rede dele e devolve resultados com segurança.
- [ ] Descoberta de rede interna (hosts ativos sem ping, segmentos, serviços).
- [ ] **Módulo Wi-Fi (via agente no notebook do operador):** mapear redes,
  capturar handshake WPA/WPA2 e testar WPS — orquestrado pela plataforma, mas
  executado localmente onde há rádio. Motores: Kismet (mapeamento/IDS),
  Aircrack-ng (captura/quebra), Wifite (fluxo automatizado).
  - **Pré-requisitos (honestos):** agente em **Linux**, **root**, e um adaptador
    Wi-Fi com **modo monitor + injeção** (o cartão interno do notebook geralmente
    NÃO suporta; normalmente um USB tipo Alfa). Só redes **autorizadas no escopo**.
    Sem desautenticação em massa (anti-DoS); captura passiva/alvo pontual.

### Onda 4 — Exploração assistida & pós-exploração (gated)
> Só habilita em Pentest + autorização + NDA. Operador confirma cada passo.
- [~] **Exploração web ativa (DAST)**: capacidade **Exploração Web (XSS/SQLi)**
  — rastreia a app, descobre pontos de injeção (parâmetros de URL + campos de
  formulário) e **confirma XSS refletido e SQL injection (erro + booleano)** com
  evidência. Não-destrutivo (só leitura lógica, pula formulários de senha, sem
  blind time-based, rate-limit). Gated por `allow_exploitation` no engagement.
- [ ] **Biblioteca de módulos de exploração** (CVEs conhecidos, defaults,
  exposições) — roda contra alvos **no escopo**, com evidência e rollback quando
  aplicável. Nada de exploração em massa automática.
- [ ] **Ataques ESPECÍFICOS por tecnologia (não-destrutivos, gated)** — pedido do
  operador. Cada tecnologia detectada ganha um módulo de checagens dirigidas, com
  achados no cliente/relatório. Candidatos:
  - **Bancos de dados expostos**: Redis/MongoDB/Elasticsearch/Memcached **sem
    autenticação** (connect + ping/INFO, sem ler dados — achado crítico clássico);
    MySQL/Postgres por versão→CVE + credenciais padrão.
  - **Auditoria WordPress**: versão + plugins/temas vulneráveis, enum de usuários
    (wp-json/author), xmlrpc exposto, backups/config expostos, + credencial fraca
    no wp-login.
  - **Roteadores / dispositivos**: painel admin exposto + credenciais default +
    CVE do modelo pelo banner/título.
  - **PHP / servidores**: phpinfo exposto, versão→CVE, config/.env exposto.
  - **Acabamento**: item no catálogo (Exploração) **e/ou** disparo automático
    quando a tecnologia é detectada (a decidir).
- [ ] **Validação DIRIGIDA por CVE** — pega o CVE já detectado (base local) e roda
  **verificação SEGURA** onde existe (estilo template nuclei), priorizando por
  **EPSS/KEV**, com remediação. **Linha vermelha:** não rodamos exploit/RCE
  destrutivo (quebra serviço = DoS / altera o alvo) — a exploração real fica para
  o operador, manualmente, fora da ferramenta. Confirmamos a falha sem detoná-la.
- [ ] **Escalonamento de privilégio guiado**: checagens e provas de conceito
  não-destrutivas, com trilha do caminho ("de X cheguei a Y").
- [ ] **Cadeia de ataque**: registrar o encadeamento (foothold → pivot → alvo)
  para o relatório e a topologia.
- [ ] Trava dura anti-DoS e anti-destruição em todas as camadas.

### Onda 5 — Orquestração robusta (muitas ferramentas em 2º plano)
- [ ] **Framework de módulos plugáveis**: cada ferramenta open-source é um módulo
  com entrada/saída normalizada; a plataforma orquestra dezenas em paralelo,
  deduplica e correlaciona — sempre sob nomes funcionais.
- [ ] **Perfis de varredura** (rápido / completo / furtivo) e **rate-limit/stealth**.
- [ ] Observabilidade: fila, uso de recursos, tempo por módulo.

### Onda TI — Threat Intelligence & Novidades (aproveitar a base de CVE)
> A base de CVE que baixamos vira **inteligência viva**, não um arquivo parado.
- [x] **Capturar a data de publicação** dos CVEs no import (campo `published`/
  `lastModified` da NVD) — pré-requisito para ordenar "mais recentes".
- [x] **Painel "CVEs recentes" na Visão geral** (estilo feed de notícias): últimos
  CVEs baixados/publicados, com severidade, CVSS, se está em KEV (exploração
  ativa) e link. Filtros por severidade/KEV e destaque para os críticos.
- [x] **"Relevantes para você"**: cruzar os CVEs recentes com as **tecnologias
  detectadas** nos clientes → alertar "saiu um CVE crítico para o Nginx/SAP que
  você tem no cliente X". Esse é o grande diferencial. *(carteira na Visão geral +
  por engagement; casa por produto do CPE — confiança "alta" — ou descrição —
  "média". Import agora captura os produtos afetados.)*
- [ ] **Feed de Threat Intelligence**: novidades de segurança (ex.: CISA KEV novos,
  avisos de fornecedores, campanhas/ataques) via fontes públicas/RSS, exibidas
  como notícias. Curado e com data/fonte.
- [ ] **Alertas**: quando um CVE novo em KEV casar com a carteira, notificar
  (painel + opcional e-mail).
- [ ] **Boletim periódico** (opcional): resumo semanal das novidades relevantes
  para a carteira, exportável/encaminhável.

### Transversal (sempre)
- [~] **Relatórios profissionais** no padrão Lozinsky: capa, superfície de ataque,
  "o que o atacante vê", tecnologias, riscos por severidade, detalhamento,
  topologia, conclusão. Templates reutilizáveis.
- [ ] Performance e resiliência; testes; documentação de operação.

---

## Revisão de mercado — dez/2026 (para vender serviço com agentes de IA)

> Pesquisa de mercado (dez/2026). O objetivo é uma **plataforma robusta e
> vendável** de pentest + análise de vulnerabilidades **com agentes de IA**.
> Fontes ao fim desta seção.

### O que mudou no mercado (as 5 ondas quentes)
1. **Pentest autônomo com agentes de IA** virou categoria com muito capital:
   XBOW (~US$237M, foco web/API), Horizon3 **NodeZero** (rede/AD/cloud/k8s),
   **RunSybil** (orquestrador "Sybil" dirige agentes especialistas e **encadeia**
   achados), Terra Security, Novee, Armadin (Kevin Mandia), **Synack Sara**,
   e YC **Parameter** (pentest **contínuo**). Padrão de arquitetura: **1 agente
   orquestrador + N agentes especialistas** (recon, exploração, encadeamento).
2. **CTEM / Exposure Management** consolidou e está **convergindo** num "Unified
   Exposure Management Platform" (Gartner). CTEM = **contínuo**, humano + IA.
   Dor nº1 do mercado: **visibilidade da superfície** (93% não têm visão precisa).
3. **AEV — Adversarial Exposure Validation** (Gartner Market Guide 2026): o grande
   giro é **VALIDAÇÃO > pontuação**. CVSS/EPSS são **filtros**, não veredito; o que
   importa é **provar a explorabilidade NESTE ambiente** (alcançabilidade, barreira
   de autenticação, caminho de priv-esc). Corta drasticamente falso-crítico
   (um fornecedor relata 63%→9%). **É exatamente o problema que vivemos** (falsos
   CRÍTICOS por CVE em caminho web).
4. **Segurança de IA virou superfície nova e vendável**: OWASP **Top 10 para
   Aplicações Agênticas (2026)** + LLM Top 10 (prompt injection é o nº1). Clientes
   agora têm **apps/agentes de IA** que precisam de pentest (prompt/indirect
   injection, abuso de ferramenta, RAG poisoning, excesso de permissão).
5. **MCP (Model Context Protocol)** como substrato de orquestração: envolver
   ferramentas (nmap/nuclei/metasploit) como **MCP servers** e um agente orquestra
   — e o próprio MCP é nova superfície de ataque a avaliar.

### Nosso encaixe (gap vs. mercado)
- **Temos**: ASM em etapas, correlação de CVE, topologia, exploração não-destrutiva
  (XSS/SQLi/credenciais/API), biblioteca de credenciais, relatórios, IA que
  **analisa** (não ataca), multi-tenant com governança. Base sólida.
- **Falta** (prioridades novas): (a) **validação de exposição** formalizada
  (AEV/alcançabilidade), (b) **agente de IA ofensivo operador-no-loop**
  (orquestrador + especialistas), (c) **modo contínuo + portal do cliente** para
  **vender como serviço/assinatura**, (d) **linha de pentest de IA/LLM**,
  (e) **arquitetura MCP** para orquestração.

### Novas ondas propostas (revisão)

#### Onda AEV — Validação de Exposição (PRIORIDADE) 🔴
> Resolve nossa dor de falso-crítico e é o trend nº1. Alto valor, baixo risco.
- [x] **Score de Exposição Validada**: selo por achado
  (CONFIRMADO/EXPOSTO/MITIGADO/INFERIDO/INFORMATIVO), badge no painel e relatório,
  botão "🎯 Validar exposição" e ordenação por exposição. *(fatia 1)*
- [x] **Alcançabilidade**: achado alcançável (porta/serviço responde, sem auth) →
  prioridade sobe; atrás de WAF/auth → MITIGADO (desce). Contexto de WAF por host
  no revalidate. *(fatia 1)*
- [x] **Matriz re-pesada pela exposição**: a probabilidade da matriz deriva do
  nível de exposição; `mitigado`+KEV tem teto 2 (diferencial AEV). *(fatia 2)*
- [x] EPSS/KEV como **filtro** que eleva, não veredito final. *(fatia 2)*
- [x] **Cadeia até o impacto**: topologia marca nós de ENTRADA (confirmado/
  exposto) com anel vermelho, botão "⚡ Cadeia" realça o caminho, painel lista
  ativo → serviço → vuln → impacto; relatório traz a subseção "Cadeias de
  ataque". *(fatia 3 — AEV concluída)*

#### Onda Agente IA — Pentest assistido por agentes (operador-no-loop) 🟠
> Alinha ao mercado (orquestrador + especialistas) SEM virar exploração autônoma.
- [x] **Agente orquestrador — fatia 1 (Próximos passos):** planeja o próximo passo
  do engagement a partir dos achados (recon → web → validar → sugerir exploração),
  **o operador aprova cada ação** (aba “🤖 Agente” → “Aprovar e executar”). Motor
  determinístico (regras sobre o estado) + narrativa estratégica da IA por cima.
  Ações de exploração vêm `gated` (bloqueadas sem autorização de exploração).
  `app/ai/orchestrator.py` (`build_plan`/`narrate_plan`), `GET /engagements/{id}/agent/plan`.
- [ ] **Agentes especialistas** (recon, web, credenciais, API) acionados pelo
  orquestrador, sempre no escopo, não-destrutivos, com evidência. *(parcial: o plano
  já aciona os coletores existentes; falta o encadeamento automático pós-aprovação.)*
- [ ] **Narrativa automática da cadeia de ataque** para o relatório (a IA descreve
  o caminho **provado**, nunca inventado).
- [ ] Trava dura: nada executa fora do escopo nem sem aprovação; sem DoS/RCE.
  *(fatia 1 já respeita: plano só recomenda; execução passa pelos gates do `create_scan`;
  exploração exige `allow_exploitation`.)*

#### Onda Serviço/CTEM — vender como serviço contínuo 🟢
> O pedido central: uma plataforma para **vender** pentest/análise.
- [ ] **Modo contínuo**: re-scan agendado por engagement, **tendência de exposição**
  no tempo ("o que mudou desde o último ciclo"), diffs de achados.
- [ ] **Portal do cliente** (read-only): o cliente acompanha achados, risco, status
  de correção e reteste — vira o entregável de assinatura.
- [ ] **Proposta/SOW e escopo** guiados; catálogo de serviços (one-shot vs contínuo).
- [ ] **SLAs e alertas**: achado crítico novo → notifica; reteste sob demanda.

#### Onda Agentes de Endpoint — monitoramento contínuo de vulnerabilidades 🟤
> Instalar **agentes nos servidores e desktops** do cliente para monitorar
> vulnerabilidades **de dentro**, continuamente — a categoria "agent-based /
> authenticated vulnerability management" (estilo Qualys Cloud Agent, Tenable/Nessus
> Agent, Rapid7 Insight, Wazuh). **Complementa** o scan remoto: visão autenticada é
> muito mais precisa, gera menos falso-positivo e cobre host **sem porta exposta**.
- [ ] **Agente leve multiplataforma** (Windows/Linux/macOS): inventaria SO + nível
  de patch + software instalado e versões. **Somente leitura — nunca altera o host**
  (mesma linha vermelha do OT). Assinado, mínimo, sem abrir portas de entrada.
- [ ] **Canal seguro de telemetria**: o agente **sai** para a plataforma (mTLS,
  autenticado, por engagement) — reaproveita o canal do agente interno/VPN (Onda 3).
  **Nada de inbound** no host do cliente.
- [ ] **Correlação contínua com a base de CVE**: cruza o inventário com a base local
  (CVE/EPSS/KEV, que já temos) → **postura de vulnerabilidade por host**, sempre
  atualizada, com "o que mudou desde ontem".
- [ ] **Priorização por exposição (AEV)**: um CVE num host **alcançável** pesa mais
  que num host isolado — reusa o motor de validação de exposição.
- [ ] **Ciclo de correção e reteste por host**: o achado entra no ciclo de vida
  (aberto → corrigido → reteste) e alimenta o **portal do cliente** (Onda Serviço).
- [ ] **Checagens de hardening (opcional)**: benchmarks CIS por host (config insegura,
  serviço exposto, conta fraca) — somente leitura/relato.
- [ ] **Gestão de frota**: lista de agentes, versão, último check-in e saúde;
  atualização do próprio agente controlada pela plataforma.
- [ ] **Governança**: instalação só em hosts **autorizados no escopo**, auditoria de
  cada coleta, desinstalação limpa. Opt-in por engagement.
> **Pré-requisitos honestos:** é software **privilegiado** rodando na máquina do
> cliente — exige confiança, assinatura de código e canal seguro. Decisão em aberto:
> **construir** o agente ou **integrar um open-source** (osquery/Wazuh) sob nossa UI.
> Começar por **servidores Linux + Windows** (maior valor); desktop depois.

#### Onda Licenciamento & Anti-pirataria 🟣
> Proteger o produto contra instalação/uso sem licença. **Verdade de base:** sendo
> auto-hospedado e com o cliente tendo acesso à máquina, **não existe proteção 100%**
> — a meta é **encarecer muito** a cópia e torná-la **rastreável e sem suporte**.
> Defesa em camadas, da mais efetiva à mais técnica.
- [ ] **Distribuição por imagens (não o fonte)** 🔴: publicar imagens Docker num
  registry próprio (ex.: GHCR) com **token/pull secret por cliente** — tira o
  código-fonte da mão do cliente e barra a cópia casual. Maior ganho, menor esforço.
- [ ] **Licença assinada offline**: par de chaves (Ed25519); arquivo `license.key`
  assinado contendo licenciado, **validade**, limites (usuários/engajamentos/recursos)
  e, opcional, **impressão digital da máquina**. O backend valida no boot com a chave
  pública embutida; se faltar/expirar/não bater → **bloqueia ou entra em modo limitado**.
  Status na Administração. **Funciona sem internet** (essencial para VMs em LAN).
- [ ] **CLI privado de emissão** (só do fornecedor): gera e assina as licenças com a
  chave privada; nunca vai no que é entregue ao cliente.
- [ ] **Marca d'água nos relatórios**: licenciado + id da licença embutidos de forma
  discreta em todo relatório — **rastreabilidade e dissuasão** (cópia pirata estampa
  o nome de quem licenciou).
- [ ] **EULA / termo de licença** nominal: licenciado, escopo e prazo — a base legal
  que sustenta a cobrança e a ação contra uso indevido.
- [ ] **(Opcional, tier alto) Ativação online**: check-in periódico com tolerância
  offline, para **revogação remota**. Evitar por padrão — depende de rede e atrapalha
  ambiente fechado de segurança.
- [ ] **Blindagem do código** (ao distribuir binário): compilar módulos críticos
  (Nuitka/Cython) e espalhar a verificação em vários pontos, para a checagem não ser
  trivial de remover.
> **Recomendação para o nosso caso:** imagens com token por cliente + licença
> assinada offline + marca d'água + EULA. Sem ativação online.

#### Onda Empacotamento Dev/Prod & Atualização ⚪
> Separar **dois trilhos** claros: **Desenvolvimento** (tudo que o time precisa para
> desenvolver) e **Produção** (só o que vai ao cliente). Habilita a "distribuição por
> imagens" da Onda Licenciamento e define como o ambiente do cliente **se atualiza**
> com segurança. **Hoje é um trilho só (dev) — manter como está até esta onda.**
- [ ] **Compose por ambiente**: `docker-compose.dev.yml` (atual — código-fonte
  montado, hot-reload, porta do banco exposta para debug) × `docker-compose.prod.yml`
  (**imagens do registry**, sem bind mount de código, sem `--reload`, banco/fila
  **não** expostos, limites de recurso).
- [ ] **Scripts separados por trilho**: dev (build local, testes, seed) × produção
  (só `install`/`start`/`stop`/`update`/`backup`/`restore`, higienizados). O pacote de
  produção **não** leva `ROADMAP.md`, `docs/*`, `CLAUDE.md` nem o código-fonte.
- [ ] **Build & publicação de imagens versionadas**: pipeline que builda e publica
  `expoz-api`/`expoz-web`/`expoz-worker` num **registry próprio** (ex.: GHCR) com
  **tag por versão** (imutável) + canal `stable`. Cliente baixa com **token/pull secret**.
- [ ] **Docs de deploy higienizadas**: versão cliente de `INSTALL`/`BACKUP` **sem IP
  interno e sem nomes de ferramenta** (só capacidades funcionais).

**Fluxo de atualização de PRODUÇÃO (no cliente):**
- [ ] **Sem `git pull` e sem build local**: o `update.sh` de produção faz
  `docker compose pull` da nova tag + `up -d`; as **migrações do banco rodam no boot**
  (init_db idempotente — já existe). Nada de recompilar na VM do cliente.
- [ ] **Backup automático ANTES de atualizar**: o update chama o `backup.sh` e só
  então troca as imagens — rede de segurança embutida.
- [ ] **Rollback**: se o healthcheck falhar após subir, volta para a **tag anterior**
  (pin da última versão boa) e, se preciso, restaura o backup pré-update.
- [ ] **Versão fixada + changelog**: o cliente roda uma **tag fixa** (nunca `latest`);
  o fornecedor **promove** a `stable`. Cada atualização traz **notas de versão**.
- [ ] **Compatibilidade de migração**: migrações **forward-only e idempotentes**;
  mudança incompatível exige passo de migração versionado e testado antes de publicar.
- [ ] **Licença no update/boot**: a atualização revalida a licença (amarra com a Onda
  Licenciamento) — conforme o rigor escolhido.

#### Onda IA-Sec — Pentest de aplicações de IA/LLM (nova linha vendável) 🔵
> Serviço novo que quase ninguém no mercado local oferece.
- [ ] **Teste de apps/agentes de IA** do cliente seguindo **OWASP Agentic Top 10 +
  LLM Top 10**: prompt/indirect injection, abuso de ferramenta, vazamento de
  system prompt, RAG poisoning, excesso de permissão de ferramenta.
- [ ] Biblioteca de payloads de injeção + avaliação automática do comportamento.
- [ ] Relatório específico de risco de IA (mapeado a OWASP GenAI / MITRE ATLAS).

#### Transversal — Arquitetura MCP (futuro, habilitador)
- [ ] Expor nossos coletores como **ferramentas MCP** (entrada/saída padronizada)
  para o agente orquestrar — e avaliar MCP do cliente como superfície de ataque.

### Fontes (dez/2026)
- Pentest com IA / players: itwire, Simbian, Aikido, candid.technology, ken huang.
- Funding: XBOW/RunSybil/NodeZero/Terra/Novee/Armadin/Synack/Parameter (eu-startups,
  ventureradar, YC, Wikipedia, resilientcyber).
- CTEM/AEV: Gartner (abstracts), The Hacker News, Picus, Vectra, IBM, Rapid7.
- IA-Sec: OWASP GenAI Security Project (Agentic Top 10 / LLM Top 10), arXiv SoK
  "Attack Surface of Agentic AI".
- MCP: arXiv PentestMCP (2510.03610), PentestChain (2609.18120), MCP security.
> Muitas fontes são blogs/agregadores — números de rodadas/percentuais são
> secundários; a direção (tendências) é consistente entre elas.

---

## Decisões em aberto (precisam da sua escolha)

1. **VPN**: WireGuard (simples/rápido) vs OpenVPN (compatível com mais clientes)?
   Sugiro suportar os dois, começando por WireGuard.
2. **Exploração**: confirmo a abordagem *operador-no-loop* (nada autônomo). OK?
3. **Topologia**: biblioteca de grafo (ex.: Cytoscape.js) — leve e poderosa.
4. **Internal agent**: interessa um coletor que o cliente roda na rede dele?
5. **Licença**: quando faltar/expirar, a ferramenta **bloqueia o acesso** ou entra
   em **modo limitado** (lê, não roda scan)? E ativação **offline** (recomendado)
   vs **online** (revogável, mas depende de rede)?
6. **Agente de endpoint**: **construir** o nosso ou **integrar um open-source**
   (osquery/Wazuh) sob a nossa UI? E escopo inicial: só **servidores** ou já incluir
   **desktops**?
7. **Empacotamento/atualização**: **registry próprio** (GHCR) com tag por versão e
   canal `stable`? E **rollback automático** por healthcheck — sim, ou atualização
   manual com backup prévio?

---

## Minha recomendação de sequência

**Agora:** Onda 0 (tipos de engagement + NDA + abstração de nomes + gestão de
achados) — baixo risco, alto valor, destrava o resto.
**Depois:** Onda 1 (recon recursivo + mapa de tecnologias) e Onda 2 (topologia),
que é onde a plataforma vira "profissional" de verdade e gera os slides que você
mostrou. VPN e exploração (Ondas 3–4) vêm quando a base estiver sólida.
