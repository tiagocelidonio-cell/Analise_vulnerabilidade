# EXPOZ — Roadmap de Produto

> De **scanner de vulnerabilidades** para **plataforma de Gestão Contínua de
> Exposição (CTEM) + Validação Adversarial (AEV) + Pentest assistido por IA**,
> com governança de ponta a ponta — autorização, escopo, auditoria.

Este documento é a visão e o plano. Cada onda entrega valor sozinha; marcamos os
itens conforme são concluídos. Nada aqui quebra o que já existe.

Legenda de status: `[x]` concluído · `[~]` parcial / em andamento · `[ ]` previsto.

---

## Princípios (não negociáveis)

- **Governança primeiro.** Nenhuma ação ofensiva sem autorização e escopo
  definido, com registro em auditoria. Na **consultoria**, NDA + termo por
  engagement; na **empresa**, ciência de uso seguro — nunca indisponibilidade.
- **Operador no comando.** Exploração e validação são *assistidas* — o operador
  confirma cada passo. Nunca um "worm" autônomo. **Sem DoS**, sem movimento
  lateral automático irrestrito.
- **Leitura, nunca escrita, em ambiente sensível.** OT/ICS e agentes de endpoint
  são **somente leitura** — nunca alteram estado de PLC nem de host.
- **Transparência de marca, não de ferramenta.** A UI mostra *capacidades* com
  nomes funcionais ("Descoberta de Portas"), nunca o binário ("nmap"). O mapa
  interno existe só para quem mantém o código.
- **Tudo rastreável.** Cada achado tem evidência bruta reproduzível, data/hora,
  alvo e quem rodou. Relatórios no nível profissional.
- **Escopo é lei.** Todo alvo é validado contra o escopo autorizado antes de
  qualquer toque.
- **Privacidade do cliente.** Dados de um cliente/unidade nunca vazam para outro;
  o benchmarking entre clientes é sempre anonimizado.

---

## Estado atual (o que já temos — nov/2026)

**Núcleo CTEM/AEV (a base forte):**
- **EASM / ASM em etapas**: descoberta de hosts vivos → portas → web →
  tecnologias → … Cada etapa usa o resultado da anterior, grava no banco ao
  terminar (achados incrementais) e registra status/falha por etapa. Etapas
  selecionáveis; falha de uma não derruba o scan. Parar/Pausar/Retomar + heartbeat.
- **Coletores**: enumeração de subdomínios (2 fontes), portas/serviços, fingerprint
  web, conteúdo exposto, OSINT (e-mails/domínios/IPs), tecnologias, screenshot,
  rede e proteções (DNS/CDN/WAF/DMARC/SPF/DNSSEC), vulnerabilidades (templates +
  CVE por versão), vazamentos, Google Dorks (API oficial).
- **OT/ICS somente leitura**: Modbus, S7, BACnet, MQTT — leitura ativa de identidade, nunca
  escreve.
- **Validação de Exposição (AEV) — concluída**: selo por achado
  (CONFIRMADO/EXPOSTO/MITIGADO/INFERIDO/INFORMATIVO), alcançabilidade, matriz
  re-pesada pela exposição, EPSS/KEV como filtro, cadeia de ataque até o impacto.
- **RBVM**: score dinâmico (CVSS + EPSS + KEV + exposição + valor de negócio).
- **Correlação de CVE**: local + NVD, EPSS/KEV, remediação cacheada, base de CVE
  baixável e monitorada.
- **Falsos-positivos / compensating controls**: rebaixa por WAF/auth, recheck
  closed-loop das explorações confirmadas.

**Programa, governança e entrega:**
- **Ciclo de vida do achado**: aberto → confirmado → em correção → corrigido →
  aceito (risco) → falso-positivo, com reteste, responsável e SLA/MTTR.
- **Exceções / aceite de risco** com validade; a reativação automática
  ainda não funciona (REQ-06).
- **Multi-modo**: **consultoria** (carteira de clientes, consultores) e **empresa**
  (unidades de negócio, tenant único) — vocabulário e governança adaptados.
- **Validação SAFE/avançada** (não-destrutiva) em background.
- **Agente de IA (analista)**: lê os fatos provados, escreve risco/remediação —
  nunca ataca. **Agente orquestrador (fatia 1)**: planeja o próximo passo, operador
  aprova cada ação.
- **Relatórios**: por engagement (profissional), **consolidado executivo** (reúne
  panorama, programa, matriz, AEV, ranking, CVEs, insights) e **benchmarking**
  anonimizado (só consultoria); exportações CSV; dashboards customizáveis.
- **Administração**: usuários/papéis, integrações/API keys, identidade visual,
  fuso, base de CVE; **auditoria** das alterações, ainda não
  protegida contra exclusão (REQ-07).
- **Operação**: deploy/backup/restore em um comando; EXPOZ auto-hospedado em VM.

---

## Arquitetura de execução

### As 4 camadas
```
[Capacidade na UI] -> [Módulo] -> [Motor: ferramenta/script] -> [Normalização] -> [Achado]
"Descoberta de Portas"  port_scan   nmap (ou fallback Python)     parser CollectedFact  Finding + Evidência
```
- **Capacidade (UI):** nome funcional, neutro. O usuário nunca vê o binário.
- **Módulo:** código Python no worker que monta o comando, roda e lê a saída.
- **Motor:** ferramenta open-source consagrada **ou** script Python próprio
  (fallback). Tudo roda em 2º plano, na fila (ARQ), no container do worker — com
  Parar/Pausar, heartbeat e validação de escopo.
- **Normalização:** cada saída vira `CollectedFact` → `Finding` com evidência bruta.

### "Agente" — 4 significados (para não confundir)
1. **Agente de IA (Claude):** *analisa*, não ataca. (já existe)
2. **Agente orquestrador:** encadeia a descoberta e roda módulos em paralelo —
   automação orquestrada, não IA. (fatia 1 pronta)
3. **Agente de rede (interno):** coletor que o cliente roda na rede dele e devolve
   resultados — alternativa à VPN. (futuro)
4. **Agente de endpoint:** software leve **em cada host** do cliente, inventaria
   SO/software/versão/patch e monitora de dentro. **Somente leitura.** (futuro)

### Mapa técnico interno (só para quem mantém o código)
> Na UI tudo aparece como capacidade. Esta tabela não vai para o cliente.

| Capacidade (UI) | Motor principal | Fallback / complemento |
|---|---|---|
| Enumeração de Ativos | subfinder + amass (passivo) | crt.sh, DNS, wordlist própria |
| Descoberta de Portas/Serviços | nmap (`-sT -sV`) | scanner TCP próprio |
| CVE por versão | nmap `vulners`/`vulscan` | correlação NVD por banner |
| Verificação de Vulnerabilidades web | nuclei | sondas HTTP próprias |
| Fingerprint / Tecnologias | headers/cookies/HTML (Python) | — |
| Conteúdo exposto | brute de caminhos (Python) | Wayback |
| OSINT | site + Google CSE + crt.sh | — |
| Captura de tela | Chromium headless | — |
| Vazamentos | Have I Been Pwned | — |
| OT/ICS (leitura) | sondas de protocolo (Python) | — |
| Validação SAFE/avançada | sondas HTTP não-destrutivas | — |

---

## Pilares

1. **Engagements & Governança** — tipos de trabalho, NDA/ciência, escopo, VPN, auditoria.
2. **Reconhecimento** — de um domínio a *tudo* (OSINT → descoberta recursiva).
3. **Superfície de ataque & Tecnologias** — inventário vivo + mapa de tecnologias.
4. **Gestão de Vulnerabilidades** — ciclo de vida, reteste, priorização por risco.
5. **Validação de Exposição (AEV)** — provar explorabilidade neste ambiente.
6. **Exploração & Pós-exploração** — assistida, gated, com escalonamento guiado.
7. **Visualização** — topologia do ambiente colorida por risco.
8. **Orquestração** — muitas ferramentas em 2º plano, resultado normalizado.
9. **Relatórios & Métricas** — executivo + técnico + dashboards.
10. **Threat Intelligence** — a base de CVE como inteligência viva.
11. **Plataforma enterprise** — integrações, conformidade, SSO, multi-tenancy.

---

## Ondas

### ✅ Concluídas (em uso)
- **Fundamentos de engagement & marca** — tipos de engagement, NDA/ciência,
  abstração de nomes de ferramenta, auditoria, ciclo de vida do achado.
- **Reconhecimento em grafo** — pipeline que re-alimenta a fila (domínio →
  subdomínio → IP → porta → serviço), superfície consolidada, mapa de tecnologias.
- **Topologia visual com risco** — grafo do ambiente, cor = risco, clicável.
- **Validação de Exposição (AEV)** — selo, alcançabilidade, matriz re-pesada,
  cadeia de ataque até o impacto.
- **Threat Intelligence (base)** — data de publicação dos CVEs, painel "CVEs
  recentes", "relevantes para você" (cruzamento com tecnologias da carteira).
- **Relatórios** — consolidado executivo, benchmarking anonimizado, por engagement.

### 🔴 Confiabilidade e segurança da plataforma — P0 (depois dos UI-13 a UI-17)
> Defeitos em recursos já existentes. Situação de cada confirmação e critérios de
> aceite em `docs/MATRIZ_PO_NIST.xlsx`.
- [ ] **REQ-01** Falha corrigida que reaparece volta a "aberto".
- [ ] **REQ-02** Tendência conta só exposição aberta.
- [ ] **REQ-03** Reteste com alvo fora do ar é "inconclusivo", nunca "corrigido".
- [ ] **REQ-04** Certificado TLS vencido gera achado.
- [ ] **REQ-05** Monitoramento configurável por cliente, sem validação intrusiva.
- [ ] **REQ-06** Aceite de risco vencido reabre sozinho.
- [ ] **REQ-07** Auditoria protegida contra exclusão, com registro de login.
- [ ] **REQ-08** Limite de tentativas no login (parte 1) e segundo fator opcional
      (parte 2, depois do REQ-09).
- [ ] **REQ-09** Chaves cifradas no banco, relatórios só pelo painel e sem token na URL,
      CORS restrito.
  Plano de REQ-08 e REQ-09 aprovado: `docs/REVISAO_REQ08_09.md`.

**Achados na auditoria da 0.2.0, também P0, aprovados para a S1:**
- [ ] **REQ-35** CVE por versão sem zero falso: o que não foi consultado aparece como
      "não consultado", nunca como "sem CVE".
- [ ] **REQ-36** Severidade reflete o CVE, com ou sem chave de IA.
- [ ] **REQ-38** KEV e EPSS indisponíveis aparecem como "não consultado".
- [ ] **REQ-45** Teste de credenciais só confirma senha com prova real de autenticação.
- [ ] **REQ-46** Monitoramento com escopo acima do teto auto-pausa com motivo visível (P2).

**Ajuste de tela, P2:**
- [ ] **UI-18** Painel legível no celular: barra de clientes recolhida em tela estreita.

**P1 junto do REQ-02:**
- [ ] **REQ-34** Relatório por cliente conta diagnóstico como achado, com o mesmo
      total do painel.

### 🚧 Em andamento (fechar primeiro)
- **Agente IA — encadeamento** 🟠
  - [x] Orquestrador fatia 1: planeja o próximo passo; operador aprova cada ação.
  - [ ] **REQ-30** Agentes especialistas (recon, web, credenciais, API) encadeados
        pós-aprovação, no escopo, não-destrutivos, com evidência. Depois da S6.
  - [~] Narrativa automática da cadeia de ataque (sempre o caminho *provado*).
- **Serviço/CTEM — vender como serviço contínuo** 🟢
  - [ ] **Modo contínuo**: re-scan agendado por engagement, tendência de exposição
        no tempo, diffs de achados ("o que mudou desde o último ciclo").
  - [ ] **REQ-28 e REQ-29 Portal do cliente** (read-only): acompanha achados, risco,
        status e reteste — o entregável de assinatura. Depois da S3. Critérios em
        `docs/REQUISITOS_PORTAL_AGENTES.md`.
  - [ ] Proposta/SOW e catálogo de serviços (one-shot vs contínuo).
  - [ ] SLAs e alertas: achado crítico novo → notifica; reteste sob demanda.
- **Threat Intelligence — feed e alertas**
  - [ ] Feed de novidades (KEV novos, avisos, campanhas) via fontes públicas/RSS.
  - [ ] Alertas quando CVE novo em KEV casar com a carteira (painel + e-mail).
  - [ ] Boletim periódico da carteira (opcional).
- **Relatórios profissionais (transversal)**
  - [~] Padrão executivo + técnico, templates reutilizáveis.
  - [ ] Exportar topologia para o relatório (imagem/PDF).

### 🔜 Próximas — trilhas novas (da pesquisa de mercado)

#### Onda Supply-chain / Código 📦 (NOVA)
> Análise do código e das dependências do cliente — embrulhando OSS maduro sob a
> nossa UI. Encaixa nos engagements **whitebox/graybox**; precisa de acesso ao
> repositório (upload ou clone com token do cliente). Barato, rápido, alto valor.
- [ ] **SCA (Software Composition Analysis)**: dependências open-source e
      transitivas (package.json, pom.xml, requirements.txt, go.mod) → CVE + licença.
      Motor: trivy / grype / osv-scanner.
- [ ] **SAST** do código próprio: análise estática por regras. Motor: semgrep.
- [ ] **Detecção de segredos**: chaves/tokens/senhas em commits, imagens e configs.
      Motor: gitleaks / trufflehog.
- [ ] **IaC Security**: Terraform, CloudFormation, Helm, Dockerfile contra políticas.
      Motor: checkov / tfsec / kics.
- [ ] **SBOM**: inventário de componentes gerado no scan (CycloneDX/SPDX).
- [ ] Entra no ciclo de vida do achado e no relatório, como qualquer capacidade.

#### Onda Integrações & Conformidade 🔌 (NOVA)
> A "cola" enterprise — é o que torna o EXPOZ vendável para cliente grande e
> fecha o laço de remediação com as ferramentas que o cliente já usa.
- [ ] **SSO SAML/OIDC + SCIM**: login federado (Okta, Entra ID) e provisionamento
      automático de usuários.
- [ ] **ITSM bidirecional (Jira / ServiceNow)**: abre chamado com contexto técnico,
      mapeia dono do ativo, aplica SLA e **fecha no reteste** quando a falha some.
- [ ] **SOAR / webhooks**: gatilhos ("nova CVE crítica em ativo externo") →
      Slack/Teams/webhook; playbooks simples de notificação e abertura de chamado.
- [ ] **Ingestão de terceiros (hub CTEM)**: importar achados de scanners externos,
      SAST/SCA, EDR e pentest manual; normalizar severidade e deduplicar por ativo.
- [ ] **Export para SIEM / Data Lake**: API REST/GraphQL + webhooks + streaming
      (Splunk, Sentinel, Power BI, Snowflake).
- [ ] **Conformidade & evidências**: mapear hardening, patches, exceções e achados
      a ISO 27001 / PCI-DSS / NIST CSF / SOC 2 / HIPAA / **LGPD**; relatórios de
      auditoria prontos por controle.

#### Onda Scan autenticado e qualidade do achado 🔑 (NOVA — antes do agente)
> Entra no servidor com credencial, **somente leitura**, sem instalar nada.
- [ ] **REQ-10 Scan autenticado**: Linux por SSH, depois Windows por WinRM. Lista
      SO, pacotes e patches e correlaciona CVE. Base para SBOM, EOL e hardening.
- [ ] **REQ-11 Fim de suporte (EOL/EOS)** a partir das versões detectadas.
- [ ] **REQ-16 Inventário criptográfico**: protocolos, cifras, chaves e algoritmos
      vulneráveis à computação quântica.
- [ ] **REQ-27 Versão desconhecida não associa CVE**: mostra "versão não
      identificada" e lista os CVEs possíveis à parte.
- [ ] **REQ-23 Campanhas de remediação**: meta, prazo e progresso por equipe.
- [ ] **REQ-31 Títulos de achado no idioma do painel** (a partir da S3). Hoje o texto
      do título identifica o achado: separar a chave do texto antes de traduzir.
- [ ] **REQ-37 Procura de ativos novos** no monitoramento (P1); o que estiver fora do
      escopo é só listado.
- [ ] **REQ-32 Cobertura real**: ativos do escopo verificados por completo dentro do
      prazo definido para o cliente. Sem dado, o painel mostra "Sem informações".

#### Onda Agentes de Endpoint 🟤 (já prevista — o maior multiplicador)
> Agentes **nos servidores e desktops** do cliente, monitorando vulnerabilidades
> **de dentro**, continuamente. Uma única entrega destrava ~9 itens da matriz:
> VA por agente, SBOM real, EOL/EOS, runtime, FIM, hardening CIS, patch, extensões
> de navegador, saúde de sensores. **Somente leitura — nunca altera o host.**
- [ ] **Agente leve multiplataforma** (Windows/Linux/macOS): inventaria SO + patch
      + software/versões. Assinado, mínimo, sem abrir portas de entrada.
- [ ] **Canal seguro** (mTLS, por engagement): o agente **sai** para a plataforma;
      nada de inbound no host. Reusa o canal do agente interno/VPN.
- [ ] **Correlação contínua com a base de CVE** → postura por host, "o que mudou".
- [ ] **Priorização por exposição (AEV)**: CVE em host alcançável pesa mais.
- [ ] **EOL/EOS**: cruza versões inventariadas com bases de ciclo de vida.
- [ ] **FIM** (File Integrity Monitoring): alterações em arquivos/registros críticos.
- [ ] **Hardening CIS/STIG** por host (somente leitura/relato).
- [ ] **Ciclo de correção e reteste por host** → alimenta o portal do cliente.
- [ ] **Gestão de frota**: versão, último check-in, saúde; auto-update controlado.
- [ ] **Governança**: só em hosts autorizados, auditoria de cada coleta, opt-in.
> **Decisão em aberto:** construir o agente ou integrar open-source (osquery/Wazuh)
> sob a nossa UI. Começar por **servidores Linux + Windows**; desktop depois.

#### Onda IA-Sec — Pentest de aplicações de IA/LLM 🔵 (nova linha vendável)
> Serviço que quase ninguém no mercado local oferece. Pequeno e muito diferenciado.
- [~] **AI-SPM / Shadow AI**: inventário de MCP servers e apps de IA (já há scan de
      MCP e de app de IA) — ampliar para descoberta e governança.
- [ ] **Teste de apps/agentes de IA** por OWASP **Agentic Top 10 + LLM Top 10**:
      prompt/indirect injection, abuso de ferramenta, vazamento de system prompt,
      RAG poisoning, excesso de permissão.
- [ ] Biblioteca de payloads + avaliação automática do comportamento.
- [ ] Relatório de risco de IA (mapeado a OWASP GenAI / MITRE ATLAS).

### 🧊 Horizonte — profundidade pentest, nuvem e identidade

#### Onda Acesso interno (pentest interno) 🏠
- [ ] **VPN por engagement** (WireGuard/OpenVPN): scans roteiam pela VPN, isolados.
- [ ] **Agente/worker interno** quando VPN não é viável.
- [ ] Descoberta de rede interna (hosts sem ping, segmentos, serviços).
- [ ] **Módulo Wi-Fi via agente no notebook do operador** (Kismet/Aircrack/Wifite):
      só redes autorizadas, captura alvo, **sem desautenticação em massa**.
      Pré-requisito honesto: Linux + root + adaptador com modo monitor/injeção.

#### Onda Exploração assistida & pós-exploração (gated) 🔒
> Só em Pentest + autorização. Operador confirma cada passo. Trava dura anti-DoS.
- [~] **Exploração Web (XSS/SQLi)** não-destrutiva, gated por `allow_exploitation`.
- [ ] **Biblioteca de módulos** (CVEs conhecidos, defaults, exposições), no escopo.
- [ ] **Ataques dirigidos por tecnologia**: bancos expostos sem auth (Redis/Mongo/
      Elastic), auditoria WordPress, painéis/roteadores com default, PHP/phpinfo/.env.
- [ ] **Validação dirigida por CVE** (verificação SEGURA, nunca RCE destrutivo).
- [ ] **Escalonamento guiado** e **cadeia de ataque** (foothold → pivot → alvo).
- [ ] **AD/interno** (🏠🔒): Responder, BloodHound, caminhos de privilégio.

#### Onda Nuvem ☁️ (NOVA — trilha coerente mas pesada; por último)
- [ ] **CSPM**: conectores AWS/Azure/GCP/OCI, regras de postura (buckets públicos,
      redes abertas, KMS, logs desabilitados).
- [ ] **CWPP agentless**: snapshot de volumes, scan fora da instância.
- [ ] **Container & registries**: scan de imagens (ECR/ACR/GCR/Harbor) + runtime k8s.
- [ ] **Serverless**: pacotes de função + variáveis + roles IAM.
- [ ] **CIEM**: permissões IAM atribuídas vs usadas → menor privilégio.

#### Onda Orquestração robusta
- [ ] **Framework de módulos plugáveis** (entrada/saída normalizada) orquestrando
      dezenas em paralelo, deduplicando e correlacionando.
- [ ] **Perfis de varredura** (rápido/completo/furtivo) + rate-limit/stealth.
- [ ] Observabilidade: fila, recursos, tempo por módulo.
- [ ] **Arquitetura MCP**: expor coletores como ferramentas MCP + avaliar MCP do
      cliente como superfície de ataque.

### ⚙️ Operacional (trilho paralelo — ativar quando for comercializar)

#### Onda Empacotamento Dev/Prod & Atualização ⚪
> Dois trilhos: **Desenvolvimento** (tudo para desenvolver) × **Produção** (só o
> que vai ao cliente). Habilita a distribuição por imagens. **Hoje é um trilho só.**
- [ ] **Compose por ambiente**: `docker-compose.dev.yml` × `docker-compose.prod.yml`
      (imagens do registry, sem bind de código, banco/fila não expostos, limites).
- [ ] **Scripts separados**: dev (build/testes/seed) × produção (install/start/stop/
      update/backup/restore). O pacote de produção não leva `ROADMAP.md`, `docs/*`,
      `CLAUDE.md` nem o código-fonte.
- [ ] **Build & publicação de imagens versionadas** num registry próprio (GHCR),
      tag por versão + canal `stable`, pull com token por cliente.
- [ ] **Docs de deploy higienizadas** (sem IP interno, sem nomes de ferramenta).
- [ ] **Atualização de produção**: `docker compose pull` + `up -d` (sem git pull/
      build na VM); migrações no boot; **backup automático antes**; **rollback** por
      healthcheck; tag fixa + changelog; migrações forward-only; revalida licença.

#### Onda Licenciamento & Anti-pirataria 🟣
> Sendo auto-hospedado, **não existe proteção 100%** — a meta é encarecer muito a
> cópia e torná-la rastreável e sem suporte.
- [ ] **Distribuição por imagens** (não o fonte) com token por cliente 🔴 — maior ganho.
- [ ] **Licença assinada offline** (Ed25519): licenciado, validade, limites, opcional
      impressão digital da máquina. Valida no boot; expira → modo limitado. Sem internet.
- [ ] **CLI privado de emissão** (só do fornecedor).
- [ ] **Marca d'água nos relatórios** (licenciado + id embutidos).
- [ ] **EULA / termo nominal**.
- [ ] (Opcional) **Ativação online** com tolerância offline, para revogação remota.
- [ ] **Blindagem de código** ao distribuir binário (Nuitka/Cython).
> **Recomendação:** imagens com token + licença offline + marca d'água + EULA. Sem ativação online.

---

## Ordem recomendada de execução

A ordem equilibra **valor**, **esforço**, **risco** e **vendabilidade**. Divido em
fases; cada fase entrega algo comercializável antes da próxima.

### Fase A — Consolidar e vender o que já existe
1. **Fechar o Agente IA (encadeamento)** — transforma a fatia 1 em fluxo real.
2. **Serviço/CTEM: modo contínuo + portal do cliente** — é o que vira **assinatura**.
3. **Threat Intelligence: feed + alertas** — mantém o cliente engajado entre ciclos.
> *Paralelo, quando for instalar em cliente:* **Empacotamento Dev/Prod** +
> **Licenciamento** — operacional, destrava a venda sem ser capacidade.

### Fase B — Largura barata e diferenciada
4. **Supply-chain / Código 📦** — SCA/SAST/segredos/IaC via OSS. Rápido, +4 na matriz.
5. **IA-Sec (pentest de LLM) 🔵** — linha nova, pequena e muito diferenciada.

### Fase C — Enterprise
6. **Integrações & Conformidade 🔌** — SSO, ITSM, SOAR, ingestão 3rd-party, SIEM,
   conformidade. Abre porta em cliente grande.
7. **Agentes de Endpoint 🟤** — o maior multiplicador; pesado, por isso depois que
   B e o começo de C já estejam rendendo.

### Fase D — Profundidade e nuvem
8. **Acesso interno (VPN/agente) 🏠** e **Exploração assistida 🔒** — coração do
   pentest; gated e cuidadoso.
9. **Nuvem ☁️** — CSPM/CIEM/CWPP/container/serverless. Trilha pesada, por último.
10. **Orquestração robusta + MCP** — amarra tudo quando o número de módulos crescer.

> **Decisão (30/12/2026):** depois dos P0, priorizar **largura CTEM/enterprise**:
> código e dependências, alertas, integrações e conformidade. O scan autenticado
> vem antes do agente de endpoint. Profundidade de pentest segue na Fase D.

## Prontidão comercial e conformidade (31/12/2026)

> Direção do Tiago: o EXPOZ precisa do conjunto de uma boa plataforma de mercado,
> estar pronto para RFIs e ter registro e trilha de certificação.
> Detalhe em `docs/PRONTIDAO_RFI.md` e `docs/CERTIFICACOES_E_REGISTRO.md`.

- [ ] **REQ-39** Soberania e privacidade de dados (LGPD) — P1.
- [ ] **REQ-40** Segurança do próprio produto: SDLC seguro, SBOM, divulgação — P1.
- [ ] **REQ-42** Registro no INPI (software + marca) e LICENSE/EULA — P1, começar já.
- [ ] **REQ-41** Documentação, suporte e SLA — P2.
- [ ] **REQ-43** Conformidade multi-framework (CIS, ISO 27001, LGPD) — P2.
- [ ] **REQ-44** Alta disponibilidade e recuperação testada — P2.

Entram depois da S2 (a plataforma segura primeiro), menos o registro INPI, que
pode correr em paralelo. Prioridade a confirmar com o Tiago.

### O que NÃO perseguir (custo alto, baixo encaixe)
CAASM completo (ingestão de CMDB/MDM/EDR/AD), monitoramento passivo SPAN/TAP,
tráfego east-west, mobile/MDM, AD/Entra ID **contínuo** (o pentest já cobre AD sob
demanda). São features de mega-plataforma; fora do nosso modelo por ora.

**Também fora (30/12/2026):** aplicar patch, mitigar no host e isolar máquinas. O
EXPOZ nunca altera o host: recomenda a correção e, no futuro, abre chamado.

---

## Decisões em aberto (precisam da sua escolha)

1. ✅ **Direção de produto:** largura CTEM/enterprise (30/12/2026).
2. **Agente de endpoint:** construir o nosso ou integrar open-source (osquery/Wazuh)?
   Escopo inicial: só **servidores** ou já **desktops**?
3. ✅ **Integrações primeiro:** e-mail e webhook, depois Jira (30/12/2026).
   Conformidade: NIST CSF 2.0, depois ISO 27001 e LGPD.
4. **Nuvem:** começar por **AWS**, **Azure** ou **GCP**?
5. **VPN:** WireGuard (simples) vs OpenVPN (compatível)? Sugiro os dois, WireGuard antes.
6. **Exploração:** confirmo *operador-no-loop*, nada autônomo. OK?
7. **Licença:** ao expirar, **bloqueia** o acesso ou entra em **modo limitado**
   (lê, não roda scan)? Ativação **offline** (recomendado) vs **online**.
8. **Empacotamento:** **registry próprio** (GHCR) com tag por versão + `stable`?
   **Rollback automático** por healthcheck?

---

## Revisão de mercado — dez/2026

> O objetivo é uma plataforma **robusta e vendável** de CTEM/AEV + pentest com
> agentes de IA. Direções consistentes entre as fontes.

- **Pentest autônomo com agentes de IA** virou categoria com muito capital: XBOW
  (web/API), Horizon3 **NodeZero** (rede/AD/cloud/k8s), **RunSybil** (orquestrador
  + especialistas), Terra, Novee, Armadin, **Synack Sara**, YC **Parameter**
  (pentest contínuo). Padrão: **1 orquestrador + N especialistas**.
- **CTEM** consolidou e converge num "Unified Exposure Management Platform"
  (Gartner). Dor nº1: **visibilidade da superfície** (93% sem visão precisa).
- **AEV — Adversarial Exposure Validation** (Gartner 2026): **validação > pontuação**.
  CVSS/EPSS são filtros; o que importa é **provar a explorabilidade neste ambiente**.
  Um fornecedor relata falso-crítico caindo 63%→9%. **É o que já entregamos.**
- **Segurança de IA** virou superfície vendável: OWASP **Agentic Top 10 (2026)** +
  LLM Top 10. Clientes têm apps/agentes de IA que precisam de pentest.
- **MCP** como substrato de orquestração — e nova superfície de ataque a avaliar.

**Nosso encaixe:** temos a base (ASM, CVE, topologia, exploração não-destrutiva,
AEV concluída, IA que analisa, multi-tenant com governança). O que a pesquisa
adiciona de novo e cabe: **código/supply-chain**, **integrações/conformidade** e
**nuvem** — as 3 ondas novas acima.

### Fontes (dez/2026)
- Pentest com IA / players: itwire, Simbian, Aikido, candid.technology, ken huang.
- Funding: XBOW/RunSybil/NodeZero/Terra/Novee/Armadin/Synack/Parameter.
- CTEM/AEV: Gartner (abstracts), The Hacker News, Picus, Vectra, IBM, Rapid7.
- IA-Sec: OWASP GenAI Security Project (Agentic/LLM Top 10), arXiv SoK "Attack
  Surface of Agentic AI".
- MCP: arXiv PentestMCP, PentestChain, MCP security.
> Muitas fontes são blogs/agregadores — números são secundários; a direção é consistente.
