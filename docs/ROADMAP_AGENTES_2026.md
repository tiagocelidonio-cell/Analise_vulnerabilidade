# Roadmap de Agentes de IA — revisão de mercado dez/2026

Pesquisa de tendências e plano para manter a Lozinsky VulnScope moderna e à
frente, com foco em facilidade, funcionalidades, orquestração e uso de agentes.

## A tese, em uma frase

O mercado de 2026 convergiu para o modelo que a nossa plataforma já encarna:
**orquestração de agentes com o operador no comando e prova de exploração como
padrão**. Não estamos defasados. O roadmap abaixo estende essa vantagem.

## Status de execução — entregue em dez/2026

As cinco fases do roadmap foram implementadas e testadas, cada uma com commit,
smoke e build verdes:

- **Fase 1 — Orquestração multi-agente.** O orquestrador divide o trabalho entre
  agentes especialistas com objetivo e critério de parada; o operador aprova cada
  passo.
- **Fase 2 — Auditoria e governança APTS.** Trilha de quem aprovou cada ação e
  declaração de conformidade alinhada ao OWASP APTS, com nível de autonomia.
- **Fase 3 — CTEM contínuo.** Tendência de exposição no tempo, o que mudou desde
  o último ciclo e re-scan agendado da base não-ofensiva.
- **Fase 4 — Pentest de aplicações de IA.** Injeção de prompt, jailbreak e
  vazamento das instruções do sistema, detectados por canário.
- **Fase 5 — Pentest de servidor MCP.** Fala o protocolo, lista as ferramentas do
  agente e aponta as sensíveis e a exposição sem autenticação.

Transversais B, prova de exploração, e F, experiência, avançaram junto com as
fases. Pendências de outra frente, Fase 2 de integrações e Fase 6 de OT/IoT da
revisão de plataforma, seguem em `docs/REVISAO_PLATAFORMA.md`.

---

## O que o mercado está dizendo

**1. IA agêntica é a tendência número um de cibersegurança para 2026.**
Gartner coloca a supervisão de IA agêntica no topo, e a preocupação central é a
proliferação não gerenciada de agentes dentro das empresas, mais rápida do que a
governança consegue acompanhar. A expectativa é a IA agêntica sair de piloto para
automação de CTEM em produção em 12 a 24 meses.

**2. Validação de Exposição Adversarial, a AEV, virou categoria.**
Gartner define AEV como a tecnologia que entrega evidência consistente, contínua e
automatizada da viabilidade de um ataque, acionada quando o risco material muda e
não pelo calendário. Nós já entregamos isso com os níveis confirmado, exposto,
mitigado e inferido.

**3. Autonomia total não é o modelo vencedor.**
A leitura consolidada do mercado é direta: pentest automatizado funciona, autonomia
total não. O modelo prático de 2026 combina a amplitude dos agentes com o julgamento
humano. É exatamente o nosso operador-no-loop.

**4. Os ataques com agentes de IA já são reais.**
O relatório de ameaças da Anthropic de setembro de 2026 descreve operações em que a
IA executou ou orquestrou a maior parte do ataque: enxames de agentes em que um
agente líder divide reconhecimento e pós-exploração entre subagentes paralelos, com
memória de campanha entre sessões. Em um caso, o atacante obteve controle
administrativo de um ambiente de nuvem em cerca de três horas. A IA torna os ataques
mais rápidos, maiores e mais amplos. Defender exige a mesma velocidade de agentes,
porém governada.

**5. A prova de exploração é a régua de qualidade.**
A leitura dominante é que uma ferramenta não deveria exibir um achado que não
consegue explorar, e que um achado marcado como vulnerável sem demonstração de
exploração é um sinal de alerta. É o nosso princípio de evidência.

**6. Já existe padrão de governança.**
O OWASP publicou o Autonomous Penetration Testing Standard, o APTS, com requisitos
em domínios como Imposição de Escopo, Controles de Segurança e Supervisão Humana,
além de três níveis de conformidade e quatro níveis de autonomia, do L1 Assistido ao
L4 Autônomo. Alinhar a plataforma a esse padrão é ativo de venda e de confiança.

**7. Nasceu uma nova linha: pentest de aplicações de IA.**
Com o OWASP Top 10 para Aplicações Agênticas de 2026, testar os agentes e as
aplicações de IA do próprio cliente virou serviço vendável: sequestro de objetivo,
mau uso de ferramentas, abuso de identidade e privilégio, injeção de prompt. Há
incidentes reais, como um agente autônomo que comprometeu uma plataforma interna de
IA por SQL injection.

**8. Os concorrentes correm para o mesmo lugar.**
XBOW levantou rodada superior a um bilhão de dólares e liderou ranking de pentester
autônomo. Horizon3 com o NodeZero é forte em rede e Active Directory, com web ainda
amadurecendo. RunSybil e Terra Security apostam em orquestrador mais agentes
especialistas, com humano no loop e entrega como serviço gerenciado em web, IA e
rede. O padrão do mercado é claro: orquestração multi-agente, humano no loop,
serviço contínuo e prova de exploração.

---

## Onde estamos frente ao mercado

| Tendência de mercado | Situação na VulnScope |
|---|---|
| Operador no loop, não autonomia total | **Já temos.** Agente propõe, operador aprova e revisa como na Nova Varredura. |
| AEV, prova de viabilidade do ataque | **Já temos.** Níveis de exposição e matriz repesada. |
| Prova de exploração como padrão | **Já temos.** Evidência por achado, inclusive negativa. |
| Orquestração multi-agente | **Parcial.** Um planejador determinístico com narrativa de IA. Falta o enxame de especialistas. |
| CTEM contínuo e portal do cliente | **Roadmap.** Hoje é sob demanda. |
| Pentest de aplicações de IA | **Roadmap.** Linha nova, pouca concorrência. |
| Governança APTS | **Base pronta.** Gates de escopo, autorização e segurança. Falta mapear e declarar o nível. |
| Arquitetura de orquestração MCP | **Roadmap.** Coletores como ferramentas componíveis. |

A conclusão: estamos no modelo certo. O trabalho é aprofundar a orquestração,
transformar em serviço contínuo e abrir a linha de IA.

---

## Os pilares do roadmap

### Pilar A — Orquestração multi-agente, operador no comando

O salto principal. Sair de um planejador único para um **orquestrador que coordena
agentes especialistas**: recon, web, credenciais, API, exploração e redação. Cada
agente é focado, com suas ferramentas, e o orquestrador divide o trabalho e junta os
resultados, espelhando o enxame do atacante, porém governado.

- **Memória de engagement compartilhada** entre os agentes, para o plano evoluir com
  o que já foi descoberto, sem repetir trabalho.
- **Encadeamento pós-aprovação**: aprovado um passo, o orquestrador aciona o próximo
  agente automaticamente dentro do escopo e para nos pontos de decisão.
- **Pontos de parada obrigatórios** antes de qualquer ação ofensiva ou de mudança de
  alcance, conforme a Supervisão Humana do APTS.
- **Narrativa da cadeia de ataque** escrita pela IA a partir dos fatos provados,
  nunca inventada, pronta para o relatório.

Base no código: já existe `app/ai/orchestrator.py` e o registro de coletores. O passo
é promover cada grupo de coletores a um agente com objetivo e critério de parada.

### Pilar B — Prova de exploração e AEV como padrão de qualidade

Reforçar o que já nos diferencia e é a régua do mercado.

- Todo achado sai com prova ou com uma nota honesta de não explorável.
- Priorização por alcançabilidade real, não por severidade teórica.
- Simulação do atacante de IA: reproduzir a velocidade do enxame multi-agente para
  testar se a detecção e a resposta do cliente aguentam, sempre não-destrutivo.
- Mapeamento dos achados e das cadeias ao MITRE ATT&CK, para falar a língua do
  defensor.

### Pilar C — CTEM contínuo e portal do cliente

Transformar o projeto pontual em serviço recorrente, que é para onde o dinheiro do
mercado está indo.

- **Reavaliação agendada** por engagement, com tendência de exposição no tempo e um
  resumo do que mudou desde o último ciclo.
- **Portal do cliente** somente leitura, com achados, risco, status de correção e
  reteste. Vira o entregável de assinatura.
- **Alertas e SLAs**: achado crítico novo dispara notificação, reteste sob demanda.
- **Gatilho por mudança material**, no espírito da AEV: revalida quando algo muda, não
  só quando o calendário manda.

### Pilar D — Pentest de aplicações de IA, a nova linha vendável

Testar os agentes e as aplicações de IA do próprio cliente, contra o OWASP Top 10 de
Aplicações Agênticas e o de LLM.

- Injeção de prompt, sequestro de objetivo, mau uso de ferramentas, abuso de
  identidade e privilégio, vazamento por memória envenenada.
- Teste de servidores MCP expostos pelo cliente, incluindo o risco de servidor MCP
  malicioso.
- Guardrails avaliados em vários pontos da execução do agente, não só na entrada.

Pouca concorrência madura aqui, e o volume de aplicações de IA nas empresas cresce
rápido. É a aposta de diferenciação de maior retorno.

### Pilar E — Governança e confiança, alinhadas ao APTS

Transformar nossos gates em um ativo de venda e de conformidade.

- Mapear os controles atuais aos domínios do APTS: Imposição de Escopo, Controles de
  Segurança e Supervisão Humana.
- **Declarar o nível de autonomia** da plataforma, hoje L2 Supervisionado caminhando
  para L3 Semi-Autônomo, com o operador aprovando cada ação ofensiva.
- **Trilha de auditoria** de cada decisão do agente e de cada aprovação humana, com
  carimbo de quem autorizou e quando.
- Sem DoS, não-destrutivo e saída autorizada continuam inegociáveis.

### Pilar F — Facilidade e experiência

Menos atrito, mais confiança, para o operador e para o cliente.

- **Abertura de engagement em um passo**, com modelos por tipo de trabalho.
- **O agente propõe o plano inteiro**, e o operador aprova em lote ou passo a passo.
- **Perguntas em linguagem natural** sobre o engagement: perguntar aos achados e
  receber a resposta com a evidência, sem filtrar tabela.
- **Fichas Como funciona** com fluxo visual em cada ferramenta, já entregues, agora
  também para cada agente.
- Painéis executivos com tendência, cobertura e prova.

### Pilar G — Arquitetura MCP, transversal e técnica

Expor os coletores como ferramentas componíveis por um protocolo padrão, para o
orquestrador e os agentes combinarem com clareza, e para testarmos os servidores MCP
dos clientes. Moderniza a arquitetura e abre a porta do Pilar D.

---

## Sequência recomendada

| Onda | Entrega | Esforço | Risco | Por que agora |
|---|---|---|---|---|
| 1 | Pilar A, orquestração multi-agente com encadeamento pós-aprovação | alto | médio | É o apelo central de agentes e o que o mercado cobra. |
| 2 | Pilar C, CTEM contínuo e portal do cliente | médio | baixo | Vira receita recorrente. |
| 3 | Pilar E, governança APTS e trilha de auditoria | médio | baixo | Destrava venda para empresas maiores. |
| 4 | Pilar D, pentest de aplicações de IA | alto | médio | Linha nova de maior diferenciação. |
| 5 | Pilar G, arquitetura MCP | médio | médio | Sustenta A e D a longo prazo. |
| — | Pilar B e F são transversais e avançam junto com as ondas. | — | — | — |

Antes das ondas acima, continuam na fila as pendências da revisão de plataforma: a
Fase 2 de integrações com backup e a Fase 6 de OT/IoT, descritas em
`docs/REVISAO_PLATAFORMA.md`.

---

## Como isso nos posiciona

- Contra XBOW e NodeZero, que correm para autonomia e web, o nosso trunfo é o modelo
  que o mercado valida como o certo: operador no comando, prova de exploração e
  governança, com uma nova linha de IA que eles ainda não têm madura.
- Contra o pentest tradicional, entregamos velocidade de agente com evidência e
  continuidade, não um PDF anual.
- Para o cliente, a mensagem é simples: testamos o seu ambiente, e também os seus
  agentes de IA, na velocidade de um atacante moderno, sem o risco de uma máquina
  solta.

---

## Fontes

Tendências e Gartner: [Vectra sobre CTEM e a previsão Gartner](https://www.vectra.ai/topics/ctem),
[The Hacker News, de assistiva a agêntica](https://thehackernews.com/2026/06/from-assistive-to-agentic-ai-shift.html),
[Sayers, resumo do Gartner Summit 2026](https://www.sayers.com/blog/gartner-security-risk-management-summit-2026/),
[Simbian, automação funciona e autonomia total não](https://simbian.ai/blog/automated-penetration-testing-2026),
[StationX, tendências 2026](https://app.stationx.net/articles/cybersecurity-trends).

Ataques com agentes de IA: [Anthropic, relatório de ameaças set/2026](https://www.anthropic.com/threat-intelligence-report-september-2026),
[CyberScoop](https://cyberscoop.com/anthropic-report-ai-enabled-cyber-attacks/),
[Fortune](https://fortune.com/2026/09/24/ai-could-make-more-companies-worth-hacking-anthropic-report-suggests/),
[Dig.Watch](https://dig.watch/updates/anthropic-reports-ai-misuse-in-cyberattacks).

Benchmarking de plataformas: [Security Boulevard, comparação 2026](https://securityboulevard.com/2026/11/autonomous-penetration-testing-in-2026-ridge-security-and-six-ai-pentesting-platforms-compared/),
[The Next Web, melhores por prova de exploração](https://thenextweb.com/news/best-autonomous-pentesting-tools-proof-exploit-2026),
[Cybersecurity Ventures](https://cybersecurityventures.com/6-of-the-best-autonomous-penetration-testing-companies-in-2026/),
[Synack, alternativas ao XBOW](https://www.synack.com/?p=27304).

Governança e IA: [OWASP APTS](https://owasp.org/projects/autonomous-penetration-testing-standard),
[Astra sobre o APTS](https://www.getastra.com/blog/security-audit/apts/),
[Milliman, red teaming de agentes de IA](https://www.milliman.com/pt-BR/insight/securing-ai-agents-assess-technology-vulnerabilities-red-teaming).
