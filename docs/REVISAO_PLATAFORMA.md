# Revisão minuciosa da plataforma — plano de otimização

Documento de trabalho para elevar o Lozinsky VulnScope a um padrão profissional
e coeso. Base: auditoria real do catálogo de ferramentas, das integrações e das
telas citadas. Cada item traz avaliação, recomendação e plano de teste.

## Princípios que guiam esta revisão

1. **Uma capacidade, um lugar.** Nenhuma funcionalidade duplicada em dois nomes
   diferentes. Se duas ferramentas fazem o mesmo, viram uma só com opções.
2. **Divulgação progressiva.** O essencial primeiro; o detalhe sob demanda. O
   operador vê o resumo, e aprofunda com um clique quando quiser.
3. **Visibilidade do estado.** A qualquer momento o operador sabe o que está
   rodando, o que foi feito e por quê — incluindo falhas, que também são prova.
4. **Reconhecer em vez de lembrar.** Alvos, portas e etapas aparecem para
   conferência antes de executar; o operador confirma, não digita de memória.
5. **Linguagem profissional e enxuta.** Texto direto, sem parênteses explicativos
   acumulados. A ferramenta inspira domínio, não parece um tutorial.
6. **Transparência técnica.** Cada ferramenta explica o que faz, como faz e o que
   não faz — sem DoS, não-destrutivo, dentro do escopo.

---

## 1. Auditoria das ferramentas — remover sobreposições

Catálogo atual e análise de sobreposição:

| Capacidade | Motor | Sobreposição | Recomendação |
|---|---|---|---|
| Enumeração de Ativos | subdomain_enum | — | Manter |
| OSINT | osint | parcial com Enumeração de Ativos na coleta de domínios | Manter, deixar claro o foco: e-mails, pessoas, pegada pública |
| Reconhecimento Web | http_probe, tech_detect | subconjunto de Varredura Web | Virar **etapa** dentro de Varredura Web |
| Mapeamento de Conteúdo | content_discovery | subconjunto de Varredura Web | Virar **etapa** dentro de Varredura Web |
| Busca por Exposições | google_dorks | fonte distinta de "achar arquivos" | Manter, renomear o eixo para a fonte: buscadores |
| Arquivos Históricos | wayback | fonte distinta de "achar arquivos" | Manter, agrupar com Busca por Exposições em "Exposições públicas" |
| Vazamentos | leaks | — | Manter, depende de integração |
| Rede e Proteções | net_recon | — | Manter |
| Descoberta de Portas | port_scan | núcleo de Varredura de Rede | Manter como base |
| Varredura de Rede | port_scan, http_probe, tech_detect, screenshot | sobrepõe Descoberta de Portas + web | Consolidar: é um **perfil** de Varredura, não ferramenta à parte |
| Varredura Web | http_probe, web_content, content_discovery, tech_detect, screenshot, web_vuln | engloba Reconhecimento Web, Mapeamento de Conteúdo e Verificação de Vulnerabilidades | **Ferramenta web única** com etapas selecionáveis |
| Detecção OT/IoT | port_scan | **idêntica a Descoberta de Portas** — não há detecção industrial real | **Corrigir ou remover.** Hoje engana: promete Modbus/S7/MQTT e só roda port scan |
| Verificação de Vulnerabilidades | web_vuln | já incluída em Varredura Web | Manter como etapa; expor isolada só no modo avançado |
| Exploração Web | web_exploit | — | Manter |
| Exploração de API | api_exploit | — | Manter |
| Ataque de Credenciais | cred_attack | — | Manter |
| Validação (SAFE) | validate | 3 pontos de validação na UI | Unificar entrada de validação |
| Validação avançada | validate_intrusive | idem | Unificar entrada de validação |

### Problemas confirmados

- **Detecção OT/IoT é fachada.** Usa `port_scan` sem nenhuma lógica de protocolo
  industrial. Ou implementamos detecção real de Modbus/S7/MQTT por banner/porta,
  ou removemos a ferramenta. Deixar como está é prometer o que não entrega.
- **Camadas web redundantes.** Reconhecimento Web, Mapeamento de Conteúdo,
  Verificação de Vulnerabilidades e Varredura de Rede são recortes de Varredura
  Web e Descoberta de Portas. O operador precisa adivinhar qual usar.
- **Validação espalhada.** Validação SAFE, Validação avançada, o botão "Validar
  exposição" e "Revalidar explorações" convivem sem hierarquia clara.

### Proposta de consolidação

Reorganizar por **fluxo de trabalho**, não por ferramenta solta:

1. **Reconhecimento** — Enumeração de Ativos, OSINT, Rede e Proteções, Exposições
   públicas que reúne buscadores e histórico.
2. **Varredura** — Descoberta de Portas com perfis básico e completo; Varredura
   Web única com etapas selecionáveis que cobrem conteúdo, tecnologias, captura de
   tela e verificação de vulnerabilidades.
3. **Exploração** — Exploração Web, Exploração de API, Ataque de Credenciais.
4. **Validação** — um único ponto com dois níveis, SAFE e avançada.

O mecanismo de etapas selecionáveis já existe no formulário. A mudança é de
organização e nomenclatura, não de motor — baixo risco técnico.

**Teste:** o smoke continua verde; E2E confirma que cada fluxo roda e que nenhuma
capacidade sumiu, apenas mudou de lugar.

---

## 2. Transparência por ferramenta — ficha técnica e fluxo

**Avaliação: faz todo sentido e eleva o nível.** É divulgação progressiva, um
princípio consagrado de interface. Bem feito, passa seriedade; mal feito, polui.

### Como manter profissional

Cada capacidade ganha uma **ficha técnica** acessível por um botão discreto do
tipo "Como funciona", no card e dentro da configuração:

- **Resumo** — uma frase do que entrega.
- **Como funciona** — parágrafo técnico, sob demanda, descrevendo o método.
- **Fluxo** — diagrama horizontal das etapas, gerado a partir dos sub-passos que
  já existem no catálogo de etapas. Visual limpo e consistente entre ferramentas.
- **Motor e técnica** — bibliotecas e abordagem, para o operador. É a exceção
  deliberada de expor nomes técnicos, como no console de depuração.
- **Limites** — o que a ferramenta não faz: sem DoS, não-destrutivo, escopo.

O conteúdo vem de **uma fonte única** de metadados por capacidade, para a
linguagem ficar padronizada e fácil de manter. O diagrama é desenhado uma vez e
reaproveitado; não há arte manual por ferramenta.

**Teste:** cada capacidade tem ficha preenchida; o fluxo renderiza em tema claro e
escuro; nada de texto cru ou campo vazio.

---

## 3. Linguagem e copy — tirar os parênteses, padronizar a voz

Revisão de todos os textos da interface:

- Remover parênteses explicativos. Reescrever como frases diretas. Onde o detalhe
  é útil, ele vai para a ficha técnica, não para o rótulo.
- Definir tom único: direto, técnico, confiante. Sem diminutivos, sem hedging.
- Padronizar títulos, botões e mensagens de estado.

**Teste:** varredura de strings sem parênteses nos rótulos; revisão visual das
telas principais.

---

## 4. Telas específicas

### 4.1 Integrações — configurador universal, sem perder as atuais

**Hoje:** catálogo fixo de quatro integrações com campos predefinidos. Não dá para
adicionar uma integração nova nem ajustar parâmetros.

**Proposta:** manter as quatro atuais exatamente como estão e **somar** um tipo
"Integração personalizada" com parâmetros livres:

- Nome e descrição.
- URL base.
- Tipo de autenticação: header, bearer, básica ou parâmetro de query.
- Nome do header ou parâmetro e o valor da chave.
- Botão "Testar conexão" que valida antes de salvar.

**Regra inegociável — não perder integrações existentes.** A mudança é **aditiva**.
As chaves atuais permanecem no mesmo lugar do banco. Antes de qualquer alteração:
backup da tabela de integrações, migração idempotente, e verificação pós-deploy de
que as quatro chaves continuam configuradas. Nada é removido nem renomeado.

**Teste dedicado:** snapshot das integrações antes e depois; conferir que NVD,
Claude, Google CSE e HIBP seguem "configurada"; só então liberar o deploy.

### 4.2 Barra superior e engrenagem — concluído em parte

- Engrenagem e botão de ajuda **aumentados e com contorno visível** — feito.
- A fazer: avaliar rótulo textual curto ao lado do ícone em telas largas.

### 4.3 Mapa — deixar mais bonito sem perder função

O mapa está funcional. Polimento visual proposto:

- Paleta refinada e profundidade suave nos nós, com leve sombra e brilho por risco.
- Tipografia e rótulos mais legíveis, com fundo translúcido.
- Animação de entrada discreta ao montar o grafo.
- Ícones por tipo de ativo mais nítidos; arestas com gradiente sutil.
- Modo apresentação para reunião com cliente, em tela cheia e alto contraste.

Tudo preservando o fundo claro, o balão, o clique direito e as cadeias de ataque.

### 4.4 Agente orquestrador — ações concretas e validação assertiva

- Robô removido do nome e da aba — feito.
- **Próximo passo:** ao aprovar uma ação, o agente abre o **mesmo painel de
  revisão da Nova Varredura** — alvos, portas, links e etapas visíveis para
  conferência — e o operador confirma. O agente propõe com assertividade o que
  será feito; a execução reaproveita o fluxo já validado dos scans.

---

## 5. Confiabilidade — revisar cada ferramenta de ponta a ponta

Checklist aplicado a **cada** capacidade:

- Executa o motor real e tem fallback quando a ferramenta externa falta.
- Produz evidência concreta, inclusive quando o resultado é negativo.
- Trata erro e registra o porquê no log, sem derrubar o scan.
- A falha vira prova no relatório, com explicação e, quando for web, print.
- Aparece corretamente na topologia e no relatório.

O Diagnóstico do motor já cobre presença e versão das ferramentas. Evolução:
um **teste funcional por ferramenta**, que roda uma verificação mínima real e diz
"operacional" ou "com problema", com o motivo.

---

## 6. Correções rápidas

- [x] Remover o robô do Agente orquestrador.
- [x] Remover o botão "Atualizar CVEs vistos".
- [x] Aumentar a engrenagem e o botão de ajuda.
- [x] Falhas como evidência no relatório, com print e explicação. **Fase 0.**
- [x] Proxy de saída configurável e nota de allowlisting de IP no engagement. **Fase 0.**

### Entregue nesta leva — Fases 0, 1 e 3

- **Fase 0** — Saída autorizada e allowlisting no engagement; coletores ativos
  roteiam pelo proxy. Falhas e cobertura viram seção de evidência no relatório,
  com print quando há.
- **Fase 1** — Catálogo consolidado de 18 para 12 capacidades, sem duplicatas.
  OT/IoT fachada removida; recortes web absorvidos pela Varredura Web; exposições
  unificadas. Ficha técnica com fluxo em cada ferramenta.
- **Fase 3** — Polimento visual do mapa e limpeza de copy sem parênteses nas
  telas principais e nas mensagens do agente.
- **Fase 4** — Ao aprovar uma ação, o agente abre a mesma revisão da Nova
  Varredura, com alvos, portas e etapas à vista para conferência antes de rodar.
- **Fase 5** — Teste funcional por ferramenta no Diagnóstico do motor: cada motor
  roda contra um alvo local controlado e reporta se está operacional.

Pendentes: **Fase 2** integrações com backup, **Fase 6** OT/IoT real conforme o
desenho da seção 7.1.

---

## 7. Fases sugeridas

| Fase | Entrega | Esforço | Risco |
|---|---|---|---|
| 0 | Correções rápidas restantes: falhas como evidência, proxy e allowlisting | baixo | baixo |
| 1 | Consolidação das ferramentas e ficha técnica com fluxo | médio | baixo-médio |
| 2 | Integrações: configurador universal, com preservação garantida | médio | médio — exige cuidado com dados |
| 3 | Polimento visual do mapa e revisão de copy sem parênteses | médio | baixo |
| 4 | Agente com revisão assertiva igual à Nova Varredura | médio | baixo |
| 5 | Teste funcional por ferramenta no Diagnóstico do motor | médio | baixo |
| 6 | Detecção OT/IoT real ou remoção honesta da ferramenta | médio | baixo |

Ordem recomendada: **0 → 1 → 3 → 4 → 2 → 5 → 6**. As integrações ficam para depois
da estabilização visual e de ferramentas, pelo risco de dados, e com backup.

---

## 7.1 Ferramenta de Automação Industrial — OT/IoT (fase futura, não priorizada)

A "Detecção OT/IoT" antiga era fachada: rodava só scan de portas. A versão real
fala os protocolos industriais e extrai identidade de forma segura. É onde a
nossa filosofia mais brilha, porque OT exige exatamente a gentileza que já
praticamos: a regra de ouro é não perturbar o processo.

**Protocolos alvo**

- Modbus TCP na 502 — leitura de identificação do dispositivo.
- Siemens S7comm na 102 — CPU, módulo e firmware.
- EtherNet/IP e CIP na 44818 — List Identity, fabricante e modelo.
- BACnet na 47808 — automação predial, Who-Is e I-Am.
- MQTT na 1883 e 8883 — broker aberto, acesso anônimo, enumeração de tópicos.
- DNP3, IEC 60870-5-104, OPC UA, CoAP e Niagara Fox na segunda onda.

**Como funciona**

Descobre a porta do protocolo, envia uma requisição de leitura de identidade,
lê fabricante, modelo e firmware, e cruza com os avisos do ICS-CERT para trazer
os CVEs industriais. O ativo entra na topologia com ícone próprio e no relatório,
com destaque quando um dispositivo OT está exposto à rede corporativa ou à
internet, o achado mais crítico nesse mundo.

**Travas de segurança, inegociáveis**

- Somente leitura. Nunca escreve em PLC, nunca muda estado, nunca envia escrita.
- Gentil. Uma conexão por vez, taxa baixa, timeout por host, aborta na anomalia.
- Padrão passivo. Só identidade de leitura; qualquer passo mais fundo é gated.
- Escopo e autorização pelos gates que já existem.

**Onde rende melhor**

De dentro da rede da planta. Redes OT são segmentadas, então da internet quase
nunca se alcança a 502 ou a 102. Aproveita o proxy de saída da Fase 0 como ponto
de entrada autorizado e evolui para o sensor interno do roadmap.

**Entrega em duas ondas**

1. Inventário OT seguro: Modbus, S7, EtherNet/IP, BACnet e MQTT, somente
   identidade de leitura, com as travas acima, topologia e relatório.
2. Profundidade: DNP3, IEC-104, OPC UA, CoAP, Fox e CVEs ICS-CERT por firmware,
   com um modo de inventário mais fundo, gated.

Dependências mínimas: sondas de leitura feitas à mão para os protocolos, sem
bibliotecas pesadas. Enriquecimento de CVE reaproveita o pipeline atual.

## 8. Plano de teste por mudança

Padrão do projeto, para cada entrega:

- **Automático:** `backend/smoke_test.py` dentro do container, encerrando em
  `== SMOKE OK ==`; `npm run build` no `frontend/`.
- **Boot real:** `import app.main` com contagem de rotas; os dois `curl` de saúde.
- **E2E manual:** roteiro específico da mudança em `docs/TEST_PLAN.md`.
- **Integrações:** snapshot antes e depois, conferindo que nenhuma chave se perdeu.
