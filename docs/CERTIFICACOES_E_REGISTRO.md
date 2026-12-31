# EXPOZ: certificações e registro

Documento do PO, 31/12/2026. Plano para proteger o produto e sustentar RFIs e
vendas. Separa o que é **barato e rápido** (registro no INPI) do que é **longo e
caro** (certificações auditadas). Os valores e prazos foram levantados em fontes
públicas e **devem ser confirmados no site do INPI antes de pagar** — mudam.

## 1. Registro no INPI (prioridade, baixo custo) — REQ-42

Dois registros independentes, os dois no INPI, feitos pela internet:

### a) Registro de programa de computador (o código)
- Protege a autoria e a anterioridade do código do EXPOZ. A proteção legal já
  existe sem registro (Lei 9.609/1998), mas o registro é a prova oficial.
- Como: conta no e-INPI, pedido pelo sistema de programa de computador, código de
  serviço **730**, taxa em torno de **R$ 210** por programa (confirmar na tabela).
- Precisa de **certificado digital ICP-Brasil** e do código-fonte **cifrado**
  (um resumo/hash do conteúdo), anexado com a declaração de veracidade.
- Processo declaratório: o INPI confere a forma, não lê o conteúdo. Entrega em
  poucos dias. Validade longa (as fontes citam 50 anos).

### b) Registro da marca "EXPOZ" (o nome e o logo)
- Processo separado do software, pela Lei da Propriedade Industrial (9.279/1996).
- Classes NICE prováveis: **9** (software como produto) e **42** (serviços de
  software/segurança como serviço). Uma taxa por classe; há valor reduzido para
  ME/EPP/MEI. Confirmar a tabela e fazer busca de anterioridade antes (BuscaWeb),
  para não colidir com marca existente.
- Concessão por GRU (código **372**); registro válido por **10 anos**, renovável.
  Oposição de terceiros pode somar alguns meses.

**Recomendo começar pelos dois registros INPI já**, em paralelo à S1/S2: custo
baixo, protegem o ativo e já entram como resposta de RFI. Falta só a decisão de
quem conduz (o Tiago ou um escritório) e o certificado digital.

## 2. Licença e licenças de terceiros — REQ-42

- O repositório **não tem arquivo de licença**. Como é proprietário e privado,
  cabe uma LICENSE/EULA proprietária, escrita com apoio jurídico — não invento o
  texto. Sem ela, o uso e a distribuição ficam indefinidos.
- Inventariar as licenças das bibliotecas de código aberto usadas (o SBOM do
  REQ-40 ajuda) e confirmar que nenhuma é incompatível com um produto fechado.

## 3. Certificações auditadas (médio/longo prazo, decisão do Tiago)

Nenhuma é obrigatória por lei para vender um scanner no Brasil. Elas abrem portas
em RFIs de clientes grandes e de governo. Todas exigem investimento e tempo.

| Certificação | Para quê | Pré-requisito | Esforço |
|---|---|---|---|
| **Adequação à LGPD** | Vender a qualquer empresa no Brasil | REQ-39 + apoio jurídico | Baixo/médio |
| **ISO/IEC 27001** | Prova de gestão de segurança da informação | Um sistema de gestão (SGSI) rodando meses, auditor externo | Alto |
| **SOC 2 Tipo II** | Exigida por clientes, sobretudo de fora | Controles operando ~6–12 meses, auditor independente | Alto |
| **ISO/IEC 27017 / 27018** | Nuvem e dados pessoais na nuvem | Só se formos operar em nuvem (hoje fora do escopo) | Médio |

Ordem recomendada: **LGPD primeiro** (menor custo, maior encaixe no Brasil),
depois decidir entre ISO 27001 e SOC 2 conforme o primeiro cliente grande pedir.
Não anunciar nenhuma como obtida antes do certificado em mãos.

## 4. Decisões do Tiago

**Decididas (31/12/2026):**
- **Quem conduz o INPI:** o próprio Tiago protocola; a equipe entrega o dossiê
  pronto (seções 7 e 8). Ele usa o certificado digital ICP-Brasil.
- **Tipo da marca:** MISTA (nome + logo).

**Ainda em aberto (o Scrum Master leva ao Tiago depois da S2):**
1. Onde ficam os dados do cliente por padrão (VM do próprio cliente, ou nuvem em
   região no Brasil)? Define a resposta de LGPD no RFI (REQ-39).
2. Há orçamento e prazo para iniciar a trilha de ISO 27001 ou SOC 2, ou deixamos
   para quando um cliente exigir?
3. Quem assina como encarregado de dados (DPO) e quem cuida da parte jurídica
   (LICENSE/EULA, contrato de tratamento)?

## 6. Checklist de documentação para o INPI (rascunho — não submeter)

Rascunho pedido pelo Scrum Master para o Tiago decidir. Nada é submetido aqui.
Confirmar a lista atual no site do INPI antes de montar o dossiê.

### a) Programa de computador (código-fonte)
- [ ] Titular: empresa ou pessoa; dados e CNPJ/CPF.
- [ ] Autores: nome e nacionalidade de cada um. Se houver vínculo de trabalho ou
      cessão de direitos, a declaração correspondente.
- [ ] Título e versão do programa (ex.: "EXPOZ 0.2.0").
- [ ] Data de criação/divulgação.
- [ ] Linguagens (ex.: Python, JavaScript) e campo de aplicação (segurança da
      informação) pela tabela do INPI.
- [ ] Código-fonte preparado: arquivo cifrado + resumo digital (hash) do conteúdo,
      conforme o sistema do INPI exige. A equipe gera o hash; o conteúdo não é lido.
- [ ] Certificado digital ICP-Brasil do titular — **item do Tiago** (ele protocola).
- [ ] GRU paga (código 730).
- [ ] Declaração de veracidade assinada digitalmente.

### b) Marca "EXPOZ"
- [ ] Tipo de marca: nominativa (só o nome) ou mista (nome + logo). Decidir.
- [ ] Arquivo do logo no formato e tamanho exigidos, se for mista/figurativa.
- [ ] Busca de anterioridade no BuscaWeb antes de depositar, para evitar colisão.
- [ ] Classes NICE: 9 e 42. **Cada classe é um pedido e uma GRU separados** —
      dois depósitos. Especificar os produtos/serviços em cada classe.
- [ ] Titular e dados; procuração se via escritório.
- [ ] GRU de depósito por classe (valor reduzido para ME/EPP/MEI/pessoa física,
      a confirmar na tabela).

### c) Rascunho da especificação das classes (adiantado, não submeter)

Texto base da especificação, a ajustar pela lista oficial do INPI (ferramenta de
classificação) na hora do depósito:

- **Classe 9 (produto):** "Programas de computador gravados e baixáveis para
  análise, gestão e teste de vulnerabilidades e de exposição de segurança da
  informação; software de segurança cibernética para varredura, detecção,
  avaliação e priorização de vulnerabilidades em redes, sistemas e aplicações."
- **Classe 42 (serviço):** "Software como serviço (SaaS) para análise, gestão e
  teste de exposição de vulnerabilidades; serviços de teste de vulnerabilidade e
  de penetração de sistemas de computador; monitoramento de segurança de redes;
  consultoria em segurança da informação."

### d) Busca de anterioridade — verificação PRELIMINAR (não é a oficial)

A busca oficial é no **BuscaWeb do INPI**, que não consigo acessar daqui e que
deve ser feita antes do depósito. Fiz só uma checagem de mercado na web:

- Não encontrei empresa, marca ou produto com o nome exato "EXPOZ".
- **Atenção a semelhanças no mesmo ramo (risco de colidência):** "EXPOSEC"
  (feira de segurança, foneticamente próxima) e "Unxpose" (startup de
  cibersegurança). O examinador do INPI pesa semelhança fonética e visual no
  mesmo segmento, então vale confirmar essas no BuscaWeb e considerar depositar a
  marca como **mista** (nome + logo) para reforçar a distintividade.
- Recomendo a busca formal no BuscaWeb nas classes 9 e 42 antes de pagar a GRU.
- **Decisão do Tiago (31/12/2026): marca MISTA (nome + logo)**, justamente para reforçar
  a distintividade diante de EXPOSEC/Unxpose. Logo já existe em frontend/public/logo.svg.
  A busca formal no BuscaWeb nas classes 9 e 42 é obrigatória antes de pagar a GRU.

> O que a equipe pode preparar sem decisão do Tiago: o resumo técnico do programa
> (título, versão, linguagens, campo de aplicação, data) e o hash do código. O
> resto (titularidade, tipo de marca, quem conduz, pagamento) depende dele.

## 7. Dossiê técnico do programa (rascunho — não submeter)

Dados levantados do repositório. O que depende do Tiago está marcado "a preencher".

- **Título do programa:** EXPOZ.
- **Versão:** 0.2.0.
- **Campo de aplicação:** segurança da informação — análise, gestão e teste de
  vulnerabilidades e de exposição.
- **Linguagens:** Python (backend, ~99 arquivos) e JavaScript/React (frontend,
  ~35 arquivos); containers Docker.
- **Resumo funcional:** plataforma que coleta fatos (portas, serviços, versões,
  subdomínios), enriquece com CVE/EPSS/KEV, prioriza por risco e gera relatórios;
  camada de IA que interpreta os fatos provados.
- **Hash de referência do código-fonte (SHA-256):**
  `ba3df1adc2fd41990353f6e9e9a1ec2812d7a5a689740bd60ad5432498f7402d`
  Método reprodutível: `git ls-files backend frontend/src frontend/public frontend/index.html docker-compose.yml | sort | while read f; do sha256sum "$f"; done | sha256sum` (145 arquivos). É uma referência da equipe; **o resumo digital oficial é o que o sistema e-Software do INPI gera** ao cifrar o arquivo, e deve ser refeito para a versão exata que for depositada.
- **Titular / CNPJ ou CPF:** a preencher pelo Tiago.
- **Autores (nome e nacionalidade):** a preencher pelo Tiago; declaração de vínculo
  ou cessão se houver.
- **Data de criação:** a confirmar pelo Tiago (o clone aqui é raso e não alcança o
  primeiro commit real).

## 8. Rascunho do pedido da marca mista "EXPOZ" (não submeter)

Dois pedidos, uma GRU cada (classe 9 e classe 42). Antes de pagar: busca de
anterioridade no BuscaWeb nas duas classes.

- **Marca:** EXPOZ, apresentação **mista** (nome + logo).
- **Arquivo do logo:** frontend/public/logo.svg (converter ao formato/tamanho que
  o INPI exigir no depósito).
- **Classe 9 (produto):** "Programas de computador gravados e baixáveis para
  análise, gestão e teste de vulnerabilidades e de exposição de segurança da
  informação; software de segurança cibernética para varredura, detecção,
  avaliação e priorização de vulnerabilidades em redes, sistemas e aplicações."
- **Classe 42 (serviço):** "Software como serviço (SaaS) para análise, gestão e
  teste de exposição de vulnerabilidades; serviços de teste de vulnerabilidade e
  de penetração de sistemas de computador; monitoramento de segurança de redes;
  consultoria em segurança da informação."
- **Titular:** a preencher pelo Tiago; valor da GRU reduzido se ME/EPP/MEI/pessoa
  física (confirmar tabela). Procuração só se decidir usar escritório — ele optou
  por protocolar ele mesmo.

## 5. Fontes consultadas (confirmar antes de agir)

- INPI — Guia básico de programa de computador: https://www.gov.br/inpi/pt-br/servicos/programas-de-computador/guia-basico
- INPI — Solicitar registro de programa de computador: https://www.gov.br/pt-br/servicos/solicitar-o-registro-de-programa-de-computador
- INPI — Etapas do pedido de registro de marca: https://www.gov.br/inpi/pt-br/plataforma-integrada-de-atendimento/arquivos/documentos/etapas-para-pedido-de-registro-de-marca.pdf
- INPI — Classificação de marcas: https://www.gov.br/inpi/pt-br/servicos/marcas/classificacao-marcas/classificacao
- Cartilha INPI/ABES — registro de software: https://www.gov.br/inpi/pt-br/uso-estrategico-da-pi/inpi-para-empreender-e-inovar/pdfs-pi-em-novos-formatos/cartilha-inpi-abes-vf.pdf
