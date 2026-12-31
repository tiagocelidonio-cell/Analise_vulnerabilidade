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

## 4. Decisões que dependem do Tiago

1. Conduzir o registro INPI internamente ou por escritório de marcas e patentes?
2. Onde ficam os dados do cliente por padrão (VM do próprio cliente, ou nuvem em
   região no Brasil)? Define a resposta de LGPD no RFI (REQ-39).
3. Há orçamento e prazo para iniciar a trilha de ISO 27001 ou SOC 2, ou deixamos
   para quando um cliente exigir?
4. Quem assina como encarregado de dados (DPO) e quem cuida da parte jurídica
   (LICENSE/EULA, contrato de tratamento)?

## 5. Fontes consultadas (confirmar antes de agir)

- INPI — Guia básico de programa de computador: https://www.gov.br/inpi/pt-br/servicos/programas-de-computador/guia-basico
- INPI — Solicitar registro de programa de computador: https://www.gov.br/pt-br/servicos/solicitar-o-registro-de-programa-de-computador
- INPI — Etapas do pedido de registro de marca: https://www.gov.br/inpi/pt-br/plataforma-integrada-de-atendimento/arquivos/documentos/etapas-para-pedido-de-registro-de-marca.pdf
- INPI — Classificação de marcas: https://www.gov.br/inpi/pt-br/servicos/marcas/classificacao-marcas/classificacao
- Cartilha INPI/ABES — registro de software: https://www.gov.br/inpi/pt-br/uso-estrategico-da-pi/inpi-para-empreender-e-inovar/pdfs-pi-em-novos-formatos/cartilha-inpi-abes-vf.pdf
