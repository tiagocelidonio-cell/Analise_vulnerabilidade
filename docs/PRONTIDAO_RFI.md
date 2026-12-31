# EXPOZ: prontidão para RFI e cobertura de mercado

Documento do PO, 31/12/2026. Serve a dois objetivos do Tiago: (1) garantir que o
EXPOZ tenha o conjunto de uma boa plataforma de gestão de vulnerabilidades e teste
de exposição; (2) preparar as respostas que um RFI (pedido de informações de um
cliente) costuma exigir. Não promete o que não existe: cada linha diz a situação
real e aponta o requisito que fecha a lacuna.

## 1. Cobertura por categoria de mercado

O que uma boa plataforma reúne hoje, e onde o EXPOZ está. "Atende/Parcial" vem da
matriz; "fora do escopo" segue decisão do Tiago, não é esquecimento.

| Categoria | Situação no EXPOZ | Referência |
|---|---|---|
| Gestão de vulnerabilidades (VM/RBVM) | Atende. Achado, risco 5x5 com CVSS/EPSS/KEV, SLA, remediação | Matriz 7, 31, 48 |
| Superfície externa (EASM/ASM) | Parcial. Falta ASN e subsidiárias | Matriz 2 |
| Exposição contínua (CTEM) | Em correção. Monitoramento e tendência | REQ-02, 05, 32, 37 |
| Validação de exposição (BAS/AEV) | Atende, com aprovação do operador | Matriz 34, 35 |
| Pentest assistido por IA (PTaaS) | Parcial. Web, API, credenciais, MCP, IA; 1 orquestrador + especialistas | Matriz 14, 15, 25, 29, 36; REQ-30 |
| Inteligência de ameaças | Em correção. EPSS/KEV/exploit | Matriz 32; REQ-38 |
| Priorização por risco | Atende. Falta marcar ransomware e avaliar LEV | Matriz 31; REQ-21 |
| Relatórios e conformidade | Parcial. PDF/HTML/CSV e mapa NIST | Matriz 49; REQ-18, 34, 44 |
| Scan autenticado | Planejado | REQ-10 |
| Código e dependências (SCA/SAST/IaC) | Planejado | REQ-12 |
| OT/ICS e IoT | Parcial. Leitura ativa | Matriz 10, 11; REQ-24 |
| Nuvem e contêineres | Fora do escopo por ora | Roadmap "não perseguir" |
| Agente de endpoint e CAASM completo | Fora do escopo por ora | Roadmap "não perseguir" |
| Aplicar patch/isolar host | Fora do escopo por decisão | Roadmap 30/12/2026 |

Conclusão: a capacidade técnica de análise está madura ou no caminho. As lacunas
que mais pesam num RFIsão de **plataforma, conformidade e confiança**, abaixo.

## 2. Itens que um RFI cobra e que faltam (novos requisitos)

| Tema | Hoje | Requisito que fecha |
|---|---|---|
| Privacidade e soberania de dados (LGPD) | Dados ficam onde o cliente instala; sem política formal | **REQ-39** (P1) |
| Segurança do próprio produto (SDLC seguro, divulgação) | Segredos e SBOM previstos; falta processo | **REQ-40** (P1) |
| Registro e propriedade intelectual (INPI, licença) | Sem LICENSE, sem registro | **REQ-42** (P1) |
| Documentação, suporte e SLA de atendimento | Notas de versão e guias de operador | **REQ-41** (P2) |
| Conformidade multi-framework (CIS, ISO, LGPD) | Só NIST | **REQ-43** (P2) |
| Alta disponibilidade e recuperação testada | Backup/restore existem; falta formalizar | **REQ-44** (P2) |
| SSO/SCIM, Jira/ServiceNow | Planejado | REQ-17 |
| Alertas e integração (e-mail, webhook, SIEM) | Planejado | REQ-13 |

## 3. Esqueleto de resposta a RFI

Seções que um RFI de ferramenta de segurança pede, na ordem usual, com quem
responde. Preencher uma vez e reaproveitar.

1. **Empresa e produto** — quem somos, maturidade, casos, modelo de entrega. (Tiago)
2. **Capacidade técnica** — tabela da seção 1 + matriz NIST. (PO)
3. **Arquitetura e implantação** — on-prem/VM/nuvem, containers, portas, escala. (Dev)
4. **Segurança da plataforma** — criptografia em repouso e trânsito, controle de
   acesso, auditoria, SDLC seguro, SBOM, divulgação responsável. (Dev + PO) → REQ-07/08/09/40
5. **Privacidade e LGPD** — onde ficam os dados, base legal, retenção, direitos do
   titular, encarregado, contrato de tratamento. (Tiago + PO) → REQ-39
6. **Conformidade e certificações** — frameworks atendidos, trilha de ISO/SOC 2,
   registro INPI. (PO) → REQ-42/43 e `docs/CERTIFICACOES_E_REGISTRO.md`
7. **Integrações** — SSO, SIEM, ticketing, API, webhook. (Dev) → REQ-13/17
8. **Operação** — disponibilidade, backup/DR, suporte, SLA. (Dev) → REQ-44
9. **Comercial** — licenciamento, preço, condições. (Tiago)
10. **Referências e roadmap** — este repositório de documentos. (PO)

## 4. O que não prometer num RFI

- Certificação que ainda não temos (ISO 27001, SOC 2): dizer "em trilha", com prazo.
- Nuvem, contêiner, patch automático e agente de endpoint: hoje fora do escopo.
- Qualquer número de disponibilidade sem medição. Sem dado, dizer "não medido".

Fontes de mercado consultadas estão no ROADMAP ("Revisão de mercado"). As lacunas
desta lista viram os requisitos REQ-39 a REQ-44, abaixo na matriz.
