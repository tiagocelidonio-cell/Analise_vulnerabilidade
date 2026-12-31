# EXPOZ: plano de execução

Mantido pelo Scrum Master. Situação em 30/12/2026, com o código da `main` em `e6d42b1`.

- **O que e por quê:** `ROADMAP.md`, do PO.
- **Critério de aceite de cada REQ:** `docs/MATRIZ_PO_NIST.xlsx`, do PO.
- **Em que ordem e em que pé está:** este arquivo.

Mudança de rumo do produto só com decisão do Tiago. Este plano não cria escopo.

## Quem faz o quê

| Papel | Responsabilidade | Não faz |
|---|---|---|
| Tiago | Dono do produto. Decide rumo, aprova envio à `main` e atualiza a VM | |
| PO | Prioridade e critério de aceite; atualiza roadmap e matriz | Não altera código |
| Desenvolvedor | Implementa, valida o boot e entrega com teste | Não envia à `main` sem OK do Tiago |
| Testador | Reproduz o defeito antes, valida depois, com evidência | Não corrige o produto |
| Scrum Master | Ordem, impedimentos, acompanhamento | Não muda escopo nem prioridade do PO |

## Sprints

Uma sprint termina quando todos os itens cumprem a definição de pronto, não por data.

| Sprint | Objetivo | Itens, em ordem |
|---|---|---|
| **Atual** | Painel e relatório apresentáveis | UI-16, UI-15, UI-14, UI-13, UI-17 |
| **Confirmação** | Ter o "antes" registrado | Testador reproduz DEF-01 a DEF-09 no sistema completo e audita o roadmap |
| **S1** | O número mostrado é verdadeiro | REQ-05, REQ-01, REQ-06, REQ-36, REQ-38, REQ-35, REQ-03, REQ-02 com REQ-34, REQ-04 |
| **S2** | A própria plataforma é segura | REQ-07, REQ-08, REQ-09 |
| **S3** | Achado confiável e aviso na hora | REQ-27, REQ-13 |
| **Portal** | Cliente acompanha sozinho, só leitura | REQ-28 (papel somente leitura), REQ-29 (portal) |
| **S4** | Código e dependências | REQ-12: dependências, segredos e SBOM |
| **S5** | Conformidade e entrada de dados | REQ-18, REQ-15, REQ-14 |
| **S6** | Ver o servidor por dentro, só leitura | REQ-10 |
| **Agentes** | Aprofundar o Agente IA | REQ-30: agentes especialistas encadeados |
| **Folga, a partir da S3** | Itens independentes | REQ-11, REQ-16, REQ-31 (títulos em inglês, após REQ-01), REQ-32 (cobertura real, após REQ-05) |

Depois dessas etapas entram os P2, começando por REQ-17 (login corporativo e Jira).
A sequência foi validada pelo PO em 30/12/2026.

## Decisões do Tiago sobre a execução (30/12/2026)

1. **Ainda não há cliente usando o EXPOZ.** Mantida a ordem S1, depois S2. Rever
   antes de instalar no primeiro cliente.
2. **Branch de testes:** o Desenvolvedor envia para `testes` sem pedir OK a cada vez.
   O Testador valida lá. A `main` continua exigindo o OK do Tiago, já com o resultado.
3. **UI-17 não segura a fila.** Enquanto o Tiago avalia o layout, o time segue para a
   confirmação dos defeitos e a S1. Código do UI-17 só depois da aprovação.
4. **Portal do cliente depois da S3; agentes especialistas depois da S6.**
5. **Portal:** o achado só aparece depois de liberado pelo consultor; o cliente pode
   pedir reteste, que só avisa o consultor; acesso pela internet só com HTTPS e S2
   validada, até lá rede interna ou VPN.
6. **Monitoramento (REQ-05):** configurável por cliente, conteúdo e frequência. Sem
   valor inicial: só liga depois que os dois forem escolhidos.
   Exploração, teste de senhas e validação intrusiva nunca entram, em nenhuma opção.
7. **Auditoria (REQ-07):** ninguém apaga registros com menos de 12 meses, e o admin
   não pode desligá-la.
8. **Login (REQ-08):** espera crescente e bloqueio de 30 minutos na 10ª falha seguida.
   Segundo fator opcional para todos, inclusive admin.
9. **Chave mestra (REQ-09):** arquivo na VM, fora do banco, com cópia guardada pelo Tiago.
10. **UI-13:** traduzir também as frases automáticas de análise. Os títulos de achado
    ficam em português por ora e são traduzidos no backend a partir da S3.
11. **UI-17:** página única, executivo em cima e técnico embaixo. Layout aprovado
    com três ajustes: contagens coerentes entre topo, gráfico e matriz; eixo da matriz
    junto dos quadros; menos espaço vazio no topo.
    Entra no painel do cliente, com score na escala real até 25. Sem dado, o painel
    mostra "Sem informações"; é o caso da cobertura, que o EXPOZ ainda não calcula.
12. **Diagnóstico conta como achado** no painel e no relatório, com o mesmo total nos
    dois. A correção do relatório é o REQ-34, junto do REQ-02, na S1.
13. **Canal único:** toda decisão que depende do Tiago passa pelo Scrum Master. A
    autorização de envio de código continua sendo dada por ele ao Desenvolvedor.
14. **Documentos:** os que só registram decisões já tomadas pelo Tiago vão à `main` sem
    nova pergunta, com aviso depois. Código e configuração exigem o OK dele.
15. **CVE:** a base local do NIST, sincronizada por ele, é a fonte principal. As três
    correções da auditoria (REQ-35, 36 e 38) entram na S1.

## Andamento

| Item | Situação em 30/12/2026 | Falta |
|---|---|---|
| Verificação web (`7293f93`) | Na `main`; validada pelo Testador no fluxo completo, sem Docker | Atualizar a VM |
| Versão 0.2.0 | Fechada na `main` (`bfd3ce5`) com OK do Tiago: UI-13 a UI-17 | Atualizar a VM |
| Acertos visuais do painel | Espaços vazios, anel do score sobre o título, vermelho apagado no tema escuro | Desenvolvedor, próxima versão |
| DEF-02, 05, 08, 09 | Confirmados pelo Testador em execução, `main` em `8693a9d` | Correção na S1 e na S2 |
| DEF-07 | Falha de login sem registro: em execução. Exclusão total: no código | Correção na S2 |
| DEF-01, 03, 04, 06 | Confirmados no código pelo Testador; executados pelo PO em ambiente isolado | Teste que falha antes da correção; S1 |
| REQ-05 monitoramento | ATENDE: veredito final do Testador (migração em PG real, pausa, escopo do cliente) | Pendente só a ressalva do escopo gigante (auto-pausar), não bloqueante |
| REQ-36 (DEF-11) severidade | ATENDE: Testador validou sem chave de IA (CVSS 8,8 → alta) | Caminho com chave de IA: confirmar na VM do Tiago |
| REQ-45 (DEF-25) falso positivo credenciais | FECHADO: Testador aprovou a `98a4b51` com 5 apps (login real = 1; always-200, token solto, redirect ao login = 0 confirmados) | Ajuste fino de rótulo de enumeração, acompanhamento |
| REQ-46 escopo acima do teto | Item menor do veredito do REQ-05; PO definiu critério e aviso (P2) | Código do Desenvolvedor; auto-pausa com motivo visível |
| REQ-38 (DEF-12) KEV/EPSS | Implementado `3fb08bc`, conferido pelo SM (60 testes, migração recria `kev_catalog`) | Aceite do Testador |
| REQ-01 regressão reabre | ATENDE: Testador validou (reabre no re-scan, prazo da reabertura, prazo igual em Visão geral e painel) | — |
| REQ-06 aceite vencido reabre | ATENDE: Testador validou (reabre no vencimento, idempotente, aviso 7 dias antes, selo reaberto) | — |
| REQ-35 (DEF-10) base local | Em código pelo Desenvolvedor | Conferência do SM e aceite do Testador |
| S1 → `main` | Pacote em validação na `testes` | OK do Tiago para a `main`, por pacote |
| REQ-37, ativos novos | Separado do REQ-05 com OK do Tiago | Folga, antes do REQ-32 |
| INPI | Tiago registra ele mesmo; marca mista (nome + logo) | Dossiê e busca oficial pela equipe; sem submeter |
| Plano de REQ-08/09 | Aprovado pelo Tiago; `docs/REVISAO_REQ08_09.md` | Código na S2; validação em cópia; OK próprio antes da VM |

### Por que esta ordem

- **REQ-05 abre a S1.** O monitoramento pode repetir a validação avançada sem
  aprovação, o que contraria o princípio "operador no comando".
- **REQ-01 antes do REQ-06.** Os dois reabrem achado e devem usar a mesma rotina.
- **REQ-02 depois de REQ-01, 03 e 06.** A tendência só fica certa quando os status
  estão certos.
- **REQ-07 antes do REQ-08.** O bloqueio de login precisa nascer auditado.
- **Ordem da S2:** REQ-07, REQ-08 parte 1 (bloqueio, sessões e recuperação), REQ-09 e
  REQ-08 parte 2 (segundo fator, que depende da chave mestra).
- **O plano de REQ-08 e REQ-09 está aprovado para código, não para a VM.** Cifrar as
  chaves lá exige validação em cópia do banco e outro OK do Tiago.
- **Defeito que o Testador não reproduzir sai da sprint** e volta ao PO.
- **REQ-13 depois da S1.** Alerta sobre status errado só espalha o erro.
- **REQ-17 depois do REQ-01 e do REQ-03.** Fechar chamado exige reteste confiável.

## Definição de pronto

1. Critério de aceite do PO cumprido.
2. Teste automatizado que falha antes da correção e passa depois.
3. `import app.main` e `npm run build` sem erro; smoke test completo.
4. Coluna nova registrada em `_MIGRATIONS`.
5. Testador validou no sistema rodando e anexou a evidência.
6. PO atualizou roadmap e matriz.
7. Tiago autorizou o envio da `testes` para a `main`.

## Cuidado até o REQ-05 ficar pronto

Não deixe o monitoramento automático ligado em um cliente cujo último scan foi a
validação avançada: ela seria repetida sem aprovação.

## Riscos acompanhados

| Risco | Tratamento |
|---|---|
| Perder chaves de integração no REQ-09 | Backup, migração reversível e teste em cópia antes da VM |
| Bloqueio de login ou MFA trancar o administrador (REQ-08) | Recuperação de acesso definida no plano, antes do código |
| Instalar em cliente antes da S2 | Antecipar REQ-07, REQ-08 e REQ-09 |
| Sem CI: só existe `backend/smoke_test.py` | Teste por REQ desde a S1 |
