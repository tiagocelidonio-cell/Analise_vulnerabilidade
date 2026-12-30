# Requisitos: portal do cliente e agentes especialistas

Escritos pelo PO em 30/12/2026. Portal depois da S3; agentes depois da S6.
O Tiago aprovou em 30/12/2026: achado visível só após liberação do consultor, pedido
de reteste sem execução automática e acesso externo só com HTTPS e S2 validada.

## REQ-28 (P1): papel somente leitura

Usuário do cliente, com acesso apenas aos engagements liberados para ele.

**Situação no código `e6d42b1`:** só existem `admin` e `analyst`. No modo empresa,
`analyst_sees_all()` não olha o papel: um papel novo veria todos os engagements.

Critérios de aceite:
1. O acesso nasce negado. O papel só alcança uma lista explícita de rotas de
   leitura; rota nova fica bloqueada até ser liberada.
2. Toda tentativa de escrita, scan, validação, reteste, exportação interna ou
   administração responde 403 na API, mesmo sem passar pela tela.
3. O usuário é ligado a um ou mais engagements. Trocar o ID na URL ou no corpo
   responde 403 ou 404, nos modos consultoria e empresa.
4. O administrador cria, limita e revoga o acesso. A revogação vale na próxima
   requisição, sem esperar o token vencer.
5. Login, leitura de relatório e acesso negado ficam na auditoria (REQ-07).
6. Teste automatizado percorre **todas** as rotas da API com esse papel e falha se
   alguma não estiver classificada.

Depende de: REQ-07, REQ-08 e token fora da URL (REQ-09).
NIST: CSF PR.AA-05; SP 800-53 AC-3, AC-6.

## REQ-29 (P1): portal do cliente

Critérios de aceite:
1. Mostra resumo de exposição, achados, risco, status, prazo, resultado do reteste
   e tendência, somente dos engagements liberados.
2. Os números são iguais aos do painel interno para o mesmo engagement e momento.
3. Nunca expõe: notas internas, credenciais encontradas, listas de senhas, chaves,
   log de comandos, nome de ferramenta, outros clientes ou outros usuários. A API
   não envia esses campos; esconder na tela não basta.
4. O achado só aparece depois de liberado pelo consultor.
5. O cliente baixa o relatório executivo e o técnico já liberados.
6. O cliente pode pedir reteste. O pedido avisa o consultor e não executa nada.
7. Falso-positivo não aparece. Risco aceito aparece com justificativa e validade.
8. Português e inglês, celular e computador, com a marca configurada.

Depende de: REQ-28, S1 completa e REQ-13 (aviso ao consultor).
Fora desta entrega: comentário, edição de status, pagamento, abertura de chamado.
Antes de abrir para fora da rede: HTTPS obrigatório e S2 validada. Até lá, só rede interna ou VPN.
NIST: CSF RS.CO-03, GV.OV-03; SP 800-53 AC-3, AC-6, SC-8.

## REQ-30 (P2): agentes especialistas encadeados

**Situação no código `e6d42b1`:** o plano agrupa ações por especialista, mas a
execução continua ação por ação, pela tela de Nova Varredura.

Critérios de aceite:
1. O operador aprova uma cadeia definida: etapas, alvos, limites e ordem visíveis
   antes de iniciar. Nada fora dela é executado.
2. O resultado de uma etapa alimenta a próxima somente dentro do escopo aprovado.
   Alvo novo descoberto fora do escopo é listado, nunca testado.
3. Etapa de exploração sempre pede nova aprovação, ainda que esteja no plano.
4. Parar interrompe a etapa atual e cancela as seguintes.
5. Falha ou resultado inconclusivo encerra o ramo e registra o motivo.
6. Cada etapa grava quem aprovou, o que rodou, a evidência e o resultado.
7. A narrativa usa só etapas provadas.
8. Conteúdo vindo do alvo é tratado como dado: texto numa página que tente dar
   ordem ao agente não muda o plano nem o escopo. Coberto por teste.
9. Sem chave de IA, funciona com o plano por regras.

Depende de: REQ-05, REQ-07 e S6.
NIST: AI RMF 1.0; SP 800-115; SP 800-53 CA-8, AC-6.
