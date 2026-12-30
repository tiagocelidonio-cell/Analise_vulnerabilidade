# Dev log — Agente IA (encadeamento) — trabalho noturno

> Registro do que foi desenvolvido enquanto você dormia. **Nada foi enviado (push)** —
> está tudo em commits **locais**, esperando seu OK pra subir. A sessão testadora
> só re-testa de verdade depois do push.

## Commits locais (ainda NÃO enviados)
```
200d0ca  Agente IA: destaca o PROXIMO PASSO da cadeia no painel (fatia B, parte 1)
d619cf6  Agente IA: narrativa automatica da cadeia de ataque PROVADA (fatia A)
```
(origin/main está em `2fb1ba2` — tudo acima é local.)

## O que entrou

### Fatia A — Narrativa automática da cadeia de ataque PROVADA ✅
Subitem do roadmap: "Narrativa automática da cadeia de ataque (sempre o caminho *provado*)".
- **Backend** `app/ai/orchestrator.py`:
  - `attack_chain(eng, findings)`: monta a cadeia **só com etapas provadas**
    (`data.validated` ou `ai_assessment.validated`). Classifica cada uma por sinal
    **real** (o `probe` da exploração, a categoria, o CVE) em fases de escalonamento:
    CVE confirmado → injeção web (XSS/SQLi) → autorização de API (BOLA/IDOR) / IA /
    MCP → acesso por credencial → exposição. **Achado inferido/não provado fica de fora.**
  - `narrate_chain(eng, chain)`: a IA escreve a narrativa **só sobre as etapas
    provadas** (proibido inventar passo/acesso/impacto). Sem chave de IA → usa o
    resumo determinístico.
  - `app/api/agent.py`: nova rota `GET /engagements/{id}/agent/attack-chain`.
- **Frontend** `App.jsx` + `api.js`:
  - `api.attackChain(id)`; o AgentPanel carrega plano e cadeia juntos e mostra o
    cartão **"Cadeia de ataque provada"**: etapas numeradas por fase, alvo,
    severidade (com cor), CVE e a narrativa. Se a cadeia falhar, não quebra o plano.

### Fatia B parte 1 — Próximo passo da cadeia em destaque ✅
Subitem: "Agentes especialistas encadeados pós-aprovação".
- **Frontend** `App.jsx`: a 1ª ação pendente que **pode** rodar (não bloqueada por
  falta de autorização) é marcada como **"próximo passo"** (borda verde + selo),
  pro operador caminhar a cadeia **aprovando passo a passo**. Só frontend, usa o
  plano que já existe. **Operador-no-loop intacto, nenhum gate tocado.**

## O que FALTA (precisa de você) — Fatia B parte 2
**Auto-avanço ao concluir o scan do passo** — quando o scan de um passo aprovado
termina, re-planejar e apontar o próximo automaticamente, em vez de clicar
"Replanejar" na mão. Não implementei porque:
1. Precisa de **decisão de produto**: o auto-avanço deve só *mostrar* o próximo
   passo, ou já *abrir a revisão* dele? (A execução continua exigindo seu clique —
   isso é inegociável.)
2. Precisa de **detecção de conclusão** do scan (polling de status) e de teste na
   **stack viva** pra acertar o timing — não dá pra validar bem aqui sem rodar.

Opções pra você escolher ao acordar:
- (A) Auto-avanço que só **destaca** o próximo passo quando o scan conclui (mais seguro).
- (B) "Modo cadeia": ao concluir, **abre a revisão** do próximo passo já preenchida
  (você só confere e aprova). Mais ágil, ainda operador-no-loop.
- (C) Deixar como está (fatia B parte 1 já dá o fluxo passo a passo manual).

## Validação feita aqui
- `cd backend && python3 -c "import app.main; print(len(app.main.app.routes))"` → **95** (era 94; +1 pela rota attack-chain).
- `cd frontend && npm run build` → OK.
- Teste unitário de `attack_chain`: provado entra, inferido fica fora, fases ordenadas.

## Garantias respeitadas
- Nada roda sozinho; cada execução continua exigindo aprovação do operador.
- Nenhum gate alterado (exploração segue gated por `allow_exploitation`).
- Nenhum nome de ferramenta exposto na UI do cliente.
- Pipeline e telas existentes intactos (motores não foram tocados — a bateria da
  testadora deu 20/20).

## Próximo
Quando você aprovar, eu dou o push; a testadora re-testa (import+rotas=95, E2E,
build, e a nova aba no navegador) e reporta PASS/FAIL. Aí decidimos a Fatia B parte 2.
