# Plano de Teste — Lozinsky VulnScope

Plano de validação da plataforma inteira. Dois níveis:

- **(A) Fumaça automática** — `docker compose exec api python3 smoke_test.py` (dentro do container,
  onde as deps existem). Não
  precisa de Postgres/Redis: valida imports, contagem de rotas, lógica pura e os
  motores contra servidores-mock locais. Rode a **cada deploy** e após cada PR.
- **(B) E2E manual** — na VM com a stack completa (`docker compose up -d --build`).
  Casos marcados **[E2E]** precisam de banco/worker/navegador.

> **Regra**: cada mudança do roadmap acrescenta a sua própria seção de teste no
> fim deste documento (ver "Plano por mudança"). Nada é dado como pronto sem o
> caso de teste correspondente passar.

---

## 0. Pré-requisitos e saúde

| # | Caso | Passos | Esperado |
|---|---|---|---|
| 0.1 | Boot da API | `docker compose up -d --build` | 5 serviços de pé (db, redis, api, worker, web) |
| 0.2 | Health API | `curl -i http://localhost:8000/health` | HTTP 200 |
| 0.3 | Proxy do painel | `curl -i http://localhost:5173/api/health` | HTTP 200 |
| 0.4 | Migrações | ver log da API no boot | sem erro; colunas novas aplicadas |
| 0.5 | Fumaça automática | `docker compose exec api python3 smoke_test.py` | **TODOS OK** (ver seção 13) |

---

## 1. Autenticação & perfis **[E2E]**

| # | Caso | Esperado |
|---|---|---|
| 1.1 | Login admin padrão | entra; aviso "admin/changeme" visível só no 1º acesso |
| 1.2 | Trocar senha do admin (perfil) | aviso de credencial padrão **some** |
| 1.3 | Criar usuário consultor | aparece na lista; aviso padrão some (>1 usuário) |
| 1.4 | Resetar senha de usuário (admin) | "Senha redefinida"; login com a nova senha ok |
| 1.5 | Consultor **não** vê Administração | ⚙ ausente; URL/estado não abre Admin; sai/loga → cai na Visão geral |
| 1.6 | Falha de login | "Credenciais inválidas" (não "Failed to fetch") |

---

## 2. Engagements, escopo e autorização **[E2E]**

| # | Caso | Esperado |
|---|---|---|
| 2.1 | Criar cliente/engagement | aparece em "Meus clientes" |
| 2.2 | Definir escopo | alvos salvos |
| 2.3 | Gate de autorização | sem `authorized` → scan é recusado (403) |
| 2.4 | Alvo fora do escopo | scan recusado (422) com a lista do que está fora |
| 2.5 | Upload de NDA/autorização | documento listado; citado como **Anexo** no relatório |
| 2.6 | Multi-tenant | consultor vê só os seus; admin vê todos |

---

## 3. Scans — pipeline e controle **[E2E]**

| # | Caso | Esperado |
|---|---|---|
| 3.1 | Criar scan (varredura web) | entra na fila; status "em andamento" |
| 3.2 | Log ao vivo (+log) | terminal preto mostra etapas e comandos |
| 3.3 | Etapas | chips por etapa (✓/✕/⟳/○) com erro no hover |
| 3.4 | Barra de progresso | % avança; heartbeat "atualizado há Xs" |
| 3.5 | Pausar / Retomar | pausa preserva achados; retoma do ponto |
| 3.6 | Cancelar | encerra como cancelado |
| 3.7 | **Sem orçamento de tempo** | scan lento **não** é abortado por tempo |
| 3.8 | Detecção de inatividade | etapa 100% travada (sem sinal) aborta após `SCAN_STALL_SECONDS` com erro claro; scan segue |
| 3.9 | Erro visível | etapa que falha mostra o motivo inline (não só tooltip) |

---

## 4. Coletores (um a um) **[E2E, exceto lógica em 0.5]**

| # | Coletor (capacidade) | Esperado |
|---|---|---|
| 4.1 | Descoberta de portas (port_scan) | portas/serviços; acha host sem ping; perfil completo → CVE por versão |
| 4.2 | Reconhecimento web (http_probe) | servidor, TLS, cabeçalhos |
| 4.3 | Detecção de tecnologias | SO/servidor/framework/CMS |
| 4.4 | Conteúdo exposto (web_content) | **catch-all suprime falsos 200** (SPA); evidência rica (headers/tamanho/trecho) |
| 4.5 | Mapeamento de conteúdo (content_discovery) | login/API/diretórios/arquivos sensíveis; robots/sitemap; catch-all suprime falso 200 |
| 4.6 | Rede e proteções (net_recon) | DNS/hospedagem + **camadas de proteção** (WAF/e-mail/DMARC/SPF) |
| 4.7 | Enumeração de ativos (subdomain_enum) | subdomínios (2 fontes), resolve A |
| 4.8 | OSINT | e-mails/domínios/IPs; e-mails classificados como e-mail |
| 4.9 | Captura de tela (screenshot) | imagem no achado; re-scan **atualiza** a captura; diagnóstico se 0 capturas |
| 4.10 | Verificação de vulnerabilidades (web_vuln) | achados de template; CVE direto quando presente |

---

## 5. CVE — associação e base **[E2E + 0.5]**

| # | Caso | Esperado |
|---|---|---|
| 5.1 | Associação por versão | serviço com versão → CVEs confirmados + CVSS |
| 5.2 | Regra sem versão | produto sem versão → CVE de **menor** severidade como base + severidade real (não INFO) + demais como possibilidades + motivo |
| 5.3 | **Sem CVE em exposição** | achado de caminho/conteúdo ("[200] /x") **não** recebe CVE (sem falso CRÍTICO) |
| 5.4 | Base de CVE | download full/incremental; progresso; "verificar atualizações" |
| 5.5 | Consultar CVEs | busca por data/severidade/tecnologia |
| 5.6 | Re-associar CVEs | corrige achados antigos; **limpa** CVE errado de exposição e reajusta severidade |

---

## 6. Exploração (gated) **[E2E + 0.5]**

| # | Caso | Esperado |
|---|---|---|
| 6.1 | Gate | sem `allow_exploitation` → etapas de exploração puladas |
| 6.2 | Exploração web (web_exploit) | XSS refletido + SQLi (erro/booleano) com evidência (requisição/payload/prova/curl) |
| 6.3 | Exploração de API (api_exploit) | BOLA (sem auth) + IDOR; **superfície de API** listada mesmo sem falha; cobertura |
| 6.4 | Ataque de credenciais (cred_attack) | acha credencial fraca; cobertura com técnica/motor/listas; **progresso n/total · ETA**; para no 1º acerto |
| 6.5 | Validação SAFE / avançada | roda em background; não-destrutivo |
| 6.6 | Achados de cobertura | renderizam como "ℹ cobertura" (não vulnerabilidade); resumo claro |

---

## 7. Biblioteca de credenciais **[E2E]**

| # | Caso | Esperado |
|---|---|---|
| 7.1 | Listas públicas embutidas | 3 listas (senhas/usuários/pares) presentes, não editáveis |
| 7.2 | Criar/editar/duplicar/excluir | CRUD ok; builtin só duplica |
| 7.3 | Importar .txt | conteúdo carrega na textarea |
| 7.4 | Usar no scan | selecionar listas + colar + modo (cauteloso/balanceado/agressivo) |
| 7.5 | Modo agressivo | aviso de lockout; concorrência maior |

---

## 8. Topologia **[E2E]**

| # | Caso | Esperado |
|---|---|---|
| 8.1 | Grafo | nós por risco; tamanho = nº achados |
| 8.2 | Proteções | camadas (WAF/e-mail/DMARC…) como nós **verdes** ligados ao ativo |
| 8.3 | Órfãos | ativos sem conexão em **coluna** à direita, destaque âmbar |
| 8.4 | Layout | legível, sem sobreposição de rótulos (consistente) |
| 8.5 | Controles na tela preta | zoom +/−, ajustar, tela cheia, legenda overlay |
| 8.6 | Exportar PNG | baixa imagem |
| 8.7 | Exportar PPT | formas **editáveis** (nós/arestas/rótulos) |
| 8.8 | Clique no nó | isola vizinhança; mostra riscos/tecnologias |

---

## 9. Relatórios **[E2E + 0.5]**

| # | Caso | Esperado |
|---|---|---|
| 9.1 | Conclusão no início | Seção 3 = **Fatos / Achados / Implicações** (antes do detalhamento) |
| 9.2 | Implicações | C/I/D/Privacidade; redigidas por IA se houver chave, senão determinístico |
| 9.3 | Camadas de proteção | listadas como mérito + orientação ao pentest |
| 9.4 | Detalhamento por host | todos os hosts/achados; evidências; **sem truncar** |
| 9.5 | Anexos | NDA/documentos citados |
| 9.6 | Topologia no PDF | opcional por checkbox; desenho embutido |
| 9.7 | Premissas | bloco de continuidade (novos CVEs todo dia) |
| 9.8 | Filtro de severidade | respeita "severidade mínima" |

---

## 10. Administração **[E2E]**

| # | Caso | Esperado |
|---|---|---|
| 10.1 | Integrações / API keys | salvar Anthropic/NVD/HIBP/Google CSE |
| 10.2 | Identidade visual | logo (retangular redimensiona), skins com contraste em todas as telas |
| 10.3 | Data/hora | fuso aplicado nas datas |
| 10.4 | Auditoria | log de ações; **expurgar** e **desabilitar** |

---

## 11. Rede / DNS (ferramenta avulsa) **[E2E]**

| # | Caso | Esperado |
|---|---|---|
| 11.1 | Consulta de domínio | registros DNS, hospedagem, provedor DNS |
| 11.2 | CDN/WAF | detecta por header/cookie/CNAME |
| 11.3 | Segurança de e-mail | gateway (MX), SPF/DMARC + política |

---

## 12. Matriz de regressão (rodar a cada deploy)

Mínimo obrigatório antes de pedir `git pull` na VM:
1. `cd backend && python3 -c "import app.main; print(len(app.main.app.routes))"` (sobe a app inteira).
2. `cd frontend && npm run build`.
3. `docker compose exec api python3 smoke_test.py` (fumaça automática — roda DENTRO do container, onde estão as deps).
4. **[E2E]** os dois `curl` de health (0.2 e 0.3).
5. **[E2E]** 1 scan de varredura web ponta-a-ponta + gerar o relatório.

---

## 13. Fumaça automática — cobertura do `smoke_test.py`

O script roda DENTRO do container (`docker compose exec api python3 smoke_test.py`)
e valida, sem precisar de Postgres/Redis/navegador:
- Import de `app.main` e contagem de rotas (regressão de registro de rota).
- Lógica pura: regra de CVE (menor severidade), nível de exposição (AEV) e matriz
  re-pesada, **plano do agente orquestrador** (`build_plan`: recon primeiro, ações
  de exploração gated, coletores reais), seleção de credenciais (`_build_pairs`),
  fingerprints de rede (`netinfo`), conclusão do relatório (`_conclusion`),
  template do relatório (Jinja renderiza sem erro).
- Motores contra **mocks locais**: `web_content` catch-all (0 falsos num SPA),
  `content_discovery` (acha login/API/arquivo/dir), `api_exploit` (BOLA+IDOR),
  `cred_attack` (acha credencial + progresso/ETA), `probe_backup_files`
  (painel/login catch-all **não** vira falso-positivo; dump SQL real é detectado).
- Agente: o plano de credenciais carrega `params.cred_login_urls` com TODAS as
  páginas de login descobertas (o `cred_attack` testa cada uma).

Saída esperada: cada bloco imprime `OK`; o script termina com código 0 e
`== SMOKE OK ==`. Qualquer `FAIL` aponta a regressão.

---

## Plano por mudança (template)

Para cada onda/feature nova, acrescentar aqui:

```
### [<nome da mudança>]
- Objetivo:
- Pré-condições:
- Casos (automático vs manual):
  - <id> <caso> → <esperado>
- Regressão afetada: <quais seções acima re-rodar>
```

### [AEV — Validação de Exposição] — fatia 1 (nível de exposição) ✅
- **Objetivo**: cada achado recebe um NÍVEL de exposição
  (confirmado/exposto/mitigado/inferido/informativo) para priorizar o que está
  realmente acionável, não só o CVSS.
- **Automático** (em `smoke_test.py`, seção "4b. AEV"):
  - validado → `confirmado`; alcançável (200/porta) → `exposto`; host com WAF ou
    401/403 → `mitigado`; CVE por regra sem alcance → `inferido`.
  - ordem de prioridade por `rank`: confirmado < exposto < inferido.
- **[E2E]**:
  - Rodar scan → cada achado mostra o **badge de exposição** na lista e no detalhe.
  - Botão **"🎯 Validar exposição"** → alerta com a contagem por nível; achados em
    host com proteção (rodar "Rede e Proteções" antes) viram **MITIGADO**.
  - Ordenação **"exposição (AEV)"** sobe confirmados/expostos ao topo.
  - Relatório: linha de AEV na Conclusão (contagens) + **badge** por achado no
    detalhamento por host.
- **Regressão afetada**: seções 5 (CVE), 6 (exploração), 9 (relatório) + smoke.

### [AEV — Validação de Exposição] — fatia 2 (matriz re-pesada) ✅
- **Objetivo**: a matriz de risco (probabilidade × impacto) passa a refletir a
  EXPOSIÇÃO VALIDADA, não só CVSS/EPSS/KEV.
- **Automático** (smoke, bloco "4b. AEV"):
  - `confirmado` → probabilidade 5; `exposto` → 4; `mitigado`+KEV → **teto 2**
    (atrás de WAF/auth reduz mesmo com KEV — diferencial AEV); sem exposição →
    comportamento legado (KEV=5).
- **[E2E]**:
  - Overview e relatório: a matriz muda ao rodar "🎯 Validar exposição" (achados
    mitigados descem; confirmados/expostos sobem).
  - Topologia: ao clicar num nó, a tabela de riscos mostra a coluna **Exposição**.
- **Regressão afetada**: seções 9 (relatório/matriz), 8 (topologia), Overview.

### [AEV — Validação de Exposição] — fatia 3 (cadeia de ataque) ✅
- **Objetivo**: mostrar o caminho ativo → serviço → vulnerabilidade → impacto
  para os achados confirmados/expostos.
- **Automático** (smoke): `impact_dims` (SQLi=C+I, IDOR inclui Privacidade);
  cadeias renderizam no template do relatório.
- **[E2E]**:
  - Topologia: nós de ENTRADA (confirmado/exposto) com **anel vermelho**; botão
    **"⚡ Cadeia"** dim no resto e realça as entradas + vizinhança; painel
    **"Cadeias de ataque"** lista ativo → serviço → vuln → impacto.
  - Relatório: subseção **"Cadeias de ataque"** na Conclusão.
- **Regressão afetada**: 8 (topologia), 9 (relatório).
- **AEV concluída** (fatias 1–3).

### [Agente orquestrador] — fatia 1 (Próximos passos, operador-no-loop) ✅
- **Objetivo**: a IA lê o estado do engagement e recomenda as próximas ações
  priorizadas; **o operador aprova cada uma** (nada roda sozinho, nada fora do
  escopo, sem DoS/exploração destrutiva).
- **Automático** (em `smoke_test.py`, seção "4c. Agente orquestrador"):
  - Engagement novo (só escopo) → plano recomenda reconhecimento (subenum/netrecon/ports).
  - Login exposto → ação **Ataque de Credenciais** marcada `gated`.
  - Exploração desautorizada → `authorized_exploitation=False`; autorizada → `True`.
  - **Toda ação aponta para coletores que existem** (`COLLECTORS` + validate/validate_intrusive).
- **[E2E]**:
  - Aba **"🤖 Agente"** no cliente: mostra resumo/narrativa + lista de ações com
    motivo, tipo (Reconhecimento/Web/Exploração/Validação) e alvos.
  - **"Replanejar"** recarrega o plano após um scan (as ações já feitas somem).
  - **"Aprovar e executar"** inicia o scan da ação e leva para **Achados**.
  - Sem autorização de exploração: ações ofensivas aparecem **🔒 bloqueadas**
    (botão desabilitado); com autorização, ficam liberadas.
  - Sem chave de IA: cai no resumo determinístico (sem narrativa) — ainda funcional.
- **Governança**: o plano só recomenda; a execução passa pelos gates do
  `create_scan` (autorização + escopo + teto de hosts); exploração exige `allow_exploitation`.
- **Regressão afetada**: 3 (scans), 6 (exploração gated).
- Próxima fatia/onda: encadeamento automático pós-aprovação (agentes especialistas)
  e narrativa da cadeia no relatório; OU Serviço contínuo + portal do cliente.
