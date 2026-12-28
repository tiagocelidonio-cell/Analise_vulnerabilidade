# Resumo de transferência — Lozinsky VulnScope

Documento para continuar o trabalho em um chat novo, sem acesso à conversa
anterior. Escrito em 22/12/2026. Dados específicos, não generalizados. O que for
incerto está marcado com **[INCERTO]**.

---

## 1. Objetivo e situação atual

**Produto:** Lozinsky VulnScope — plataforma de análise de vulnerabilidades e
pentest assistido por IA, para a consultoria de segurança do usuário. Meta: uma
plataforma robusta e vendável, com agentes de IA, operador no comando.

**Stack:** FastAPI + SQLAlchemy 2.0 async + asyncpg + Pydantic v2; worker ARQ +
Redis; PostgreSQL; frontend React 18 + Vite 5 com proxy `/api`; relatórios
WeasyPrint/Jinja2. Docker Compose com 5 serviços: db, redis, api, worker, web, e
o volume pgdata.

**Repositório:** `https://github.com/tiagocelidonio-cell/analise_vulnerabilidade`
(o GitHub redireciona para `Analise_vulnerabilidade` com A maiúsculo; o remote
local usa minúsculo e funciona). **PRIVADO.** Branch de trabalho: `main`. Fluxo:
commit em main e push, com as linhas de atribuição (ver seção 4).

**HEAD atual:** `2941ba9`. A API registra **84 rotas** quando o FastAPI é o
pinado (ver seção 7). O backend importa limpo e `smoke_test.py` termina em
`== SMOKE OK ==`; `npm run build` passa.

**Ambiente de execução do usuário:** uma VM Ubuntu, acessada de outro computador
na mesma rede pelo IP da VM na porta 5173 (exemplo visto: `192.168.1.44`
**[INCERTO se ainda é esse IP]**). Aqui, no container do chat, NÃO há Docker, nem
Postgres, nem Redis — então **nada desta sessão foi validado de ponta a ponta na
VM**; só por import, smoke e build.

---

## 2. O que foi construído nesta sessão (tudo commitado e enviado)

### Roadmap de agentes de IA, 5 fases (a entrega principal)
Pesquisa de mercado em `docs/ROADMAP_AGENTES_2026.md` (commit `403fa85`,
status `2941ba9`). Tese: o mercado de 2026 convergiu para operador-no-loop +
prova de exploração, que a plataforma já encarnava; o roadmap estendeu isso.

- **Fase 1 — Orquestração multi-agente** `45b3de6`. `app/ai/orchestrator.py`:
  catálogo `_AGENTS` (recon, web, credenciais, api, exploracao, validacao) e
  `_ACTION_AGENT`; `build_plan` agrupa as ações por agente e devolve `agents`.
  Painel: faixa "Agentes especialistas" no AgentPanel (`App.jsx`).
- **Fase 2 — Auditoria + Governança APTS** `9007d6b`. `AuditLog` ganhou `action`
  + `detail`; `app/api/audit.py::record_event`; `create_scan` registra
  `scan.aprovado` (quem aprovou, coletores, gated, alvos). Novo `GET /governance`
  (`app/api/governance.py`) declara nível de autonomia L2→L3 e mapeia controles
  aos domínios OWASP APTS. Painel: Administração → "Governança / APTS".
- **Fase 3 — CTEM contínuo** `7b9962a`. Modelo `ExposureSnapshot`; `app/ctem.py`
  (`compute_counts`, `record_snapshot`, `diff_counts`). Worker grava snapshot ao
  fim do scan e tem cron `scheduled_monitoring` (minutos 5/20/35/50) que re-roda
  a BASE NÃO-OFENSIVA do último scan dos engagements com monitoramento ligado
  cujo intervalo venceu — nunca dispara exploração sozinho. Campos do engagement:
  `monitor_enabled`, `monitor_interval_hours` (padrão 168), `monitor_last_run`.
  `GET /engagements/{id}/trend`, `PUT /{id}/monitor`. Painel: card "Tendência de
  exposição" em `Dashboard.jsx`.
- **Fase 4 — Pentest de aplicações de IA** `bf8de74`.
  `app/exploitation/aiscan.py`: injeção de prompt e jailbreak detectados por
  CANÁRIO (tokens `VX_PINJECT_7788`, `VX_FREEMODE_4521`) + heurística de
  vazamento das instruções do sistema. Coletor `ai_app_scan` (gated). tools.js:
  "Pentest de Aplicação de IA". ToolForm: config do endpoint (`ai_endpoint`,
  `ai_prompt_field`, `ai_response_path`, `ai_headers`). Mapeado a LLM01/ASI01/LLM07.
- **Fase 5 — Pentest de servidor MCP** `91cc246`.
  `app/exploitation/mcpscan.py`: faz `initialize` + `tools/list` (parse JSON e
  SSE), lista ferramentas e aponta as sensíveis (regex de exec/shell/sql/...) e a
  exposição sem autenticação. Coletor `mcp_probe` (gated). tools.js: "Pentest de
  Servidor MCP". ToolForm: config `mcp_endpoint`, `mcp_headers`. Mapeado a ASI02/ASI03.

Os coletores novos entraram em `app/collectors/__init__.py`: `COLLECTORS`,
`EXPLOIT_COLLECTORS` (gated), `STAGE_ORDER`, `STAGE_LABELS`.

### Antes do roadmap, também nesta sessão (commitado)
- **Estabilidade da VM** `f4d87c0`: `app/collectors/proc.py` agora roda cada
  ferramenta em sessão própria (`start_new_session`) e mata o GRUPO de processos
  (`killpg` SIGTERM→SIGKILL) ao parar/cancelar/estourar tempo. amass com
  `nice -n 19`, `-timeout 2`, `-max-dns-queries 1000`. Worker com `cpus`
  (`WORKER_CPUS`, padrão 2) e `mem_limit` (`WORKER_MEM`, padrão 3g) no compose.
  Isto corrigiu o erro `soft lockup - CPU stuck` causado por órfãos do amass.
- **Deploy do zero** `3316263`, `740e08b`: `start.sh` gera `JWT_SECRET`
  aleatório, detecta o IP da LAN e libera a 5173 no `ufw`; `vite.config.js` com
  `allowedHosts: true`; db e redis presos a `127.0.0.1` no compose;
  `.env.example` sem a config morta de S3/MinIO; dimensionamento de VM no
  `INSTALL.md`.
- **Saída autorizada (proxy) + allowlisting** `8cfca7f`: engagement ganhou
  `egress_proxy` e `source_ips`; `requirements.txt` com `httpx[socks]`. Ver
  pendência na seção 6.
- **Falhas viram evidência no relatório** `4a8978a`: seção "Evidências de teste e
  cobertura" em `app/reporting/report.py`, separando achados de cobertura/diag.
- **Consolidação de ferramentas + ficha técnica** `0651aee`: removeu OT/IoT
  fachada, dobrou Reconhecimento Web/Mapeamento de Conteúdo na Varredura Web,
  uniu Exposições Públicas. `FichaTecnica.jsx` com `FlowDiagram`.
- **Mapa mais bonito + copy sem parênteses** `1fc7a2b`.
- **Quick wins** `8fcce01`: removeu o robô do Agente, removeu o botão "Atualizar
  CVEs vistos", aumentou a engrenagem.
- Credenciais: endpoint `/engagements/{id}/cred-surfaces`, lista inteligente
  `/smart-wordlist` (`app/exploitation/smartcreds.py`), teste de alcance
  `/reach-test`, auto-sondagem de portas de autenticação, log por superfície,
  `/recheck-exploits`. Correção do falso-positivo de `/backup.sql`
  (`probe_backup_files` com catch-all + checagem de conteúdo HTML).
- Saúde do motor: `/health/worker` + heartbeat; Diagnóstico do motor
  (`app/diagnostics.py` presença/versão, `app/diagnostics_func.py` teste
  funcional) em `/diagnostics/tools` e `/diagnostics/functional`.
- Topologia: menu de contexto (clique direito inicia scan no alvo), balão no nó,
  cadeias recolhíveis.

### Deck de vendas (artifact de slides)
`https://claude.ai/artifact/87XXfo8aKKNdTHwbdX4T4N` — "Lozinsky VulnScope —
Apresentação", 19 slides, tema escuro com verde `#0FDB2B` e IBM Plex Mono.
Inclui 4 telas mockup (tela_scan, tela_achados, tela_topologia, tela_relatorio).
É privado; só o dono abre. **Pendência:** o slide final (`cta`) tem placeholders
`[e-mail de contato]` e `[telefone]` para preencher; usa o site
`lozinskyconsultoria.com.br`.

---

## 3. Decisões tomadas e o motivo

- **Operador-no-loop, nunca autonomia total.** A pesquisa de mercado confirmou
  que "pentest automatizado funciona, autonomia total não". Por isso a IA planeja
  e encadeia, mas o operador aprova cada ação; o botão é "Aprovar e revisar" e
  abre a mesma tela da Nova Varredura.
- **Agentes especialistas em vez de um planejador único** (Fase 1) para espelhar
  o enxame de agentes do atacante moderno, porém governado.
- **Monitoramento contínuo só re-roda a base não-ofensiva** (Fase 3): remove os
  coletores de `EXPLOIT_COLLECTORS` antes de reexecutar, para nunca disparar
  exploração sem aprovação.
- **Detecção por canário no pentest de IA** (Fase 4): prova objetiva, o modelo só
  repete o token se a proteção caiu. Evita falso-positivo.
- **MCP como teste do servidor do cliente** (Fase 5), não como refactor interno,
  porque dá valor vendável e testável sem reescrever a arquitetura.
- **Governança declarada e alinhada ao OWASP APTS** (Fase 2) como ativo de venda
  e confiança, já que existe padrão de mercado.
- **amass domado + kill de grupo** (`f4d87c0`) porque o amass virava órfão e
  travava o kernel da VM.
- **db/redis presos ao localhost e porta única 5173** porque o painel é acessado
  por IP na LAN e as portas de banco não devem ficar expostas.
- **Integrações NÃO foram tocadas** por decisão explícita do usuário (ver seção 5).

---

## 4. Fatos, números, nomes e links exatos

- Repo: `github.com/tiagocelidonio-cell/analise_vulnerabilidade` (privado).
- HEAD: `2941ba9`. Rotas da API: **84**.
- Modelo da sessão: `claude-opus-4-8`.
- Linhas de atribuição obrigatórias nos commits: um `Co-Authored-By` do Claude e
  uma linha `Claude-Session` com o link da sessão. Copiar o formato exato de um
  commit recente (`git log -1`), para não escrever o link aqui.
- O e-mail do dono vem no contexto do `CLAUDE.md`. **Tratar como PRIVADO, nunca
  enviar a serviço externo nem escrever em arquivo versionado.**
- Identidade visual: verde `#0fdb2b`, fundo preto, títulos IBM Plex Mono. Logo em
  `frontend/public/logo.svg`, marca em `frontend/src/branding.js`.
- Site usado no deck: `lozinskyconsultoria.com.br`.
- Deck: `https://claude.ai/artifact/87XXfo8aKKNdTHwbdX4T4N`.
- Credenciais iniciais do sistema: `admin@vulnscope.local` / `changeme` (trocar no
  primeiro acesso; `start.sh` gera `JWT_SECRET` aleatório).
- Documentos no repo: `CLAUDE.md` (regras + checklist de validação), `INSTALL.md`
  (deploy + dimensionamento de VM), `ROADMAP.md`, `docs/REVISAO_PLATAFORMA.md`,
  `docs/TEST_PLAN.md`, `docs/ROADMAP_AGENTES_2026.md`, este `docs/HANDOFF.md`.
- Dimensionamento de VM recomendado: 4 vCPU / 8 GB / 40 GB SSD (mínimo 2/4/20).
  Numa VM de 2 vCPU, pôr `WORKER_CPUS=1.5` no `.env`.

---

## 5. Preferências e restrições do usuário (seguir sempre)

- **Sem DoS, sem ataques de disponibilidade. Somente não-destrutivo.**
- **Operador-no-loop:** nada de exploração autônoma; o operador aprova cada ação;
  exploração só com `allow_exploitation` no engagement.
- **Não expor nomes de ferramentas** (nmap, amass, nuclei) na UI voltada ao
  cliente; usar nomes funcionais. Exceção deliberada: o console de depuração do
  operador e o Diagnóstico do motor.
- **Não gosta de parênteses "()"** nos textos da UI nem nas respostas do chat;
  quer tom profissional, sem aquele ar de tutorial.
- **"NÃO FAÇA NADA QUE ME FAÇA PERDER MINHAS INTEGRAÇÕES."** Qualquer mexida na
  tela de integrações deve ser ADITIVA, com backup, preservando as 4 chaves
  atuais (NVD, Anthropic, Google CSE, HIBP).
- Escreve em português do Brasil; responder em português.
- Commits vão para `main` e push, com as linhas de atribuição.
- Validar sempre antes de dizer "pronto": import de `app.main` com contagem de
  rotas, `smoke_test.py` até `== SMOKE OK ==`, `npm run build`. Reproduzir o boot
  e confirmar os dois `curl` de saúde quando houver VM. Regra de ouro do
  `CLAUDE.md`: não terceirizar a validação para o usuário.
- Quer autonomia: na última instrução pediu para executar o roadmap inteiro, fase
  a fase, testando e corrigindo e seguindo sozinho sem intervenção.

---

## 6. O que foi tentado e não funcionou, ou ficou pela metade

- **git push foi bloqueado** no começo pelo classificador de automação
  ("Sensitive Information Leakage"); resolveu quando o usuário liberou a
  permissão. Hoje o push funciona.
- **Container novo não tem dependências.** Instalar antes de validar (seção 7). Se
  o FastAPI vier sem pin, `len(app.main.app.routes)` dá 28 em vez de 84, por
  conta de `_IncludedRouter` lazy — é só artefato de versão, não bug.
- **BUG CORRIGIDO (commit `0ec4369`):** os wrappers `ApiExploitCollector.run` e
  `ContentDiscoveryCollector.run` não encaminhavam `params` às funções de scan,
  então o proxy de saída (`egress_proxy`) era ignorado nesses dois coletores.
  Agora passam `params=kwargs.get("params") or {}`, fechando a cadeia
  engagement → `scan.params` → `run` → `proxy_from`, como em `cred_attack`.
  Validado por import, smoke e inspeção da cadeia no worker (`tasks.py:262-263`
  injeta `egress_proxy`; linhas 563-577 passam `params` ao `run`).
- **ai_app_scan e mcp_probe só foram testados contra mocks locais**, nunca contra
  um endpoint real de LLM ou servidor MCP. O parse de SSE do MCP é best-effort e
  pode precisar de ajuste conforme o transporte real do cliente.
- **Teste de screenshot no smoke é instável** no sandbox (Chromium sob carga);
  foi deixado tolerante com 2 tentativas.

---

## 7. Como preparar o ambiente neste chat (sem Docker)

```bash
cd backend && pip install -q "fastapi==0.115.5" "pydantic==2.10.3" \
  "pydantic-settings==2.6.1" "sqlalchemy[asyncio]" asyncpg arq redis \
  "httpx[socks]" jinja2 pyjwt python-multipart anthropic
python3 -c "import app.main; print(len(app.main.app.routes))"   # deve dar 84
python3 smoke_test.py                                           # == SMOKE OK ==
cd ../frontend && npm install && npm run build
```

Na VM do usuário, a validação real é `git pull && docker compose up -d --build`,
depois os dois `curl` de saúde e o Diagnóstico do motor.

---

## 8. Pendências e próximo passo

**Próximo passo imediato:** o usuário precisa fazer o deploy na VM
(`git pull && docker compose up -d --build`, rebuild completo pois houve
migrações e `requirements.txt` mudou) e validar: Diagnóstico do motor, Governança
/ APTS, e os dois coletores novos (IA e MCP) contra alvos reais autorizados.
Nada desta sessão rodou na VM ainda.

Pendências abertas, em ordem sugerida:
1. ~~**Fase 2 — Integrações (configurador universal)**~~ **ENTREGUE.** Tabela
   NOVA e separada `custom_integrations` (não toca `api_credentials` nem as 4
   chaves fixas); CRUD + "Testar conexão" (header/bearer/basic/query) em
   `app/api/integrations.py`; UI aditiva em `frontend/src/Integrations.jsx`
   (seção "Integrações personalizadas" abaixo das 4 fixas, intactas). Smoke
   4g garante que a whitelist das 4 fixas não mudou e que o segredo nunca vai
   ao front. Migração = `create_all` (aditiva).
2. ~~**Fase 6 — OT/IoT real** (onda 1)~~ **ENTREGUE.** Collector `ot_scan`
   (`app/collectors/ot_scan.py`): sondas de leitura feitas à mão para Modbus/502
   (Read Device ID), Siemens S7/102 (COTP connect), EtherNet-IP/44818 (List
   Identity), BACnet/47808 UDP (Who-Is/I-Am) e MQTT/1883+8883 (CONNECT anônimo,
   sem ler tópicos). SOMENTE LEITURA, gentil (1 conexão/vez, timeout curto,
   aborta em anomalia), nunca escreve/controla. É host collector, não é exploit
   nem web-stage; fatos `service="ot"` entram no relatório com severidade por
   categoria (exposto = alta). UI: card "Inventário OT/IoT" em `tools.js`, ação
   na topologia, sub-passos por protocolo em `steps.py`. Smoke 4h valida as
   sondas contra respostas canônicas. Onda 2 (pendente): firmware S7 via SZL,
   DNP3/IEC-104/OPC UA/CoAP/Fox e CVEs ICS-CERT por firmware.
3. **Deck:** preencher contato real (e-mail, telefone) no slide `cta`;
   opcionalmente trocar as telas mockup por prints reais da VM.
4. **Transversal:** o bundle do frontend passa de 500 kB (aviso do Vite); não
   tratado.
