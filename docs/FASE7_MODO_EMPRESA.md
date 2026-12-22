# Fase 7 — Modo de implantação: consultoria × empresa

> **Status: ENTREGUE.** Backend (config + helpers centrais + 4 pontos de escopo +
> endpoint `/auth/config`), frontend (barra lateral e rótulos por modo) e docs.
> Validado: ROUTES=85, smoke com seção 4e verde, build do frontend. Falta
> apenas o teste de ponta a ponta na VM nos dois modos.

Plano aprovado (desenho híbrido). Objetivo: a mesma ferramenta atende dois
modelos de cliente, escolhidos **no deploy** e aplicados **na camada de papéis**.

## Os dois modelos

| | Consultoria (atual, padrão) | Empresa (novo) |
|---|---|---|
| Admin | Admin global: vê **todos** os clientes, dele e dos consultores | Gestor do sistema: administra usuários, integrações e configurações |
| Analista | Consultor: vê **só os clientes que cadastrou** (`owner_id`) | Analista: vê e edita **todos** os engagements da empresa |
| Partição de dados | Por dono (`owner_id`) | Sem partição — tenant único |

**A única diferença estrutural:** no modo empresa, o filtro `owner_id == user.id`
deixa de valer para analistas. Admin é igual nos dois (vê tudo). O `owner_id`
continua sendo gravado (quem criou), só não é usado para **esconder** dados.

## Decisão de arquitetura

- **Identidade da instalação = decisão de deploy.** Chave `APP_MODE` no `.env`,
  valores `consultoria` (padrão) | `empresa`, definida uma vez. Não é toggle de
  runtime: alternar a quente convida a estados meio-configurados e muda quem vê
  o quê sem rastro.
- **Enforcement = camada de autorização, num ponto só.** O deploy apenas
  **alimenta** a regra; a regra mora no `auth.py`. Nada de `if modo ==` espalhado.
- **Padrão seguro:** `consultoria`. Instalações existentes não mudam de
  comportamento nem expõem dados entre consultores por acidente.

## Pontos de código (exatos)

Hoje o escopo está em 4 lugares — todos passam a ler o modo:

1. `app/auth.py:97` — helper por-engagement (`_can_access`). Vira:
   `role == "admin" or analyst_sees_all() or eng.owner_id == user.id`.
2. `app/api/engagements.py:48` — filtro da lista de engagements.
3. `app/api/intel.py:46` — filtro do intel/overview por engagement.
4. `app/api/overview.py:27` — filtro do overview.

Novo, em `auth.py`:
```python
def analyst_sees_all() -> bool:
    return settings.app_mode == "empresa"

def scope_to_user(stmt, user):
    # aplica o filtro de dono só quando o modo e o papel exigem
    if user.role != "admin" and not analyst_sees_all():
        stmt = stmt.where(Engagement.owner_id == user.id)
    return stmt
```
Os 3 filtros de lista passam a chamar `scope_to_user(stmt, user)` em vez de
repetir o `where`. O helper por-engagement ganha o `or analyst_sees_all()`.

## Config

- `app/config.py`: `app_mode: str = "consultoria"` em Settings.
- `.env.example` e `docker-compose.yml`: `APP_MODE=${APP_MODE:-consultoria}`.
- Expor ao frontend: incluir `app_mode` no payload de `/me` (`auth.py:53` já
  devolve `role`). O painel lê na sessão.

## Papéis e gestão

- Papéis seguem `admin | analyst` — sem papel novo. No modo empresa o rótulo na
  UI vira **Gestor** (admin) e **Analista**.
- Verificar que a gestão de usuários e as integrações são `require_admin`
  (gestão de usuários já existe; conferir o gate em cada rota de integração).
- Seed inalterado: o primeiro usuário é admin (o gestor). No modo empresa, ele
  cadastra os analistas; todos compartilham a visão dos engagements.

## UI (painel)

- **Barra lateral:** consultoria agrupa por `owner_name`; empresa mostra lista
  única, sem o conceito de consultor.
- **Rótulos:** esconder "consultor"/"dono" no modo empresa; Admin vira "Gestor".
- A tela de Administração mostra o modo ativo, somente leitura (vem do deploy).

## Migrações

Nenhuma. `owner_id` já existe; o modo é configuração. Risco de schema = zero.

## Testes (smoke)

Adicionar seção que exercita a decisão de visibilidade, sem banco:
- `consultoria`: analista vê só os próprios; admin vê todos.
- `empresa`: analista vê todos; admin vê todos.
Teste puro da função `analyst_sees_all()` + `scope_to_user` com um stmt falso.

## Guarda de segurança (cross-tenant)

Esta fase mexe em **visibilidade entre tenants**. Checklist antes de "pronto":
- Padrão `consultoria` confirmado — sem exposição acidental em instalações atuais.
- **Todo** endpoint com escopo por engagement passa pelo helper central; nenhum
  lê `owner_id` por conta própria. Reconferir com grep ao fim.
- Escopo também em escrita/leitura de filhos do engagement (scans, findings,
  assets, relatórios, CTEM, auditoria), não só nas listas — via
  `require_engagement_access`, que já usa o helper central.

## Sequência de execução

1. Config `APP_MODE` + helpers no `auth.py` (refactor que preserva o
   comportamento atual, modo `consultoria`).
2. Rotear os 4 pontos pelo helper central; grep de confirmação de que não sobra
   `owner_id` solto.
3. Expor `app_mode` no `/me`; adaptar UI (agrupamento, rótulos, tela de admin).
4. `.env.example`, `docker-compose.yml`, `INSTALL.md` com os dois modos.
5. Smoke + build + contagem de rotas. Validar os dois modos.
