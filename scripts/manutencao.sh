#!/usr/bin/env bash
# =============================================================================
#  EXPOZ — Manutenção (uso do OPERADOR, na VM)
# -----------------------------------------------------------------------------
#  Verifica (e sobe) os serviços, roda os health checks e checa/corrige
#  inconsistências do banco. NÃO testa os motores de scan — para isso use
#  scripts/teste.sh.
#
#  Uso:
#    bash scripts/manutencao.sh                 # diagnóstico (não altera nada)
#    bash scripts/manutencao.sh --sim           # sobe serviços parados sem perguntar
#    bash scripts/manutencao.sh --fix           # + corrige inconsistências SEGURAS
#    bash scripts/manutencao.sh --destructive   # + remove órfãos (implica --fix)
#    bash scripts/manutencao.sh --stale-min 45  # limiar p/ scan "travado" (min)
#    bash scripts/manutencao.sh --no-start      # só reporta serviços, não sobe
#
#  Correções de dados que removem linhas (órfãos) só rodam com --destructive.
# =============================================================================
set -uo pipefail

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  BOLD=$'\e[1m'; DIM=$'\e[2m'; NC=$'\e[0m'
  GREEN=$'\e[32m'; RED=$'\e[31m'; YEL=$'\e[33m'; CYAN=$'\e[36m'; GREY=$'\e[90m'
else
  BOLD=''; DIM=''; NC=''; GREEN=''; RED=''; YEL=''; CYAN=''; GREY=''
fi
CK="${GREEN}✓${NC}"; CX="${RED}✗${NC}"; CW="${YEL}!${NC}"; CR="${CYAN}⟳${NC}"

ASSUME=0; DO_FIX=0; DO_DESTR=0; STALE=30; NO_START=0
while [ $# -gt 0 ]; do
  case "$1" in
    --sim) ASSUME=1; shift;;
    --fix) DO_FIX=1; shift;;
    --destructive) DO_DESTR=1; DO_FIX=1; shift;;
    --stale-min) STALE="${2:-30}"; shift 2;;
    --no-start) NO_START=1; shift;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "argumento desconhecido: $1"; exit 2;;
  esac
done

cd "$(dirname "$0")/.." 2>/dev/null || true
ROOT="$(pwd)"

echo
echo "${BOLD}${CYAN}  ┌─────────────────────────────────────────────────────────┐${NC}"
echo "${BOLD}${CYAN}  │   EXPOZ · Manutenção                                     │${NC}"
echo "${BOLD}${CYAN}  └─────────────────────────────────────────────────────────┘${NC}"
echo "${GREY}  Serviços · health · consistência do banco.${NC}"
echo

# ------------------------------------------------------------ docker compose ---
DC=""
if docker compose version >/dev/null 2>&1; then DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then DC="docker-compose"; fi
if [ -z "$DC" ] || [ ! -f "$ROOT/docker-compose.yml" ]; then
  echo "  $CX ${BOLD}Docker Compose não encontrado${NC} (ou sem docker-compose.yml)."
  echo "     ${GREY}Rode este script na raiz do projeto, na VM onde a stack roda.${NC}"
  exit 2
fi

svc_up() { # serviço -> 0 se em execução
  $DC ps --status running "$1" 2>/dev/null | grep -q "$1" && return 0
  $DC ps "$1" 2>/dev/null | grep -qiE "\bup\b|running" && return 0
  return 1
}

# --------------------------------------------------------------- 1) serviços ---
echo "  ${BOLD}${CYAN}── Serviços ─────────────────────────────────────────────${NC}"
SERVICES=(db redis api worker web)
DOWN=()
for s in "${SERVICES[@]}"; do
  if svc_up "$s"; then
    echo "  $CK ${BOLD}${s}${NC} ${GREY}em execução${NC}"
  else
    echo "  $CX ${BOLD}${s}${NC} ${RED}parado${NC}"
    DOWN+=("$s")
  fi
done

if [ "${#DOWN[@]}" -gt 0 ] && [ "$NO_START" -eq 0 ]; then
  echo
  start_it=1
  if [ "$ASSUME" -eq 0 ] && [ -t 0 ]; then
    read -rp "  Subir serviço(s) parado(s) [${DOWN[*]}]? [S/n]: " a
    case "${a:-S}" in [Nn]*) start_it=0;; esac
  fi
  if [ "$start_it" -eq 1 ]; then
    printf "  ${CR} subindo serviços…\n"
    $DC up -d >/dev/null 2>&1
    sleep 4
    stilldown=()
    for s in "${DOWN[@]}"; do
      if svc_up "$s"; then echo "  $CK ${BOLD}${s}${NC} ${GREEN}subiu${NC}"
      else echo "  $CX ${BOLD}${s}${NC} ${RED}não subiu${NC}"; stilldown+=("$s"); fi
    done
    DOWN=("${stilldown[@]}")
  fi
fi

# ------------------------------------------------------------- 2) health ------
echo
echo "  ${BOLD}${CYAN}── Health ───────────────────────────────────────────────${NC}"
health() { # rótulo url
  local label="$1" url="$2" code=""
  code=$(curl -fsS -m 6 -o /dev/null -w "%{http_code}" "$url" 2>/dev/null)
  if [ -z "$code" ]; then
    # host sem acesso à porta: tenta por dentro do container api
    code=$($DC exec -T api sh -lc "curl -fsS -m6 -o /dev/null -w '%{http_code}' '$3'" 2>/dev/null)
  fi
  if [ "$code" = "200" ]; then echo "  $CK ${BOLD}${label}${NC} ${GREY}— HTTP 200${NC}"
  else echo "  $CX ${BOLD}${label}${NC} ${RED}— ${code:-sem resposta}${NC}"; fi
}
health "API (/health)"        "http://localhost:8000/health"     "http://localhost:8000/health"
health "Painel → proxy /api"  "http://localhost:5173/api/health" "http://localhost:8000/health"

# ------------------------------------------------------- 3) banco de dados ----
echo
echo "  ${BOLD}${CYAN}── Banco de dados ───────────────────────────────────────${NC}"
if [ "$DO_DESTR" -eq 1 ]; then
  echo "  ${YEL}Modo: corrigir inclusive DESTRUTIVO (remove órfãos).${NC}"
  if [ "$ASSUME" -eq 0 ] && [ -t 0 ]; then
    read -rp "  Confirmar remoção de linhas órfãs? [s/N]: " d
    case "${d:-N}" in [Ss]*) :;; *) echo "  ${GREY}Mantendo em modo seguro.${NC}"; DO_DESTR=0;; esac
  fi
elif [ "$DO_FIX" -eq 1 ]; then
  echo "  ${GREY}Modo: corrigir inconsistências SEGURAS.${NC}"
else
  echo "  ${GREY}Modo: só diagnóstico (use --fix para corrigir).${NC}"
fi
echo

DBARGS=(--stale-min "$STALE")
[ "$DO_FIX" -eq 1 ] && DBARGS+=(--fix)
[ "$DO_DESTR" -eq 1 ] && DBARGS+=(--destructive)

# roda o módulo dentro do container (exec se de pé; senão efêmero)
if svc_up api; then DBRUN=($DC exec -T api)
elif svc_up worker; then DBRUN=($DC exec -T worker)
else DBRUN=($DC run --rm -T api); fi

DB_RC=0
while IFS= read -r line; do
  local_msg="${line#*] }"   # remove o prefixo "[TAG] "
  case "$line" in
    "[OK]"*)   echo "  $CK ${local_msg}";;
    "[WARN]"*) echo "  $CW ${YEL}${local_msg}${NC}";;
    "[FIX]"*)  echo "  $CR ${CYAN}${local_msg}${NC}";;
    "[ERR]"*)  echo "  $CX ${RED}${local_msg}${NC}";;
    "[INFO]"*) echo "     ${GREY}${local_msg}${NC}";;
    DB_EXIT:*) DB_RC="${line#DB_EXIT:}";;
    *) [ -n "$line" ] && echo "     ${GREY}${line}${NC}";;
  esac
done < <("${DBRUN[@]}" python -m app.db_maintenance "${DBARGS[@]}" 2>&1; echo "DB_EXIT:$?")

# --------------------------------------------------------------------- fim ----
echo
echo "  ${BOLD}${CYAN}─────────────────────────────────────────────────────────${NC}"
if [ "${#DOWN[@]}" -gt 0 ]; then
  echo "  ${RED}${BOLD}Serviço(s) ainda parado(s):${NC} ${DOWN[*]}"
  echo "  ${GREY}Ver log:${NC} ${BOLD}docker compose logs --tail=80 ${DOWN[*]}${NC}"
else
  echo "  ${GREEN}${BOLD}Serviços no ar.${NC}"
fi
if [ "$DO_FIX" -eq 0 ]; then
  echo "  ${GREY}Banco: diagnóstico apenas. Para aplicar correções seguras:${NC} ${BOLD}--fix${NC}"
fi
echo
