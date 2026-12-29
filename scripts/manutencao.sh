#!/usr/bin/env bash
# =============================================================================
#  EXPOZ — Manutenção e teste dos motores (uso do OPERADOR, na VM)
# -----------------------------------------------------------------------------
#  Roda na VM e testa CADA motor que a plataforma usa, executando os MESMOS
#  binários/scripts (dentro do container do backend) contra um alvo de teste.
#  Mostra progresso ao vivo (spinner + barra) e marca cada motor como OK/FALHA.
#
#  NÃO é tela de cliente — aqui o operador PRECISA ver o nome real da ferramenta
#  para saber o que corrigir. Não é servido no painel.
#
#  Uso:   bash scripts/manutencao.sh
#         bash scripts/manutencao.sh --ip 1.2.3.4 --dom exemplo.com --sim-perguntas
#
#  AUTORIZAÇÃO: só aponte para alvos que você tem permissão de testar.
#  O IP sugerido (scanme.nmap.org) é o host oficial de teste do nmap, liberado
#  para varredura. O domínio sugerido (example.com) é reservado para testes.
# =============================================================================
set -uo pipefail

# ----------------------------------------------------------------- aparência ---
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  BOLD=$'\e[1m'; DIM=$'\e[2m'; NC=$'\e[0m'
  GREEN=$'\e[32m'; RED=$'\e[31m'; YEL=$'\e[33m'; CYAN=$'\e[36m'; GREY=$'\e[90m'
else
  BOLD=''; DIM=''; NC=''; GREEN=''; RED=''; YEL=''; CYAN=''; GREY=''
fi
CK="${GREEN}✓${NC}"; CX="${RED}✗${NC}"; CW="${YEL}!${NC}"

# ----------------------------------------------------------------- argumentos ---
TARGET_IP=""; TARGET_DOM=""; ASSUME_SUGGEST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ip) TARGET_IP="${2:-}"; shift 2;;
    --dom) TARGET_DOM="${2:-}"; shift 2;;
    --sim-perguntas) ASSUME_SUGGEST=1; shift;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "argumento desconhecido: $1"; exit 2;;
  esac
done

SUG_IP="scanme.nmap.org"; SUG_DOM="example.com"

cd "$(dirname "$0")/.." 2>/dev/null || true
ROOT="$(pwd)"

banner() {
  echo
  echo "${BOLD}${CYAN}  ┌─────────────────────────────────────────────────────────┐${NC}"
  echo "${BOLD}${CYAN}  │   EXPOZ · Manutenção e teste dos motores                 │${NC}"
  echo "${BOLD}${CYAN}  └─────────────────────────────────────────────────────────┘${NC}"
  echo "${GREY}  Testa cada motor de verdade, contra um alvo de teste.${NC}"
  echo
}

# --------------------------------------------- descobrir como rodar os motores ---
#  Os binários (nmap, nuclei, subfinder, amass, searchsploit, chromium) e as
#  libs Python ficam no container do backend. Preferimos EXEC no container que
#  já está de pé; se não estiver, subimos um efêmero (run --rm).
DC=""; EXEC=(); MODE=""
detect_runtime() {
  if docker compose version >/dev/null 2>&1; then DC="docker compose"
  elif command -v docker-compose >/dev/null 2>&1; then DC="docker-compose"
  fi
  if [ -n "$DC" ] && [ -f "$ROOT/docker-compose.yml" ]; then
    local svc=""
    for s in worker api; do
      if $DC ps --status running "$s" 2>/dev/null | grep -q "$s"; then svc="$s"; break; fi
      if $DC ps "$s" 2>/dev/null | grep -qi "up"; then svc="$s"; break; fi
    done
    if [ -n "$svc" ]; then
      EXEC=($DC exec -T "$svc"); MODE="container '$svc' (em execução)"; return 0
    fi
    # nenhum de pé: efêmero no worker
    EXEC=($DC run --rm -T worker); MODE="container efêmero (worker)"; return 0
  fi
  # sem docker: tenta binários no próprio host
  EXEC=(); MODE="host (binários locais)"; return 0
}

# roda um comando "dentro" do runtime escolhido, com timeout
run_in() { # timeout_segundos  cmd...
  local to="$1"; shift
  if [ ${#EXEC[@]} -eq 0 ]; then
    timeout "$to" "$@"
  else
    timeout "$to" "${EXEC[@]}" "$@"
  fi
}

# --------------------------------------------------------- UI: spinner + barra ---
TOTAL=0; DONE=0; FAILED=0; WARNED=0
spin_and_wait() { # pid  mensagem
  local pid="$1" msg="$2"; local frames='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'; local i=0
  while kill -0 "$pid" 2>/dev/null; do
    i=$(( (i+1) % ${#frames} ))
    printf "\r  ${CYAN}%s${NC} %s" "${frames:i:1}" "$msg"
    sleep 0.12
  done
}
progress_bar() {
  local w=34 d=0
  [ "$TOTAL" -gt 0 ] && d=$(( DONE * w / TOTAL ))
  local fill empty
  fill=$(printf '%*s' "$d" '' | tr ' ' '█')
  empty=$(printf '%*s' "$((w-d))" '' | tr ' ' '░')
  local pct=0; [ "$TOTAL" -gt 0 ] && pct=$(( DONE * 100 / TOTAL ))
  printf "\r  ${BOLD}Progresso${NC} [%s%s] %3d%%  (%d/%d)   \n" "$fill" "$empty" "$pct" "$DONE" "$TOTAL"
}

# executa 1 teste: rótulo, "essencial|opcional", timeout, extrator, cmd...
#   extrator = função que recebe o arquivo de saída e imprime 1 linha-resumo
check() {
  local label="$1" kind="$2" to="$3" extractor="$4"; shift 4
  local out; out="$(mktemp)"
  ( run_in "$to" "$@" >"$out" 2>&1 ) & local pid=$!
  spin_and_wait "$pid" "${BOLD}${label}${NC} ${GREY}(rodando…)${NC}"
  wait "$pid"; local rc=$?
  DONE=$((DONE+1))
  local summary; summary="$("$extractor" "$out" "$rc")"
  if [ "$rc" -eq 0 ]; then
    printf "\r  %s ${BOLD}%s${NC} ${GREY}— %s${NC}%*s\n" "$CK" "$label" "$summary" 10 ""
  else
    if [ "$kind" = "essencial" ]; then
      FAILED=$((FAILED+1))
      printf "\r  %s ${BOLD}%s${NC} ${RED}— FALHA: %s${NC}%*s\n" "$CX" "$label" "$summary" 6 ""
    else
      WARNED=$((WARNED+1))
      printf "\r  %s ${BOLD}%s${NC} ${YEL}— indisponível: %s${NC}%*s\n" "$CW" "$label" "$summary" 4 ""
    fi
  fi
  rm -f "$out"
}

# ------------------------------------------------------------------ extratores ---
ex_nmap_ports() { local f="$1"; local n; n=$(grep -cE '^[0-9]+/tcp' "$f" 2>/dev/null); echo "${n:-0} porta(s) aberta(s) detectada(s)"; }
ex_nmap_ver()   { local f="$1"; if grep -qiE 'VERSION|/tcp.*open' "$f"; then echo "serviço/versão respondeu"; else echo "sem resposta de versão no alvo"; fi; }
ex_lines()      { local f="$1"; local n; n=$(grep -cvE '^\s*$' "$f" 2>/dev/null); echo "${n:-0} resultado(s)"; }
ex_version()    { local f="$1"; head -n1 "$f" | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-48; }
ex_searchspl()  { local f="$1"; local n; n=$(grep -cE '\|' "$f" 2>/dev/null); echo "base respondeu (${n:-0} linha(s))"; }
ex_shot()       { local f="$1" rc="$2"; if [ "$rc" -eq 0 ]; then echo "imagem gerada"; else echo "não gerou a imagem"; fi; }
ex_pyimp()      { local f="$1" rc="$2"; if [ "$rc" -eq 0 ]; then echo "biblioteca disponível"; else echo "biblioteca ausente"; fi; }
ex_nuclei()     { local f="$1" rc="$2"; local n; n=$(grep -cE '\[' "$f" 2>/dev/null); if [ "$rc" -eq 0 ]; then echo "motor executou (${n:-0} evento(s))"; else echo "motor não concluiu"; fi; }

# ========================================================================= main ===
banner
detect_runtime
echo "  ${BOLD}Ambiente:${NC} ${MODE}"
if [ "$MODE" = "host (binários locais)" ]; then
  echo "  ${YEL}Aviso:${NC} Docker não detectado — testando binários do host (podem não existir)."
fi
echo

# ---- alvo ----
if [ -z "$TARGET_IP" ]; then
  if [ "$ASSUME_SUGGEST" -eq 1 ] || [ ! -t 0 ]; then TARGET_IP="$SUG_IP";
  else read -rp "  IP/host para teste [${SUG_IP}]: " TARGET_IP; fi
  TARGET_IP="${TARGET_IP:-$SUG_IP}"
fi
if [ -z "$TARGET_DOM" ]; then
  if [ "$ASSUME_SUGGEST" -eq 1 ] || [ ! -t 0 ]; then TARGET_DOM="$SUG_DOM";
  else read -rp "  Domínio para enumeração [${SUG_DOM}]: " TARGET_DOM; fi
  TARGET_DOM="${TARGET_DOM:-$SUG_DOM}"
fi
echo
echo "  ${BOLD}Alvo de varredura:${NC} ${CYAN}${TARGET_IP}${NC}    ${BOLD}Domínio:${NC} ${CYAN}${TARGET_DOM}${NC}"
echo "  ${GREY}Só prossiga se você tem autorização para testar estes alvos.${NC}"
if [ -t 0 ] && [ "$ASSUME_SUGGEST" -eq 0 ]; then
  read -rp "  Confirmar e iniciar? [S/n]: " ok
  case "${ok:-S}" in [Nn]*) echo "  Cancelado."; exit 0;; esac
fi
echo
echo "  ${BOLD}${CYAN}── Motores externos ─────────────────────────────────────${NC}"

TOTAL=9
check "Descoberta de portas"            essencial 120 ex_nmap_ports \
      nmap -Pn -sT --open -T4 --max-retries 1 --host-timeout 90s --top-ports 100 "$TARGET_IP"
check "Serviço/versão + CVE por versão" essencial 150 ex_nmap_ver \
      nmap -Pn -sT -sV --version-intensity 2 --host-timeout 120s --top-ports 25 "$TARGET_IP"
check "Enumeração de subdomínios"       essencial  90 ex_lines \
      subfinder -d "$TARGET_DOM" -silent -timeout 20
check "Enumeração (2ª fonte, passiva)"  opcional   90 ex_lines \
      amass enum -passive -d "$TARGET_DOM" -timeout 1
check "Verificação por templates"       essencial 120 ex_nuclei \
      nuclei -u "http://$TARGET_DOM" -silent -nc -duc -timeout 5 -rl 10 -tags tech
check "Exploits públicos por CVE"       opcional   40 ex_searchspl \
      searchsploit --colour nginx
check "Captura de tela"                 opcional   90 ex_shot \
      chromium --headless=new --no-sandbox --disable-gpu --timeout=20000 \
      --screenshot=/tmp/_mnt_shot.png "http://$TARGET_DOM"
check "Suporte a SSH (credenciais)"     opcional   30 ex_pyimp \
      python -c "import asyncssh"
check "Automação de navegador"          opcional   30 ex_pyimp \
      python -c "import playwright"

progress_bar

# ---------------------------------------------- motores internos (Python) ------
echo
echo "  ${BOLD}${CYAN}── Motores internos (teste funcional em alvo local) ─────${NC}"
echo "  ${GREY}Cada motor roda contra um alvo controlado em loopback.${NC}"
echo

PYCODE='
import sys, asyncio, json
sys.path.insert(0, "/app"); sys.path.insert(0, ".")
try:
    from app.diagnostics_func import functional_diagnostics
    r = asyncio.run(functional_diagnostics())
    for t in r["tools"]:
        print("RESULT|%s|%s|%s" % (t.get("status","?"), t.get("label","?"), (t.get("detail","") or "").replace("\n"," ")[:70]))
    s = r.get("summary", {})
    print("SUMMARY|%s|%s" % (s.get("operacionais",0), s.get("total",0)))
except Exception as e:
    print("FATAL|%s: %s" % (type(e).__name__, e))
'
INT_OUT="$(mktemp)"
( run_in 240 python - <<PY >"$INT_OUT" 2>&1
$PYCODE
PY
) & pid=$!
spin_and_wait "$pid" "${BOLD}Rodando motores internos${NC} ${GREY}(web, API, credenciais, exploração, conteúdo…)${NC}"
wait "$pid" || true
printf "\r%*s\r" 80 ""

if grep -q '^FATAL' "$INT_OUT"; then
  echo "  $CX ${BOLD}Motores internos${NC} ${RED}— não foi possível executar${NC}"
  echo "     ${GREY}$(grep '^FATAL' "$INT_OUT" | head -n1 | cut -d'|' -f2-)${NC}"
  FAILED=$((FAILED+1))
else
  while IFS='|' read -r tag st label detail; do
    [ "$tag" = "RESULT" ] || continue
    case "$st" in
      operacional) echo "  $CK ${BOLD}${label}${NC} ${GREY}— ${detail}${NC}";;
      indisponível) echo "  $CW ${BOLD}${label}${NC} ${YEL}— indisponível: ${detail}${NC}"; WARNED=$((WARNED+1));;
      *) echo "  $CX ${BOLD}${label}${NC} ${RED}— com problema: ${detail}${NC}"; FAILED=$((FAILED+1));;
    esac
  done < "$INT_OUT"
fi
rm -f "$INT_OUT"

# --------------------------------------------------------------------- resumo ---
echo
echo "  ${BOLD}${CYAN}─────────────────────────────────────────────────────────${NC}"
if [ "$FAILED" -eq 0 ] && [ "$WARNED" -eq 0 ]; then
  echo "  ${GREEN}${BOLD}Tudo operacional.${NC} Todos os motores responderam como esperado."
elif [ "$FAILED" -eq 0 ]; then
  echo "  ${YEL}${BOLD}Operacional com ressalvas.${NC} ${WARNED} motor(es) opcional(is) indisponível(is)."
  echo "  ${GREY}Itens opcionais não impedem o scan — conferir se eram esperados.${NC}"
else
  echo "  ${RED}${BOLD}Atenção:${NC} ${FAILED} motor(es) essencial(is) com problema, ${WARNED} opcional(is) indisponível(is)."
  echo "  ${GREY}Correção típica na VM:${NC} ${BOLD}docker compose build --no-cache && docker compose up -d${NC}"
fi
echo
[ "$FAILED" -eq 0 ] && exit 0 || exit 1
