#!/usr/bin/env bash
# =============================================================================
#  EXPOZ — Teste dos motores (uso do OPERADOR, na VM)
# -----------------------------------------------------------------------------
#  Roda na VM e testa CADA motor que a plataforma usa, executando os MESMOS
#  binários/scripts (dentro do container do backend) contra um alvo de teste.
#  Mostra progresso ao vivo (spinner + barra) e marca cada motor como OK/FALHA.
#
#  NÃO é tela de cliente — aqui o operador PRECISA ver o nome real da ferramenta
#  para saber o que corrigir. Não é servido no painel.
#
#  Uso:   bash scripts/teste.sh
#         bash scripts/teste.sh --ip 1.2.3.4 --dom exemplo.com --sim-perguntas
#         bash scripts/teste.sh -v        # modo LOG: mostra a saída ao vivo
#
#  Sempre mostra o COMANDO exato de cada motor. Com -v (--log), transmite a
#  saída crua da ferramenta ao vivo, linha a linha — para troubleshooting.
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
TARGET_IP=""; TARGET_DOM=""; ASSUME_SUGGEST=0; VERBOSE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ip) TARGET_IP="${2:-}"; shift 2;;
    --dom) TARGET_DOM="${2:-}"; shift 2;;
    --sim-perguntas) ASSUME_SUGGEST=1; shift;;
    -v|--log|--verbose) VERBOSE=1; shift;;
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
  echo "${BOLD}${CYAN}  │   EXPOZ · Teste dos motores                              │${NC}"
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
STEP=0  # passos concluídos — alimenta a barra que avança AO VIVO

# barra preenchida conforme os passos concluem (desenhada na linha do spinner)
bar() {
  local w=22 d=0
  [ "$TOTAL" -gt 0 ] && d=$(( STEP * w / TOTAL ))
  local f e
  f=$(printf '%*s' "$d" '' | tr ' ' '█')
  e=$(printf '%*s' "$((w-d))" '' | tr ' ' '░')
  printf "[%s%s]" "$f" "$e"
}

# saída: linha de resultado + linhas de evidência (o que o motor ACHOU)
emit() { # ok|warn|fail  rótulo  resumo
  case "$1" in
    ok)   printf "  %s ${BOLD}%s${NC} ${GREY}— %s${NC}\n" "$CK" "$2" "$3";;
    warn) WARNED=$((WARNED+1)); printf "  %s ${BOLD}%s${NC} ${YEL}— %s${NC}\n" "$CW" "$2" "$3";;
    fail) FAILED=$((FAILED+1)); printf "  %s ${BOLD}%s${NC} ${RED}— %s${NC}\n" "$CX" "$2" "$3";;
  esac
}
evid()    { printf "      ${GREY}%s${NC}\n" "$1"; }
tailerr() { grep -vE '^[[:space:]]*$' "$1" | sed 's/\x1b\[[0-9;]*m//g' | tail -n 3 \
            | while IFS= read -r l; do evid "motivo: ${l:0:88}"; done; }

# diagnóstico: responde "é o ALVO, a FERRAMENTA/comando, ou o TEMPO?"
# rc=124 é timeout do wrapper; erro fatal/instalação é ferramenta; rc=0 sem
# resultado é o alvo (ou faltam fontes/chaves).
diag() { # rc  arquivo_saída
  local rc="$1" f="$2"
  if [ "$rc" -eq 124 ]; then
    evid "diagnóstico: TEMPO — a ferramenta iniciou e foi cortada pelo limite. Não é o comando; o alvo pode estar lento (ou aumente o tempo)."
  elif grep -qiE 'no templates|not found|\[FTL\]|could not run|command not found|Traceback|ModuleNotFoundError|no such file' "$f"; then
    evid "diagnóstico: FERRAMENTA/AMBIENTE — não é o alvo; a ferramenta não rodou (instalação/configuração). Veja o 'motivo' acima."
  elif [ "$rc" -eq 0 ]; then
    evid "diagnóstico: ALVO — a ferramenta rodou OK; este alvo não retornou resultado (ou faltam fontes/chaves de API)."
  else
    evid "diagnóstico: verifique a saída (código ${rc}); rode com -v para ver tudo."
  fi
}

# hora atual (log passo a passo)
ts() { date +%H:%M:%S; }

# monta a linha do comando como roda DENTRO do container (copiável), colocando
# aspas só nos argumentos com espaço.
fmt_cmd() {
  local out="" a
  for a in "$@"; do
    case "$a" in
      *" "*|*"'"*) out+="'${a}' ";;
      *) out+="$a ";;
    esac
  done
  printf '%s' "${out% }"
}

# executa 1 passo. SEMPRE mostra o cabeçalho (hora + passo) e o COMANDO exato.
# Modo padrão: barra/spinner ao vivo + resultado + evidências.
# Modo log (-v): transmite a saída da ferramenta AO VIVO, linha a linha.
run_step() { # rótulo  timeout  avaliador  cmd...
  local label="$1" to="$2" ev="$3"; shift 3
  local idx=$((STEP+1)) t0=$SECONDS
  printf "\n  ${BOLD}▸ %d/%d${NC} %s ${DIM}[%s]${NC}\n" "$idx" "$TOTAL" "$label" "$(ts)"
  printf "    ${DIM}\$ %s${NC}\n" "$(fmt_cmd "$@")"
  local out; out="$(mktemp)" rc=0
  if [ "$VERBOSE" -eq 1 ]; then
    # log: saída crua ao vivo, indentada; rc vem do comando (não do sed).
    run_in "$to" "$@" 2>&1 | tee "$out" | sed "s/^/      ${GREY}│ ${NC}/"
    rc=${PIPESTATUS[0]}
  else
    ( run_in "$to" "$@" >"$out" 2>&1 ) & local pid=$!
    local frames='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏' i=0
    while kill -0 "$pid" 2>/dev/null; do
      i=$(( (i+1) % ${#frames} ))
      printf "\r    %s ${CYAN}%s${NC} executando… " "$(bar)" "${frames:i:1}"
      sleep 0.12
    done
    wait "$pid"; rc=$?
    printf "\r%*s\r" 70 ""          # limpa a linha transitória
  fi
  STEP=$((STEP+1))
  "$ev" "$label" "$out" "$rc"
  printf "    ${DIM}saída=%s · %ss${NC}\n" "$rc" "$((SECONDS-t0))"
  rm -f "$out"
}

# ------------------------------------------- avaliadores (mostram o que ACHOU) ---
ev_portas() { # nmap descoberta — lista as portas abertas
  local label="$1" f="$2" rc="$3"
  if [ "$rc" -ne 0 ] && ! grep -qE '/tcp' "$f"; then emit fail "$label" "não executou"; tailerr "$f"; return; fi
  local ports; ports=$(grep -E '^[0-9]+/tcp[[:space:]]+open' "$f")
  local n; n=$(printf '%s\n' "$ports" | grep -cE '/tcp')
  if [ "${n:-0}" -eq 0 ]; then emit ok "$label" "rodou; nenhuma porta aberta no alvo"; return; fi
  local lst; lst=$(printf '%s\n' "$ports" | grep -oE '^[0-9]+' | paste -sd, -)
  emit ok "$label" "$n porta(s) aberta(s): $lst"
  printf '%s\n' "$ports" | head -6 | while IFS= read -r l; do evid "$l"; done
}
ev_versao() { # nmap -sV — serviços/versões (base do CVE por versão)
  local label="$1" f="$2" rc="$3"
  local svc; svc=$(grep -E '^[0-9]+/tcp[[:space:]]+open' "$f")
  if [ -z "$svc" ]; then
    [ "$rc" -ne 0 ] && { emit fail "$label" "não executou"; tailerr "$f"; return; }
    emit ok "$label" "rodou; nenhum serviço identificado no alvo"; return
  fi
  local n; n=$(printf '%s\n' "$svc" | grep -cE '/tcp')
  emit ok "$label" "$n serviço(s) com versão detectada"
  printf '%s\n' "$svc" | head -6 | while IFS= read -r l; do evid "$l"; done
}
ev_subs() { # subfinder — lista subdomínios
  local label="$1" f="$2" rc="$3"
  local subs; subs=$(grep -E '^[A-Za-z0-9._-]+\.[A-Za-z]{2,}$' "$f" | sort -u)
  local n; n=$(printf '%s' "$subs" | grep -c .)
  if [ "$rc" -ne 0 ] && [ "${n:-0}" -eq 0 ]; then emit fail "$label" "não executou"; tailerr "$f"; diag "$rc" "$f"; return; fi
  emit ok "$label" "${n} subdomínio(s) encontrado(s)"
  if [ "${n:-0}" -gt 0 ]; then printf '%s\n' "$subs" | head -8 | while IFS= read -r l; do evid "$l"; done
  else evid "diagnóstico: ALVO — ferramenta OK; sem subdomínio passivo p/ este domínio (mais resultados com chaves de API nas fontes)."; fi
}
ev_amass() { # 2ª fonte (opcional)
  local label="$1" f="$2" rc="$3"
  local subs; subs=$(grep -E '^[A-Za-z0-9._-]+\.[A-Za-z]{2,}$' "$f" | sort -u)
  local n; n=$(printf '%s' "$subs" | grep -c .)
  # Achou subdomínios é prova de que FUNCIONA, mesmo se o tempo cortou no fim.
  if [ "${n:-0}" -gt 0 ]; then
    if [ "$rc" -eq 124 ]; then emit ok "$label" "ferramenta OK — ${n} subdomínio(s) antes do limite de tempo"
    else emit ok "$label" "${n} subdomínio(s) pela 2ª fonte"; fi
    printf '%s\n' "$subs" | head -5 | while IFS= read -r l; do evid "$l"; done
    [ "$rc" -eq 124 ] && evid "obs: fonte passiva é lenta; cortada pelo tempo, mas estava funcionando."
    return
  fi
  if [ "$rc" -eq 124 ]; then emit warn "$label" "tempo limite (opcional) — iniciou, sem resultado no tempo"; diag "$rc" "$f"; return; fi
  if [ "$rc" -ne 0 ]; then emit warn "$label" "não concluiu (opcional)"; tailerr "$f"; diag "$rc" "$f"; return; fi
  emit ok "$label" "0 subdomínio pela 2ª fonte (alvo)"
}
ev_nuclei() { # mostra os achados OU o erro real do motor
  local label="$1" f="$2" rc="$3"
  # Um ACHADO é "[id] [proto] [sev] url" (>=2 grupos entre colchetes). As linhas
  # de LOG do nuclei são "[FTL]/[ERR]/[WRN]/[INF]/[DBG] texto" (sem 2º colchete).
  # Assim um achado de CVE ([CVE-2021-...]) conta; um erro fatal não.
  local find_re='^\[[^][]+\][[:space:]]+\['
  local log_re='^\[(FTL|ERR|WRN|INF|DBG|VER)\]'
  local hits; hits=$(grep -E "$find_re" "$f" | grep -vcE "$log_re")
  if [ "${hits:-0}" -gt 0 ]; then
    emit ok "$label" "${hits} achado(s) por template"
    grep -E "$find_re" "$f" | grep -vE "$log_re" | sed 's/\x1b\[[0-9;]*m//g' | head -6 \
      | while IFS= read -r l; do evid "${l:0:88}"; done
    return
  fi
  # Sem achados: foi erro fatal (ex.: templates ausentes) ou alvo sem match?
  if grep -qiE 'no templates|could not run|\[FTL\]|\[ERR\]' "$f" || [ "$rc" -ne 0 ]; then
    emit fail "$label" "o motor NÃO rodou (sem templates?) — motivo abaixo"; tailerr "$f"; diag "$rc" "$f"; return
  fi
  emit ok "$label" "motor OK; 0 achado no alvo de teste"
  evid "diagnóstico: ALVO — motor funcionando; este alvo não casou nenhum template."
}
ev_searchsploit() { # AUTOTESTE da base local de exploits (não é sobre o alvo!)
  local label="$1" f="$2" rc="$3"
  if [ "$rc" -ne 0 ] && ! grep -qE '\|' "$f"; then emit warn "$label" "base não respondeu (opcional)"; tailerr "$f"; return; fi
  local rows; rows=$(sed 's/\x1b\[[0-9;]*m//g' "$f" | grep -E '\|' | grep -viE 'Exploit Title|Shellcode|^[[:space:]]*-+')
  local n; n=$(printf '%s' "$rows" | grep -c .)
  emit ok "$label" "base LOCAL respondeu (${n} itens para o termo fixo 'nginx')"
  evid "autoteste: consulta FIXA 'nginx' só para provar que a base responde — NÃO é uma busca sobre ${TARGET_DOM}."
  [ "${n:-0}" -gt 0 ] && printf '%s\n' "$rows" | head -2 | sed 's/[[:space:]]*|[[:space:]]*/  |  /' | cut -c1-80 \
    | while IFS= read -r l; do evid "$l"; done
}
ev_shot() { # valida o PNG real (bytes) e mostra o erro se falhar
  local label="$1" f="$2" rc="$3"
  local bytes; bytes=$(grep -oE 'BYTES:[0-9]+' "$f" | head -1 | cut -d: -f2)
  if [ "${bytes:-0}" -gt 100 ]; then
    emit ok "$label" "imagem gerada (${bytes} bytes)"
    evid "ABRA para conferir: backend/.teste_screenshot.png (na raiz do projeto)"
    return
  fi
  emit warn "$label" "não gerou a imagem (opcional) — motivo abaixo"
  sed -n '/^ERR:/,$p' "$f" | grep -vE '^ERR:[[:space:]]*$|^[[:space:]]*$' | sed 's/\x1b\[[0-9;]*m//g' \
    | tail -3 | while IFS= read -r l; do evid "motivo: ${l:0:88}"; done
  evid "diagnóstico: FERRAMENTA/ALVO — o navegador rodou mas não salvou o PNG (URL inacessível, ou flag do Chromium)."
}
ev_pyimp() { # import de lib Python (opcional)
  local label="$1" f="$2" rc="$3"
  if [ "$rc" -eq 0 ]; then emit ok "$label" "biblioteca disponível"
  else
    emit warn "$label" "biblioteca opcional ausente"
    evid "diagnóstico: FERRAMENTA — não requerida; a captura de tela usa o navegador direto. Não afeta o scan."
  fi
}

# ========================================================================= main ===
banner
detect_runtime
echo "  ${BOLD}Ambiente:${NC} ${MODE}"
if [ "$VERBOSE" -eq 1 ]; then
  echo "  ${GREY}Modo log: saída ao vivo de cada comando.${NC}"
else
  echo "  ${GREY}Dica: rode com ${BOLD}-v${NC}${GREY} para ver a saída ao vivo (modo log/troubleshooting).${NC}"
fi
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

TOTAL=9; STEP=0
run_step "Descoberta de portas"          120 ev_portas \
  nmap -Pn -sT --open -T4 --max-retries 1 --host-timeout 90s --top-ports 100 "$TARGET_IP"
run_step "Serviço e versão"              180 ev_versao \
  nmap -Pn -sT -sV --version-intensity 2 --host-timeout 150s --top-ports 25 "$TARGET_IP"
run_step "Enumeração de subdomínios"      90 ev_subs \
  subfinder -d "$TARGET_DOM" -silent -timeout 20
run_step "Enumeração (2ª fonte, passiva)" 150 ev_amass \
  amass enum -passive -d "$TARGET_DOM" -timeout 1
run_step "Verificação por templates"     150 ev_nuclei \
  nuclei -u "http://$TARGET_DOM" -silent -nc -duc -timeout 5 -rl 10 -tags tech
run_step "Base de exploits (autoteste)"   40 ev_searchsploit \
  searchsploit nginx
run_step "Captura de tela"                90 ev_shot \
  sh -lc "chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --hide-scrollbars --screenshot=/app/.teste_screenshot.png 'http://$TARGET_DOM' 2>/tmp/_mnt_err; echo BYTES:\$(wc -c </app/.teste_screenshot.png 2>/dev/null || echo 0); echo ERR:; tail -4 /tmp/_mnt_err 2>/dev/null"
run_step "Suporte a SSH (credenciais)"    30 ev_pyimp \
  python -c "import asyncssh"
run_step "Automação de navegador"         30 ev_pyimp \
  python -c "import playwright"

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
