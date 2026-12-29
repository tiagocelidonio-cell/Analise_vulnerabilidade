#!/usr/bin/env bash
# =====================================================================
#  EXPOZ — Restauração de backup (TOTAL ou PARCIAL por grupo)
# =====================================================================
#
#  O QUE ESTE SCRIPT FAZ
#  ---------------------
#  Lê um arquivo de backup gerado pelo backup.sh e restaura os dados no banco.
#  Você escolhe:
#
#    • TOTAL   -> apaga e recria o banco inteiro exatamente como no backup.
#    • PARCIAL -> restaura só os GRUPOS que você escolher. Cada grupo é um
#                 conjunto de tabelas independente:
#
#        usuarios      -> contas de acesso (login/senha/perfil)
#        integracoes   -> chaves de API e integrações (NVD, Claude, CSE, HIBP, custom)
#        config        -> configuração da plataforma (logo do relatório, agenda de CVE)
#        cve           -> base local de CVE / remediação
#        credenciais   -> listas de credenciais/wordlists
#        engajamentos  -> clientes + scans + achados + evidências + snapshots + valores
#        auditoria     -> trilha de auditoria (audit log)
#
#     Ex.: restaurar SÓ "usuarios" e "integracoes" não toca em nada do resto.
#
#  COMO USAR
#  ---------
#    sudo bash restore.sh                         # modo guiado (pergunta tudo)
#    sudo bash restore.sh backups/expoz-...tar.gz # guiado, já com o arquivo
#    sudo bash restore.sh ARQ --tudo              # restauração TOTAL, sem menu
#    sudo bash restore.sh ARQ --grupos usuarios,integracoes   # parcial direto
#    sudo bash restore.sh ARQ --tudo --sim        # sem pedir confirmação (scripts)
#
#  IMPORTANTE
#  ----------
#  • Restaurar SOBRESCREVE os dados atuais dos grupos escolhidos. É irreversível.
#  • Ao final o script reinicia a API e o worker; o boot reaplica as migrações,
#    então um backup de versão anterior é ajustado ao schema atual.
#  • O .env (segredos) NÃO é sobrescrito por padrão. Para recuperação total num
#    sistema novo, veja BACKUP.md ("Recuperação de desastre").
# =====================================================================
set -euo pipefail
cd "$(dirname "$0")"

say(){ printf '\n\033[1;32m==>\033[0m %s\n' "$*"; }
warn(){ printf '\033[1;33m  ! %s\033[0m\n' "$*"; }
die(){ printf '\033[1;31mERRO: %s\033[0m\n' "$*" >&2; exit 1; }

# Mapeia grupo -> tabelas (pais antes dos filhos no bloco de engajamentos).
group_tables(){
  case "$1" in
    usuarios)     echo "users";;
    integracoes)  echo "api_credentials custom_integrations";;
    config)       echo "platform_config cve_schedule_config";;
    cve)          echo "cve_remediation cve_import_status";;
    credenciais)  echo "credential_lists";;
    engajamentos) echo "engagements scan_jobs findings evidences exposure_snapshots asset_values engagement_documents";;
    auditoria)    echo "audit_log";;
    *) return 1;;
  esac
}
ALL_GROUPS="usuarios integracoes config cve credenciais engajamentos auditoria"

# --- argumentos ---
ARQ=""; MODE=""; GROUPS=""; ASSUME=0; RESTORE_ENV=0
while [ $# -gt 0 ]; do
  case "$1" in
    --tudo)    MODE="tudo"; shift;;
    --grupos)  MODE="parcial"; GROUPS="$(echo "${2:-}" | tr ',' ' ')"; shift 2;;
    --com-env) RESTORE_ENV=1; shift;;
    --sim|-y)  ASSUME=1; shift;;
    -*)        die "opção desconhecida: $1";;
    *)         ARQ="$1"; shift;;
  esac
done

# --- pré-checagens ---
command -v docker >/dev/null 2>&1 || die "Docker não encontrado."
docker compose version >/dev/null 2>&1 || die "'docker compose' não encontrado."
[ -f .env ] || die "arquivo .env não encontrado — rode dentro da pasta do projeto."
PGUSER="$(grep -E '^POSTGRES_USER=' .env | cut -d= -f2-)"; PGUSER="${PGUSER:-vulnscope}"
PGDB="$(grep -E '^POSTGRES_DB=' .env | cut -d= -f2-)"; PGDB="${PGDB:-vulnscope}"
docker compose ps db 2>/dev/null | grep -qiE "up|running|healthy" \
  || die "o banco (db) não está rodando. Suba o sistema antes: sudo bash deploy.sh"

# --- escolher o arquivo de backup ---
if [ -z "$ARQ" ]; then
  mapfile -t LIST < <(ls -1t backups/expoz-backup-*.tar.gz 2>/dev/null || true)
  [ "${#LIST[@]}" -gt 0 ] || die "nenhum backup encontrado em ./backups/. Gere um com: sudo bash backup.sh"
  echo "Backups disponíveis (mais novo primeiro):"
  i=1; for f in "${LIST[@]}"; do printf "  %d) %s  (%s)\n" "$i" "$f" "$(du -h "$f" | cut -f1)"; i=$((i+1)); done
  printf "Escolha o número [1]: "; read -r N || true; N="${N:-1}"
  ARQ="${LIST[$((N-1))]:-}"; [ -n "$ARQ" ] || die "escolha inválida."
fi
[ -f "$ARQ" ] || die "arquivo não encontrado: $ARQ"

# --- extrair ---
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
tar -xzf "$ARQ" -C "$WORK" || die "não consegui ler o arquivo (corrompido?)."
[ -f "$WORK/db.dump" ] || die "o backup não contém db.dump."

say "Conteúdo do backup:"
sed 's/^/    /' "$WORK/manifest.txt" 2>/dev/null || echo "    (sem manifesto)"

# --- escolher modo (se não veio por argumento) ---
if [ -z "$MODE" ]; then
  echo
  echo "O que você quer restaurar?"
  echo "  1) TUDO (banco inteiro — sobrescreve todos os dados atuais)"
  echo "  2) PARCIAL (escolher grupos)"
  printf "Escolha [1-2]: "; read -r OPT || true
  case "${OPT:-}" in 2) MODE="parcial";; *) MODE="tudo";; esac
fi

if [ "$MODE" = "parcial" ] && [ -z "$GROUPS" ]; then
  echo
  echo "Grupos disponíveis:"
  echo "   usuarios · integracoes · config · cve · credenciais · engajamentos · auditoria"
  printf "Digite os grupos separados por espaço: "; read -r GROUPS || true
fi

# valida grupos
if [ "$MODE" = "parcial" ]; then
  [ -n "$GROUPS" ] || die "nenhum grupo informado."
  for g in $GROUPS; do group_tables "$g" >/dev/null || die "grupo inválido: $g"; done
fi

# --- confirmação ---
echo
if [ "$MODE" = "tudo" ]; then
  warn "Isto vai APAGAR o banco atual e substituir TUDO pelo backup."
else
  warn "Isto vai SOBRESCREVER os dados destes grupos: ${GROUPS}"
fi
if [ "$ASSUME" -ne 1 ]; then
  printf "Digite 'restaurar' para confirmar: "; read -r C || true
  [ "${C:-}" = "restaurar" ] || die "cancelado."
fi

run_sql(){ docker compose exec -T db psql -v ON_ERROR_STOP=1 -U "$PGUSER" -d "$PGDB" -c "$1"; }

# Copia o dump para dentro do container do banco (pg_restore lê de um caminho, não de stdin).
INDUMP="/tmp/expoz-restore.dump"
say "Preparando o arquivo para restauração..."
docker compose cp "$WORK/db.dump" "db:${INDUMP}" || die "não consegui copiar o dump para o container do banco."
cleanup_indump(){ docker compose exec -T db rm -f "$INDUMP" >/dev/null 2>&1 || true; }
trap 'cleanup_indump; rm -rf "$WORK"' EXIT

if [ "$MODE" = "tudo" ]; then
  say "Restaurando o banco inteiro..."
  # --clean --if-exists: apaga os objetos antes de recriar; --no-owner: ignora dono.
  docker compose exec -T db pg_restore --clean --if-exists --no-owner -U "$PGUSER" -d "$PGDB" "$INDUMP" \
    || warn "pg_restore terminou com avisos (normal quando o banco estava vazio)."
else
  for g in $GROUPS; do
    TABLES="$(group_tables "$g")"
    say "Grupo '${g}': limpando e recarregando (${TABLES})..."
    # Limpa as tabelas do grupo (CASCADE resolve as dependências internas).
    TLIST="$(echo "$TABLES" | tr ' ' ',')"
    run_sql "TRUNCATE ${TLIST} RESTART IDENTITY CASCADE;" || die "falha ao limpar o grupo ${g}."
    # Recarrega só essas tabelas do dump, com as checagens de FK desativadas.
    TARGS=""; for t in $TABLES; do TARGS="$TARGS -t $t"; done
    # shellcheck disable=SC2086
    docker compose exec -T db pg_restore --data-only --disable-triggers --no-owner $TARGS \
      -U "$PGUSER" -d "$PGDB" "$INDUMP" || die "falha ao restaurar o grupo ${g}."
  done
fi

# --- .env (opcional) ---
if [ "$RESTORE_ENV" -ne 1 ] && [ "$ASSUME" -ne 1 ] && [ -f "$WORK/env.backup" ]; then
  echo
  echo "O backup inclui o .env (segredos: senha do banco, JWT, chaves)."
  warn "Sobrescrever o .env num sistema JÁ instalado pode quebrar o acesso ao banco"
  warn "se a senha do Postgres for diferente. Só faça isso em instalação NOVA."
  printf "Restaurar o .env mesmo assim? [s/N]: "; read -r E || true
  case "${E:-}" in s|S|sim|SIM) RESTORE_ENV=1;; esac
fi
if [ "$RESTORE_ENV" -eq 1 ] && [ -f "$WORK/env.backup" ]; then
  cp .env ".env.antes-restore.$(date +%s)" 2>/dev/null || true
  cp "$WORK/env.backup" .env && chmod 600 .env
  echo "    .env restaurado (o anterior foi salvo como .env.antes-restore.*)."
fi

# --- reinicia API e worker (reaplica migrações no boot) ---
say "Reiniciando API e worker..."
docker compose up -d --build api worker >/dev/null 2>&1 || docker compose restart api worker >/dev/null 2>&1 || true

echo
echo "=========================================================="
echo "  ✅ Restauração concluída."
echo "  Aguarde ~30s e confira o painel. Se algo não aparecer,"
echo "  rode:  docker compose restart api worker"
echo "=========================================================="
