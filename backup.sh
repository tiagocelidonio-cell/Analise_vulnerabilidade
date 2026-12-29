#!/usr/bin/env bash
# =====================================================================
#  EXPOZ — Backup completo do sistema
# =====================================================================
#
#  O QUE ESTE SCRIPT SALVA
#  -----------------------
#  Gera UM arquivo .tar.gz (em ./backups/) contendo:
#
#    1) db.dump     -> cópia COMPLETA do banco PostgreSQL (formato custom -Fc:
#                      comprimido e seletivo). Contém TODOS os dados do sistema:
#                      usuários, integrações/chaves, engajamentos (clientes),
#                      scans, achados, evidências, base de CVE, config, auditoria.
#    2) env.backup  -> cópia do arquivo .env (segredos: senha do banco, JWT,
#                      chaves de API). Por isso o backup é SENSÍVEL — guarde num
#                      lugar seguro.
#    3) manifest.txt-> data/hora, commit do git, versão e contagem de linhas por
#                      tabela (para você conferir o que tem dentro).
#
#  O que NÃO precisa de backup: Redis (só fila, é reconstruído) e os containers
#  (são recriados pelo docker compose). As evidências ficam DENTRO do banco,
#  então já entram no db.dump.
#
#  COMO USAR
#  ---------
#    sudo bash backup.sh                 # cria um backup novo em ./backups/
#    sudo bash backup.sh --manter 7      # cria e mantém só os 7 backups mais novos
#    sudo bash backup.sh --saida /mnt/x  # grava a cópia também noutra pasta/disco
#
#  AGENDAR (todo dia às 2h, exemplo) — no crontab da VM (crontab -e):
#    0 2 * * *  cd /caminho/analise_vulnerabilidade && sudo bash backup.sh --manter 14 >> backups/backup.log 2>&1
#
#  RESTAURAR: use o restore.sh (restauração total ou parcial por grupo).
# =====================================================================
set -euo pipefail
cd "$(dirname "$0")"

say(){ printf '\n\033[1;32m==>\033[0m %s\n' "$*"; }
warn(){ printf '\033[1;33m  ! %s\033[0m\n' "$*"; }
die(){ printf '\033[1;31mERRO: %s\033[0m\n' "$*" >&2; exit 1; }

# --- opções ---
KEEP=0; EXTRA_OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --manter) KEEP="${2:-0}"; shift 2;;
    --saida)  EXTRA_OUT="${2:-}"; shift 2;;
    *) die "opção desconhecida: $1";;
  esac
done

# --- pré-checagens ---
command -v docker >/dev/null 2>&1 || die "Docker não encontrado."
docker compose version >/dev/null 2>&1 || die "'docker compose' não encontrado."
[ -f .env ] || die "arquivo .env não encontrado — rode dentro da pasta do projeto."

PGUSER="$(grep -E '^POSTGRES_USER=' .env | cut -d= -f2-)"; PGUSER="${PGUSER:-vulnscope}"
PGDB="$(grep -E '^POSTGRES_DB=' .env | cut -d= -f2-)"; PGDB="${PGDB:-vulnscope}"

# O banco precisa estar no ar para o dump.
if ! docker compose ps db 2>/dev/null | grep -qiE "up|running|healthy"; then
  die "o container do banco (db) não está rodando. Suba o sistema antes: sudo bash deploy.sh"
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p backups

say "Gerando cópia do banco (pode levar um tempo se houver muitas evidências)..."
docker compose exec -T db pg_dump -U "$PGUSER" -Fc "$PGDB" > "$WORK/db.dump" \
  || die "falha ao gerar o dump do banco."

say "Copiando configuração (.env)..."
cp .env "$WORK/env.backup"
chmod 600 "$WORK/env.backup"

say "Escrevendo manifesto..."
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo 'desconhecido')"
{
  echo "EXPOZ — manifesto de backup"
  echo "Data/hora : $(date '+%Y-%m-%d %H:%M:%S %z')"
  echo "Commit git: ${GIT_COMMIT}"
  echo "Banco     : ${PGDB} (usuário ${PGUSER})"
  echo "Conteúdo  : db.dump (banco completo) + env.backup (.env) + este manifesto"
  echo
  echo "Linhas por tabela no momento do backup:"
  docker compose exec -T db psql -U "$PGUSER" -d "$PGDB" -At -F' | ' -c "
    SELECT relname, n_live_tup
    FROM pg_stat_user_tables
    ORDER BY relname;" 2>/dev/null | sed 's/^/  /' || echo "  (não foi possível contar)"
} > "$WORK/manifest.txt"

OUT="backups/expoz-backup-${STAMP}.tar.gz"
tar -czf "$OUT" -C "$WORK" db.dump env.backup manifest.txt
chmod 600 "$OUT"

# cópia extra para outro disco/pasta, se pedido
if [ -n "$EXTRA_OUT" ]; then
  mkdir -p "$EXTRA_OUT" && cp "$OUT" "$EXTRA_OUT/" && echo "    Cópia extra em: ${EXTRA_OUT}/$(basename "$OUT")"
fi

# retenção: manter só os N mais novos
if [ "$KEEP" -gt 0 ]; then
  say "Retenção: mantendo os ${KEEP} backups mais novos..."
  ls -1t backups/expoz-backup-*.tar.gz 2>/dev/null | tail -n +"$((KEEP+1))" | while read -r old; do
    rm -f "$old" && echo "    removido: $old"
  done
fi

SIZE="$(du -h "$OUT" | cut -f1)"
echo
echo "=========================================================="
echo "  ✅ Backup criado: ${OUT}  (${SIZE})"
echo "  Guarde este arquivo em local seguro — ele contém segredos (.env)."
echo "  Para restaurar:  sudo bash restore.sh ${OUT}"
echo "=========================================================="
