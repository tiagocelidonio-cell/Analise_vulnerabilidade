#!/usr/bin/env bash
# =====================================================================
#  EXPOZ — Deploy TUDO-EM-UM (Ubuntu/Debian)
#
#  Um comando só. Instala pré-requisitos (Docker/Compose/Git), configura,
#  constrói as ferramentas e o banco dentro do Docker, sobe o sistema e,
#  nas próximas vezes, ATUALIZA tudo (git pull + rebuild).
#
#  Uso:
#     sudo bash deploy.sh                 # instala/atualiza e sobe
#     sudo bash deploy.sh --reconfigurar  # refaz as perguntas (modo/senha/IA)
#
#  Perguntas (só na 1a vez): modo de deploy, e-mail/senha do admin, chave de IA.
# =====================================================================
set -euo pipefail
cd "$(dirname "$0")"

RECONF=0
[ "${1:-}" = "--reconfigurar" ] && RECONF=1

say(){ printf '\n\033[1;32m==>\033[0m %s\n' "$*"; }
warn(){ printf '\033[1;33m  ! %s\033[0m\n' "$*"; }
die(){ printf '\033[1;31mERRO: %s\033[0m\n' "$*" >&2; exit 1; }

# grava CHAVE=VALOR no .env (substitui a linha existente, sem quebrar com caracteres especiais)
set_env(){ local k="$1" v="$2"; grep -v "^${k}=" .env > .env.tmp 2>/dev/null || true; printf '%s=%s\n' "$k" "$v" >> .env.tmp; mv .env.tmp .env; }

echo "=========================================================="
echo "  EXPOZ — Deploy automatizado"
echo "=========================================================="

# ---------------------------------------------------------------------
# 0) Precisa de root (para instalar Docker e abrir a porta no firewall)
# ---------------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
  die "rode com sudo:  sudo bash deploy.sh"
fi
[ -f .env.example ] || die "rode este script DENTRO da pasta do projeto (onde está o .env.example)."

# ---------------------------------------------------------------------
# PASSO 1 de 5 — Pré-requisitos (Docker + Compose + Git)
# ---------------------------------------------------------------------
say "PASSO 1/5 — Verificando pré-requisitos (Docker, Compose, Git)"
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  echo "    Docker já instalado: $(docker --version)"
else
  command -v apt-get >/dev/null 2>&1 || die "este script é para Ubuntu/Debian. No Windows/Mac use o Docker Desktop (veja INSTALL.md)."
  export DEBIAN_FRONTEND=noninteractive
  echo "    Instalando Docker + Compose + Git..."
  apt-get update -y
  apt-get install -y ca-certificates curl git
  install -m 0755 -d /etc/apt/keyrings
  . /etc/os-release
  DOCKER_OS="ubuntu"; [ "${ID:-ubuntu}" = "debian" ] && DOCKER_OS="debian"
  CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
  curl -fsSL "https://download.docker.com/linux/${DOCKER_OS}/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${DOCKER_OS} ${CODENAME} stable" > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  systemctl enable --now docker
  echo "    Docker instalado: $(docker --version)"
fi
# Garante que o Docker está em execução
docker info >/dev/null 2>&1 || { systemctl start docker 2>/dev/null || true; sleep 2; }
docker info >/dev/null 2>&1 || die "o serviço do Docker não está rodando. Tente: sudo systemctl start docker"

# ---------------------------------------------------------------------
# PASSO 2 de 5 — Baixar a versão mais nova (se já for um clone do Git)
# ---------------------------------------------------------------------
say "PASSO 2/5 — Atualizando o código (git pull)"
if [ -d .git ] && command -v git >/dev/null 2>&1; then
  git config --global --add safe.directory "$(pwd)" 2>/dev/null || true
  git pull --ff-only 2>&1 | sed 's/^/    /' || warn "não consegui atualizar pelo git agora (sem rede ou alterações locais). Seguindo com o código atual."
else
  echo "    (pasta não é um clone git — seguindo com o código atual)"
fi

# ---------------------------------------------------------------------
# PASSO 3 de 5 — Configuração (.env) — pergunta só na 1a vez
# ---------------------------------------------------------------------
say "PASSO 3/5 — Configuração"
FIRST=0
if [ ! -f .env ]; then
  cp .env.example .env
  FIRST=1
  echo "    Arquivo .env criado a partir do modelo."
  # JWT_SECRET forte e aleatório (nunca usar o default)
  SECRET="$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  [ -n "${SECRET:-}" ] && set_env JWT_SECRET "$SECRET"
  # Dimensiona o worker pelo tamanho da VM (nº de CPUs)
  CPUS="$(nproc 2>/dev/null || echo 2)"
  if   [ "$CPUS" -ge 4 ]; then set_env WORKER_CPUS 3;   set_env WORKER_MEM 4g
  elif [ "$CPUS" -ge 2 ]; then set_env WORKER_CPUS 1.5; set_env WORKER_MEM 3g
  else                         set_env WORKER_CPUS 1;   set_env WORKER_MEM 2g; fi
  echo "    Worker dimensionado para ${CPUS} CPU(s)."
fi

if { [ "$FIRST" -eq 1 ] || [ "$RECONF" -eq 1 ]; } && [ -t 0 ]; then
  # --- Modo de deploy (reconfigurável a qualquer momento) ---
  echo
  echo "  Modo de deploy:"
  echo "    1) consultoria  — cada consultor vê só os clientes que cadastrou (admin vê todos)"
  echo "    2) empresa      — tenant único: todos os analistas veem todos os engajamentos"
  printf "  Escolha [1-2] (padrão 1): "; read -r M || true
  case "${M:-1}" in 2) set_env APP_MODE empresa; echo "    -> empresa";; *) set_env APP_MODE consultoria; echo "    -> consultoria";; esac

  # --- Admin: só no 1o deploy (o admin é criado no 1o boot; depois a senha
  #     se muda pelo painel, não pelo .env). No --reconfigurar isto é pulado. ---
  if [ "$FIRST" -eq 1 ]; then
    echo
    echo "  Administrador inicial (criado no primeiro boot):"
    printf "  E-mail do admin (padrão admin@expoz.local): "; read -r AEMAIL || true
    [ -n "${AEMAIL:-}" ] && set_env ADMIN_EMAIL "$AEMAIL"
    GEN_PW=""
    printf "  Senha do admin (ENTER = gerar uma forte automaticamente): "; read -rs APW || true; echo
    if [ -z "${APW:-}" ]; then
      APW="$(openssl rand -base64 12 2>/dev/null | tr -d '/+=' | cut -c1-14)"; GEN_PW="$APW"
    else
      printf "  Confirme a senha: "; read -rs APW2 || true; echo
      [ "$APW" = "${APW2:-}" ] || die "as senhas não conferem. Rode de novo: sudo bash deploy.sh --reconfigurar"
    fi
    set_env ADMIN_PASSWORD "$APW"
  fi

  # --- Chave de IA (opcional, reconfigurável). ENTER mantém a atual; "-" remove. ---
  echo
  echo "  Chave de IA (Claude) — OPCIONAL. ENTER mantém a atual; digite - para remover."
  echo "  Sem ela o sistema roda em modo básico; com ela a análise fica melhor."
  printf "  ANTHROPIC_API_KEY: "; read -r KEY || true
  if [ "${KEY:-}" = "-" ]; then set_env ANTHROPIC_API_KEY ""; echo "    -> chave removida."
  elif [ -n "${KEY:-}" ]; then set_env ANTHROPIC_API_KEY "$KEY"; echo "    -> chave salva."; fi
elif [ "$FIRST" -eq 1 ] || [ "$RECONF" -eq 1 ]; then
  warn "terminal não interativo — mantendo os padrões do .env (admin@expoz.local / changeme)."
else
  echo "    .env já existe — mantendo sua configuração. (use --reconfigurar para refazer as perguntas)"
fi

# ---------------------------------------------------------------------
# PASSO 4 de 5 — Construir e subir TUDO (banco, fila, ferramentas, API, worker, painel)
# ---------------------------------------------------------------------
say "PASSO 4/5 — Construindo e subindo (na 1a vez baixa imagens e ferramentas; pode levar alguns minutos)"
docker compose up -d --build

# ---------------------------------------------------------------------
# PASSO 5 de 5 — Verificar saúde e liberar a porta do painel
# ---------------------------------------------------------------------
say "PASSO 5/5 — Verificando se o sistema respondeu"
READY=0
for _ in $(seq 1 60); do
  if curl -fsS http://localhost:8000/health >/dev/null 2>&1; then READY=1; break; fi
  sleep 3
done
# Confirma também o proxy do painel (porta 5173 -> /api)
PANEL_OK=0
curl -fsS http://localhost:5173/api/health >/dev/null 2>&1 && PANEL_OK=1

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"; [ -z "${LAN_IP:-}" ] && LAN_IP="SEU_IP_DA_VM"
if command -v ufw >/dev/null 2>&1; then
  ufw allow 5173/tcp >/dev/null 2>&1 && echo "    Firewall: porta 5173/tcp liberada." || warn "libere manualmente: sudo ufw allow 5173/tcp"
fi

echo
echo "=========================================================="
if [ "$READY" -eq 1 ]; then echo "  ✅ EXPOZ ESTÁ NO AR!"; else echo "  ⏳ Serviços subindo — a API ainda inicializa. Aguarde 1 min e recarregue."; fi
echo "     API /health: $([ "$READY" -eq 1 ] && echo OK || echo "ainda não") · Painel /api: $([ "$PANEL_OK" -eq 1 ] && echo OK || echo "ainda não")"
echo
echo "  Acesse de outro computador na mesma rede:  http://${LAN_IP}:5173"
echo "  Nesta própria VM:                          http://localhost:5173"
echo
echo "  Porta a liberar no firewall/nuvem: SOMENTE 5173/tcp (painel)."
echo "  Não abra 8000 (API) nem 5432/6379 (banco/fila) para fora."
echo
if [ -n "${GEN_PW:-}" ]; then
  echo "  PRIMEIRO ACESSO (senha gerada agora — ANOTE):"
  echo "     Usuário: $(grep '^ADMIN_EMAIL=' .env | cut -d= -f2-)"
  echo "     Senha:   ${GEN_PW}"
  echo "     >> Troque a senha no painel (Administração) após entrar. <<"
elif grep -q '^ADMIN_PASSWORD=changeme' .env 2>/dev/null; then
  echo "  PRIMEIRO ACESSO:  admin@expoz.local / changeme"
  echo "     >> Troque a senha no painel (Administração) após entrar. <<"
fi
echo
echo "  Ver logs:  docker compose logs -f     ·     Parar:  sudo bash stop.sh"
echo "  Atualizar no futuro:  sudo bash deploy.sh   (repete este processo)"
echo "=========================================================="
