#!/usr/bin/env bash
# =====================================================================
#  VulnScope - Subir o sistema (bancos + API + worker + painel)
#  Uso:  bash start.sh
# =====================================================================
set -euo pipefail
cd "$(dirname "$0")"

echo "=============================================="
echo " VulnScope - subindo o sistema"
echo "=============================================="

# 1) Docker instalado?
if ! command -v docker >/dev/null 2>&1; then
  echo "ERRO: Docker nao encontrado."
  echo "Rode primeiro:  sudo bash install.sh"
  echo "(No Windows/Mac, abra o Docker Desktop antes de continuar.)"
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "ERRO: plugin 'docker compose' nao encontrado. Reinstale o Docker (install.sh)."
  exit 1
fi

# 2) Docker esta rodando?
if ! docker info >/dev/null 2>&1; then
  echo "ERRO: o Docker nao esta em execucao."
  echo " - Linux:  sudo systemctl start docker"
  echo " - Win/Mac: abra o aplicativo Docker Desktop e aguarde ficar verde."
  exit 1
fi

# 3) Cria o arquivo de configuracao .env se nao existir
if [ ! -f .env ]; then
  cp .env.example .env
  echo "--> Arquivo de configuracao '.env' criado."
  # Gera um JWT_SECRET forte e aleatorio (seguranca: nunca use o default).
  SECRET="$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  if [ -n "${SECRET:-}" ]; then
    sed -i.bak "s|^JWT_SECRET=.*|JWT_SECRET=${SECRET}|" .env && rm -f .env.bak
    echo "--> JWT_SECRET aleatorio gerado automaticamente."
  fi
fi

# 4) (Opcional) pergunta a chave da IA, so se o terminal for interativo
if [ -t 0 ] && ! grep -qE '^ANTHROPIC_API_KEY=.+' .env; then
  echo
  echo "Chave da IA (Claude) - OPCIONAL."
  echo "Sem ela o sistema funciona em modo basico; com ela a analise fica melhor."
  printf "Cole a ANTHROPIC_API_KEY (ou apenas aperte ENTER para pular): "
  read -r KEY || true
  if [ -n "${KEY:-}" ]; then
    if grep -q '^ANTHROPIC_API_KEY=' .env; then
      sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=${KEY}|" .env && rm -f .env.bak
    else
      echo "ANTHROPIC_API_KEY=${KEY}" >> .env
    fi
    echo "--> Chave salva."
  fi
fi

# 5) Constroi e sobe tudo em segundo plano
echo
echo "--> Construindo e subindo os servicos..."
echo "    (na 1a vez isso baixa imagens e pode levar alguns minutos)"
docker compose up -d --build

# 6) Espera a API responder
echo
echo "--> Aguardando a API ficar pronta..."
READY=0
for _ in $(seq 1 60); do
  if curl -fsS http://localhost:8000/health >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 3
done

# 7) Rede: descobre o IP da LAN e libera a porta do painel no firewall.
# O painel usa SOMENTE a porta 5173. A API fica atras do proxy /api na 5173,
# entao a 8000 NAO precisa ser aberta para a rede.
LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -z "${LAN_IP:-}" ] && LAN_IP="SEU_IP_DA_VM"

if command -v ufw >/dev/null 2>&1; then
  echo
  echo "--> Firewall ufw detectado: liberando a porta 5173/tcp (painel)..."
  sudo ufw allow 5173/tcp >/dev/null 2>&1 \
    && echo "    porta 5173/tcp liberada." \
    || echo "    nao foi possivel liberar automaticamente. Rode: sudo ufw allow 5173/tcp"
fi

echo
echo "=============================================="
if [ "$READY" -eq 1 ]; then
  echo " VulnScope ESTA NO AR!"
else
  echo " Servicos subindo (a API ainda esta inicializando)."
  echo " Aguarde 1 minuto e recarregue o painel."
fi
echo
echo "   Acesse de OUTRO computador na mesma rede:"
echo "      http://${LAN_IP}:5173"
echo
echo "   Nesta propria VM:  http://localhost:5173"
echo
echo "   PORTA A LIBERAR no firewall/rede: 5173/tcp (painel). Apenas ela."
echo "   Em nuvem (AWS/Azure/GCP): libere 5173/tcp no Grupo de Seguranca."
echo "   A 8000 (API) e a 5432/6379 (banco/fila) NAO devem ser abertas para fora."
echo
if grep -q '^ADMIN_PASSWORD=changeme' .env 2>/dev/null; then
  echo " PRIMEIRO ACESSO:"
  echo "   Usuario: admin@vulnscope.local   Senha: changeme"
  echo "   >> TROQUE a senha no painel (Administracao) logo apos entrar. <<"
  echo
fi
echo " Para ver os logs:  docker compose logs -f"
echo " Para parar:        bash stop.sh"
echo "=============================================="
