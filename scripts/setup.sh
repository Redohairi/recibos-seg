#!/bin/sh
# Prepara o ambiente: checa o Docker, gera .env com segredo aleatório e os certificados.
set -eu
cd "$(dirname "$0")/.."

v=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo 0)
maior=${v%%.*}
if [ "$maior" -lt 28 ] 2>/dev/null; then
  echo "AVISO: Docker Engine $v. O compose usa gateway_mode_ipv4=nat-unprotected (Docker >= 28)."
fi
command -v openssl >/dev/null || { echo "openssl não encontrado no host"; exit 1; }

if [ ! -f .env ]; then
  sed "s/^HMAC_KEY=.*/HMAC_KEY=$(openssl rand -hex 32)/" .env.example > .env
  chmod 600 .env
  echo "[setup] .env criado com HMAC_KEY aleatória"
fi

[ -f certs/server/server.crt ] || sh scripts/gen_certs.sh
mkdir -p data logs/app logs/firewall logs/nginx captures evidencias
chmod +x scripts/*.sh gateway/*.sh nginx/*.sh app/*.sh clients/*.sh 2>/dev/null || true
echo "[setup] pronto. Próximo passo: make up"
