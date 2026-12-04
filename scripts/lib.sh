#!/bin/sh
# Funções comuns dos roteiros de demonstração. Uso: . scripts/lib.sh
cd "$(dirname "$0")/.." || exit 1
DC="docker compose"
URL=https://recibos.produtora.local

titulo() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
em()     { c=$1; shift; $DC exec -T "$c" "$@"; }       # executa dentro de um container

# Registra a saída do comando em evidencias/<nome>.txt (e mostra na tela)
evid() {
  nome=$1; shift
  { echo "\$ $*"; echo "# $(date -Iseconds)"; "$@" 2>&1; echo "# exit=$?"; } | tee "evidencias/$nome.txt"
}

# Troca o cenário: nginx (http|https) recriando só o web; firewall aplicado no gateway em execução
# (recriar o gateway desconectaria o monitor, que vive no mesmo namespace de rede).
cenario() {
  NGINX_MODE=$1 $DC up -d --no-deps --force-recreate web >/dev/null
  em gateway sh "/fw/firewall_$2.sh" >/dev/null
  sleep 2
  echo "[cenario] nginx=$1 firewall=$2"
}

iface_clientes() {
  em monitor sh -c "ip -o -4 addr | awk '/ 10\\.30\\.1\\.2\\//{print \$2}'" | tr -d '\r'
}

cap_start() {   # cap_start <nome> "<filtro bpf>"
  IF=$(iface_clientes)
  $DC exec -d monitor tcpdump -i "$IF" -nn -U -w "/captures/$1.pcap" $2
  sleep 1
}
cap_stop() { sleep 1; em monitor pkill -INT tcpdump || true; sleep 1; }

# Mostra trechos legíveis de uma captura (equivalente ao "Follow TCP stream" do Wireshark)
cap_texto() { em monitor tcpdump -nn -A -r "/captures/$1.pcap" 2>/dev/null; }
