#!/bin/sh
# Módulo 1 — HTTP sem criptografia: credenciais, cookie de sessão e recibo em texto claro.
. "$(dirname "$0")/lib.sh"
titulo "M1: cenário http + firewall aberto"
cenario http aberto

titulo "M1: capturando login e consulta via HTTP"
cap_start m1_http "tcp port 80"
em cliente sh -c '
  curl -s -o /dev/null -c /tmp/cj -w "POST /login -> %{http_code}\n" \
       -d "email=ana@cliente.local&senha=Recibos@2026" http://recibos.produtora.local/login
  curl -s -b /tmp/cj http://recibos.produtora.local/recibos/1/comprovante; echo' \
  | tee evidencias/m1_cliente.txt
cap_stop

titulo "M1: o que qualquer um no caminho enxerga (tcpdump -A sobre a captura)"
cap_texto m1_http | grep -aE "POST /login|email=|Set-Cookie|Cookie: sessao|valor_centavos|Server: nginx" \
  | tee evidencias/m1_exposicao.txt
echo "\nCaptura completa para o Wireshark: captures/m1_http.pcap (filtro: http)"
