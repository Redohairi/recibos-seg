#!/bin/sh
# Módulo 2 — HTTPS/TLS: conteúdo ilegível na captura e validação do certificado.
. "$(dirname "$0")/lib.sh"
titulo "M2: cenário https + firewall aberto"
cenario https aberto

titulo "M2: mesmo fluxo do M1, agora via HTTPS (capturado)"
cap_start m2_https "tcp port 443 or tcp port 80"
em cliente sh -c '
  export SSLKEYLOGFILE=/evidencias/m2_tls_keys.log   # só para decifrar no Wireshark, se quiser
  curl -s -o /dev/null -c /tmp/cj -w "POST /login -> %{http_code} (%{scheme})\n" --cacert /certs/ca.crt \
       -d "email=ana@cliente.local&senha=Recibos@2026" https://recibos.produtora.local/login
  curl -s -b /tmp/cj --cacert /certs/ca.crt https://recibos.produtora.local/recibos/1/comprovante; echo
  curl -s -o /dev/null -w "GET http://... -> %{http_code} Location: %{redirect_url}\n" http://recibos.produtora.local/recibos' \
  | tee evidencias/m2_cliente.txt
cap_stop

titulo "M2: procurando credenciais na captura (esperado: nada além do redirect em :80)"
cap_texto m2_https | grep -aE "email=|senha|Cookie: sessao|valor_centavos" \
  > evidencias/m2_busca_texto_claro.txt || true
if grep -q "email=" evidencias/m2_busca_texto_claro.txt; then echo "FALHA: credencial visível"; else echo "OK: nenhuma credencial em texto claro"; fi

titulo "M2: handshake e certificado apresentado"
evid m2_handshake em cliente sh -c 'openssl s_client -connect 10.30.2.10:443 \
  -servername recibos.produtora.local -CAfile /certs/ca.crt -brief </dev/null 2>&1 | head -20'
evid m2_certificado em cliente sh -c 'openssl s_client -connect 10.30.2.10:443 \
  -servername recibos.produtora.local </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName,extendedKeyUsage'

titulo "M2: validação — sem a CA, com nome errado, e o cabeçalho HSTS"
evid m2_validacao em cliente sh -c '
  echo "--- sem confiar na CA do laboratório (esperado: exit 60)"
  curl -s -o /dev/null https://recibos.produtora.local/login; echo "exit=$?"
  echo "--- com a CA, mas nome que não está no certificado (esperado: exit 60)"
  curl -s -o /dev/null --cacert /certs/ca.crt --resolve outro.local:443:10.30.2.10 https://outro.local/login; echo "exit=$?"
  echo "--- com a CA e o nome certo (esperado: 200)"
  curl -s -o /dev/null -w "%{http_code} verify=%{ssl_verify_result}\n" --cacert /certs/ca.crt https://recibos.produtora.local/login
  echo "--- TLS 1.1 forçado (esperado: falha no handshake; o alerta vem do servidor)"
  # SECLEVEL=0 só no cliente: sem isso o OpenSSL 3 do cliente nem envia o ClientHello TLS 1.1
  curl -sv -o /dev/null --tlsv1.1 --tls-max 1.1 --ciphers DEFAULT@SECLEVEL=0 --cacert /certs/ca.crt \
       https://recibos.produtora.local/login 2>/tmp/tls11; echo "exit=$?"
  grep -E "\(IN\), TLS alert" /tmp/tls11
  echo "--- cabeçalhos"
  curl -sI --cacert /certs/ca.crt https://recibos.produtora.local/login | grep -iE "strict-transport|server:"'
echo "\nWireshark: captures/m2_https.pcap (filtro: tls). Para decifrar: Preferências > TLS > (Pre)-Master-Secret log = evidencias/m2_tls_keys.log"
