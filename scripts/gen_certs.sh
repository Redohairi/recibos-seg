#!/bin/sh
# CA de laboratório + certificado do servidor (ECDSA P-256).
#   certs/ca/      -> CA (chave fica SÓ no host, nunca montada em container)
#   certs/server/  -> montado apenas no web
#   certs/public/  -> ca.crt montado nos clientes (âncora de confiança)
set -eu
cd "$(dirname "$0")/../certs"
mkdir -p ca server public
umask 077

openssl ecparam -name prime256v1 -genkey -noout -out ca/ca.key
openssl req -x509 -new -key ca/ca.key -sha256 -days 365 \
  -subj "/C=BR/O=Produtora Lab/CN=Produtora Lab CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out ca/ca.crt

openssl ecparam -name prime256v1 -genkey -noout -out server/server.key
openssl req -new -key server/server.key -subj "/C=BR/O=Produtora Lab/CN=recibos.produtora.local" \
  -out server/server.csr
cat > server/ext.cnf <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:recibos.produtora.local,IP:10.30.2.10
EXT
openssl x509 -req -in server/server.csr -CA ca/ca.crt -CAkey ca/ca.key -CAcreateserial \
  -sha256 -days 180 -extfile server/ext.cnf -out server/server.crt
rm -f server/server.csr server/ext.cnf ca/ca.srl

cp ca/ca.crt public/ca.crt
chmod 644 ca/ca.crt public/ca.crt server/server.crt
chmod 600 ca/ca.key server/server.key
openssl verify -CAfile ca/ca.crt server/server.crt
