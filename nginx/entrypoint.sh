#!/bin/sh
# Rota de volta para os clientes via gateway; escolhe http|https e inicia o nginx.
set -e
ip route del default 2>/dev/null || true
ip route add "${ROUTE_NET}" via "${ROUTE_VIA}" 2>/dev/null || true
cp "/etc/nginx/modes/${NGINX_MODE}.conf" /etc/nginx/conf.d/default.conf
echo "[web] NGINX_MODE=${NGINX_MODE}"
exec nginx -g 'daemon off;'
