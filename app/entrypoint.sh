#!/bin/sh
# Isolamento: sem rota default; rota de volta para os clientes só via gateway.
# A rota de volta existe para que o "antes" do Módulo 4 seja honesto:
# com o firewall aberto, app:8000 é alcançável direto (sem nginx e sem TLS).
set -e
ip route del default 2>/dev/null || true
ip route add "${ROUTE_NET}" via "${ROUTE_VIA}" 2>/dev/null || true
# Descarta NET_ADMIN do processo do servidor (o docker exec ainda o recupera; ver relatório).
exec setpriv --inh-caps=-net_admin --bounding-set=-net_admin \
     uvicorn recibos.main:app --host 0.0.0.0 --port 8000
