#!/bin/sh
# Estação de trabalho: sem rota default; a rede do servidor só via gateway.
ip route del default 2>/dev/null || true
ip route add "${ROUTE_NET}" via "${ROUTE_VIA}" 2>/dev/null || true
exec sleep infinity
