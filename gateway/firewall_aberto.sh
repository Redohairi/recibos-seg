#!/bin/sh
# Cenário "antes": nenhuma filtragem. Usado nos Módulos 1–3 e no início do Módulo 4.
iptables -F; iptables -X; iptables -Z
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
echo "[firewall] modo ABERTO: tudo é encaminhado"
