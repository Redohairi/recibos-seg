#!/bin/sh
# Cenário "depois": menor privilégio. Política padrão DROP; só o necessário à aplicação passa.
# A tabela de regras do relatório espelha este arquivo (Rnn = comentário de cada regra).
set -e

CLIENTES=10.30.1.0/24
FINANCEIRO=10.30.1.20
SERVIDOR=10.30.2.0/24
WEB=10.30.2.10
APP=10.30.2.11

iptables -F; iptables -X; iptables -Z
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT
ip6tables -P FORWARD DROP 2>/dev/null || true
ip6tables -P INPUT DROP 2>/dev/null || true

# registra (NFLOG, com limite para não inundar) e descarta
bloquear() {
  cadeia=$1; prefixo=$2; shift 2
  iptables -A "$cadeia" "$@" -m limit --limit 60/min --limit-burst 30 \
           -j NFLOG --nflog-group 1 --nflog-prefix "$prefixo "
  iptables -A "$cadeia" "$@" -m comment --comment "$prefixo" -j DROP
}

# ---------------- tráfego que atravessa o gateway (FORWARD)
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED \
         -m comment --comment "R01 respostas de conexoes autorizadas" -j ACCEPT
bloquear FORWARD "FW-BLOQ-INVALIDO" -m conntrack --ctstate INVALID
iptables -A FORWARD -s $CLIENTES -d $WEB -p tcp --dport 443 -m conntrack --ctstate NEW \
         -m comment --comment "R03 portal HTTPS para clientes" -j ACCEPT
iptables -A FORWARD -s $CLIENTES -d $WEB -p tcp --dport 80 -m conntrack --ctstate NEW \
         -m comment --comment "R04 HTTP apenas para redirect 301" -j ACCEPT
iptables -A FORWARD -s $FINANCEIRO -d $WEB -p tcp --dport 8443 -m conntrack --ctstate NEW \
         -m comment --comment "R05 painel financeiro so da estacao do financeiro" -j ACCEPT
bloquear FORWARD "FW-BLOQ-PAINEL"  -s $CLIENTES -d $WEB -p tcp --dport 8443
bloquear FORWARD "FW-BLOQ-APP"     -d $APP
bloquear FORWARD "FW-BLOQ-SSH"     -p tcp --dport 22
bloquear FORWARD "FW-BLOQ-SAIDA"   -s $SERVIDOR -d $CLIENTES -m conntrack --ctstate NEW
bloquear FORWARD "FW-BLOQ-PADRAO"

# ---------------- tráfego destinado ao próprio gateway (INPUT)
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -s $CLIENTES -p icmp --icmp-type echo-request \
         -m comment --comment "G01 ping ao gateway para diagnostico" -j ACCEPT
bloquear INPUT "FW-BLOQ-GATEWAY"

echo "[firewall] modo SEGURO aplicado"
iptables -L FORWARD -n --line-numbers
