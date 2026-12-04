#!/bin/sh
# Gateway entre rede_clientes e rede_servidor: sem rota default, logs via NFLOG -> ulogd2.
set -e
ip route del default 2>/dev/null || true

# O alvo LOG do iptables não escreve nada fora do netns inicial (nf_log_all_netns=0).
# NFLOG entrega os pacotes ao ulogd2 via netlink, que grava em /var/log/ulogd (volume).
PLUGDIR=$(dirname "$(find /usr/lib -name ulogd_inppkt_NFLOG.so | head -n1)")
cat > /etc/ulogd.conf <<CONF
[global]
logfile="/var/log/ulogd/ulogd.log"
loglevel=3
plugin="$PLUGDIR/ulogd_inppkt_NFLOG.so"
plugin="$PLUGDIR/ulogd_raw2packet_BASE.so"
plugin="$PLUGDIR/ulogd_filter_IFINDEX.so"
plugin="$PLUGDIR/ulogd_filter_IP2STR.so"
plugin="$PLUGDIR/ulogd_filter_PRINTPKT.so"
plugin="$PLUGDIR/ulogd_output_LOGEMU.so"
stack=log1:NFLOG,base1:BASE,ifi1:IFINDEX,ip2str1:IP2STR,print1:PRINTPKT,emu1:LOGEMU

[log1]
group=1

[emu1]
file="/var/log/ulogd/firewall.log"
sync=1
CONF
ulogd -d -c /etc/ulogd.conf || echo "[gateway] AVISO: ulogd2 não subiu; use os contadores (iptables -L -v -n)"

echo "[gateway] ip_forward=$(cat /proc/sys/net/ipv4/ip_forward) FW_MODE=${FW_MODE}"
sh "/fw/firewall_${FW_MODE}.sh"
exec sleep infinity
