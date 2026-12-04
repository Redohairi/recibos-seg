#!/bin/sh
# Módulo 4 — firewall: antes (aberto) x depois (seguro), testes permitidos/bloqueados e registros.
. "$(dirname "$0")/lib.sh"

testes() {   # $1 = sufixo do arquivo de evidência
  evid "m4_${1}_cliente" em cliente sh -c '
    t() { printf "%-42s " "$1"; shift
          out=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 --max-time 5 --cacert /certs/ca.crt "$@"); rc=$?
          case $rc in 0) echo "PERMITIDO (HTTP $out)";; 7) echo "ALCANCA, porta fechada (RST)";;
                      28) echo "BLOQUEADO (sem resposta, timeout)";; *) echo "FALHA (curl exit $rc)";; esac; }
    t "cliente -> portal https :443"            https://recibos.produtora.local/login
    t "cliente -> http :80 (redirect)"          http://recibos.produtora.local/login
    t "cliente -> painel financeiro :8443"      https://recibos.produtora.local:8443/login
    t "cliente -> app direto 10.30.2.11:8000"   http://10.30.2.11:8000/health
    t "cliente -> ssh web :22"                  telnet://10.30.2.10:22'
  evid "m4_${1}_financeiro" em financeiro sh -c '
    t() { printf "%-42s " "$1"; shift
          out=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 --max-time 5 --cacert /certs/ca.crt "$@"); rc=$?
          case $rc in 0) echo "PERMITIDO (HTTP $out)";; 7) echo "ALCANCA, porta fechada (RST)";;
                      28) echo "BLOQUEADO (sem resposta, timeout)";; *) echo "FALHA (curl exit $rc)";; esac; }
    t "financeiro -> painel :8443"              https://recibos.produtora.local:8443/login
    t "financeiro -> app direto :8000"          http://10.30.2.11:8000/health'
  evid "m4_${1}_servidor_inicia" em web sh -c \
    'echo "web (servidor) tenta abrir conexao com o cliente:"; wget -q -T 3 -O /dev/null http://10.30.1.10/'
  evid "m4_${1}_nmap" em cliente nmap -Pn -n --max-retries 1 --host-timeout 30s -p 22,80,443,8000,8443 10.30.2.10 10.30.2.11
}

titulo "M4 ANTES: https + firewall aberto"
cenario https aberto
testes antes

titulo "M4 DEPOIS: https + firewall seguro"
cenario https seguro
em gateway sh -c ': > /var/log/ulogd/firewall.log'
cap_start m4_firewall "tcp and net 10.30.1.0/24"
testes depois
cap_stop

titulo "M4: tabela de regras com contadores (pacotes/bytes por regra)"
evid m4_regras em gateway iptables -L -v -n --line-numbers
titulo "M4: registros de bloqueio (ulogd2/NFLOG)"
sleep 1
em gateway cat /var/log/ulogd/firewall.log > evidencias/m4_firewall.log
if [ -s evidencias/m4_firewall.log ]; then
  grep -o "FW-BLOQ-[A-Z]*" evidencias/m4_firewall.log | sort | uniq -c
  tail -n 5 evidencias/m4_firewall.log
else
  echo "log do ulogd2 vazio: use os contadores de m4_regras.txt e a captura como registro."
fi
titulo "M4: SYN sem resposta na captura (conexões bloqueadas)"
em monitor tcpdump -nn -r /captures/m4_firewall.pcap 'tcp[tcpflags] == tcp-syn' 2>/dev/null \
  | awk '{print $3, $4, $5}' | sort | uniq -c | tee evidencias/m4_syn_sem_resposta.txt
