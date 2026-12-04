#!/bin/sh
# Módulo 3 — autenticação, controle de acesso e integridade (HMAC).
# Firewall aberto de propósito: mostra que o app barra o acesso mesmo que a rede deixe passar.
. "$(dirname "$0")/lib.sh"
titulo "M3: cenário https + firewall aberto"
cenario https aberto
$DC restart app >/dev/null; sleep 3   # zera o rate limit (em memória, janela de 5 min) para o M3 ser repetível
em app sh -c ': > /logs/audit.jsonl'

titulo "M3.1: autenticação e autorização (estação do cliente)"
em cliente python /tests/m3_testes.py cliente | tee evidencias/m3_1_autenticacao.txt

titulo "M3.2: integridade de mensagem (estação do financeiro)"
em financeiro python /tests/m3_testes.py mensagem | tee evidencias/m3_2_hmac_mensagem.txt

titulo "M3.3: atacante com acesso ao banco altera o recibo 2 e recalcula o SHA-256"
evid m3_3_adulteracao em app python -m tools.adulterar --id 2 --valor 8000,00 --recalcular-sha256
em financeiro python /tests/m3_testes.py banco 2 | tee -a evidencias/m3_3_adulteracao.txt

titulo "M3.4: força bruta no login"
em cliente python /tests/m3_testes.py forca-bruta | tee evidencias/m3_4_rate_limit.txt

titulo "M3: log de auditoria do app"
em app cat /logs/audit.jsonl > evidencias/m3_audit.jsonl
cut -c1-200 evidencias/m3_audit.jsonl
