# Atalhos do laboratório. Tudo também funciona chamando os scripts direto.
.PHONY: setup up down reset ps m1 m2 m3 m4 demo inseguro seguro test-app logs

setup:            ## gera .env (HMAC_KEY aleatória) e certificados
	sh scripts/setup.sh
up: setup         ## constrói e sobe o ambiente (http + firewall aberto)
	docker compose up -d --build
	docker compose ps
down:
	docker compose down
reset:            ## derruba e apaga banco, logs, capturas e evidências (arquivos criados como root)
	docker compose down -v --remove-orphans
	docker compose run --rm --no-deps --entrypoint sh app -c 'rm -rf /data/* /logs/*' || true
	docker run --rm -v "$(CURDIR)":/w --entrypoint sh recibos-lab-monitor -c \
	  'rm -rf /w/captures/*.pcap /w/evidencias/*.txt /w/evidencias/*.json* /w/evidencias/*.log /w/logs/firewall/* /w/logs/nginx/*' || true
ps:
	docker compose ps
inseguro:         ## http + firewall aberto
	sh scripts/cenario.sh http aberto
seguro:           ## https + firewall seguro
	sh scripts/cenario.sh https seguro
m1:
	sh scripts/m1.sh
m2:
	sh scripts/m2.sh
m3:
	sh scripts/m3.sh
m4:
	sh scripts/m4.sh
demo:             ## roda os 4 módulos e gera todas as evidências
	sh scripts/demo.sh
test-app:         ## testes unitários do app (sem rede)
	cd app && python -m pytest -q tests
logs:
	docker compose logs --tail=50
