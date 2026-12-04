# Portal de Recibos — Trabalho 3 (CIC0201 Segurança Computacional)

Pequena rede corporativa virtual de uma produtora audiovisual: clientes consultam recibos de serviço; o financeiro emite e verifica a integridade deles. O ambiente compara cenários **sem** e **com** proteção em quatro módulos: HTTP em claro, HTTPS/TLS, autenticação + HMAC e firewall com monitoramento.

## Topologia

```
cliente     10.30.1.10 ─┐                                        ┌─ web (nginx)    10.30.2.10  :80 :443 :8443
financeiro  10.30.1.20 ─┼─ rede_clientes ─ gateway ─ rede_servidor ─┤
                        │  10.30.1.0/24  .2 │  .2  10.30.2.0/24   └─ app (FastAPI) 10.30.2.11  :8000
                                            │
                                 monitor (tcpdump no netns do gateway)
```

| Componente | Função | Tecnologia |
|---|---|---|
| `cliente`, `financeiro` | estações internas; testes | Debian, curl, openssl, nmap, Python |
| `gateway` | roteamento entre as sub-redes, firewall, log de bloqueios | iptables, NFLOG + ulogd2 |
| `monitor` | captura de tráfego no gateway | tcpdump (pcap para o Wireshark) |
| `web` | proxy reverso HTTP/HTTPS | nginx 1.27 |
| `app` | aplicação de recibos | Python 3.12, FastAPI, SQLite, Argon2id, HMAC-SHA256 |

## Requisitos

- Docker Engine **28 ou superior** com Compose v2 (Linux nativo, WSL2 ou Docker Desktop)
- `openssl` e `make` no host

> O compose usa `com.docker.network.bridge.gateway_mode_ipv4: nat-unprotected`. Sem isso, o Docker ≥ 28 descarta no host os pacotes roteados entre as bridges e nada chega ao gateway.

## Subir

```bash
make up          # gera .env com HMAC_KEY aleatória + certificados, constrói e sobe
make demo        # roda M1..M4 e grava tudo em evidencias/ e captures/
```

Ou módulo a módulo: `make m1`, `make m2`, `make m3`, `make m4`. Cada script ajusta o próprio cenário.

| Cenário | Comando |
|---|---|
| inseguro (http + firewall aberto) | `make inseguro` |
| seguro (https + firewall seguro) | `make seguro` |
| arbitrário | `sh scripts/cenario.sh <http\|https> <aberto\|seguro>` |

## Usuários fictícios (seed)

| E-mail | Papel | Senha |
|---|---|---|
| ana@cliente.local | cliente (recibos 1 e 2) | `Recibos@2026` |
| bruno@cliente.local | cliente (recibos 3 e 4) | `Recibos@2026` |
| fin@produtora.local | financeiro | `Recibos@2026` |

## Rotas

| Rota | Acesso | Porta (modo https) |
|---|---|---|
| `GET/POST /login`, `POST /logout` | público | 443 e 8443 |
| `GET /recibos` | sessão de cliente | 443 |
| `GET /recibos/{id}/comprovante` | dono do recibo (anti-IDOR) | 443 |
| `GET /financeiro` | papel `financeiro` | 8443 (na 443 o nginx responde 404) |
| `POST /financeiro/recibos` | papel `financeiro` | 8443 |
| `GET /financeiro/recibos/{id}/verificar` | papel `financeiro` | 8443 |
| `POST /financeiro/verificar` | papel `financeiro` | 8443 |

## Onde estão as evidências

| Módulo | Arquivos |
|---|---|
| M1 | `captures/m1_http.pcap`, `evidencias/m1_exposicao.txt` |
| M2 | `captures/m2_https.pcap`, `evidencias/m2_*.txt`, `evidencias/m2_tls_keys.log` (para decifrar no Wireshark) |
| M3 | `evidencias/m3_*.txt`, `evidencias/m3_audit.jsonl` |
| M4 | `evidencias/m4_antes_*.txt`, `evidencias/m4_depois_*.txt`, `evidencias/m4_regras.txt`, `evidencias/m4_firewall.log`, `captures/m4_firewall.pcap` |

## Comandos úteis

```bash
docker compose exec cliente sh                               # entrar numa estação
docker compose exec gateway iptables -L -v -n --line-numbers # regras e contadores
tail -f logs/firewall/firewall.log                           # bloqueios em tempo real
tail -f logs/app/audit.jsonl                                 # auditoria do app
docker compose exec app python -m tools.adulterar --id 1 --valor 15000,00 --recalcular-sha256
make test-app                                                # testes unitários do app (precisa de Python local)
make reset                                                   # volta ao zero
```

## Estrutura

```
app/            FastAPI: config, db, security (Argon2id, sessões, RBAC, rate limit),
                integrity (SHA-256 x HMAC), audit, routes/, seed, tools/adulterar.py, tests/
gateway/        entrypoint (ulogd2), firewall_aberto.sh, firewall_seguro.sh
nginx/          http.conf, https.conf, tls_params.conf, proxy_params.conf
clients/        imagem das estações + tests/m3_testes.py
monitor/        imagem do tcpdump
scripts/        setup, gen_certs, cenario, m1..m4, demo, lib
certs/          ca/ (só host) · server/ (só web) · public/ (só ca.crt, nos clientes)
```
