"""Testes do Módulo 3, executados de dentro das estações (cliente / financeiro).

    python /tests/m3_testes.py cliente        # autenticação, RBAC e IDOR
    python /tests/m3_testes.py mensagem       # HMAC de um comprovante alterado em trânsito
    python /tests/m3_testes.py banco <id>     # verificação de um recibo adulterado no banco
    python /tests/m3_testes.py forca-bruta    # limite de tentativas de login
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys

import requests

PORTAL = "https://recibos.produtora.local"
PAINEL = "https://recibos.produtora.local:8443"
CA = "/certs/ca.crt"
SENHA = "Recibos@2026"
COMPROVANTE = "/evidencias/m3_comprovante_original.json"
falhas = 0


def check(desc: str, esperado, obtido) -> None:
    global falhas
    ok = esperado == obtido
    falhas += not ok
    print(f"[{'OK ' if ok else 'ERRO'}] {desc:<62} esperado={esperado} obtido={obtido}")


def sessao(base: str, email: str, senha: str = SENHA) -> tuple[requests.Session, int]:
    s = requests.Session()
    s.verify = CA
    r = s.post(f"{base}/login", data={"email": email, "senha": senha}, allow_redirects=False)
    return s, r.status_code


def cliente() -> None:
    anon = requests.Session(); anon.verify = CA
    check("sem sessão: GET /recibos", 401, anon.get(f"{PORTAL}/recibos").status_code)
    _, st = sessao(PORTAL, "ana@cliente.local", "senha-errada")
    check("login com senha errada", 401, st)
    _, st = sessao(PORTAL, "fantasma@cliente.local", "qualquer")
    check("login com e-mail inexistente (mesma resposta)", 401, st)

    ana, st = sessao(PORTAL, "ana@cliente.local")
    check("login válido (ana, cliente) -> redirect", 303, st)
    cookie = next(c for c in ana.cookies if c.name == "sessao")
    check("cookie de sessão com flag Secure", True, cookie.secure)
    check("cookie de sessão com HttpOnly", True, cookie.has_nonstandard_attr("HttpOnly"))
    check("ana lista os próprios recibos", 200, ana.get(f"{PORTAL}/recibos").status_code)

    r = ana.get(f"{PORTAL}/recibos/1/comprovante")
    check("ana baixa o próprio comprovante (recibo 1)", 200, r.status_code)
    with open(COMPROVANTE, "w") as fh:
        json.dump(r.json(), fh, ensure_ascii=False, indent=2)

    check("IDOR: ana pede o recibo 3 (do bruno)", 404, ana.get(f"{PORTAL}/recibos/3/comprovante").status_code)
    check("ana tenta o painel pela porta pública 443 (nginx)", 404, ana.get(f"{PORTAL}/financeiro").status_code)
    ana8443, _ = sessao(PAINEL, "ana@cliente.local")
    check("ana tenta o painel pela 8443 (RBAC do app)", 403, ana8443.get(f"{PAINEL}/financeiro").status_code)
    check("ana tenta verificar comprovantes (RBAC)", 403,
          ana8443.post(f"{PAINEL}/financeiro/verificar", json={}).status_code)


def mensagem() -> None:
    fin, st = sessao(PAINEL, "fin@produtora.local")
    check("login válido (financeiro) pela 8443", 303, st)
    with open(COMPROVANTE) as fh:
        original = json.load(fh)

    def verificar(msg: dict) -> dict:
        return fin.post(f"{PAINEL}/financeiro/verificar", json=msg).json()

    print("\nComprovante original:", json.dumps(original["recibo"], ensure_ascii=False))
    r = verificar(original)
    check("comprovante original", "ÍNTEGRO", r["veredito"])

    alterado = copy.deepcopy(original)
    alterado["recibo"]["valor_centavos"] = 1500000      # R$ 1.500,00 -> R$ 15.000,00
    print("Comprovante alterado:", json.dumps(alterado["recibo"], ensure_ascii=False))
    r = verificar(alterado)
    check("valor alterado: SHA-256 detecta", False, r["sha256_ok"])
    check("valor alterado: HMAC detecta", False, r["hmac_ok"])

    # O atacante recalcula o SHA-256 (público, sem chave). Não consegue fazer o mesmo com o HMAC.
    campos = ("id", "cliente_id", "descricao", "valor_centavos", "data_emissao")
    canon = json.dumps({k: alterado["recibo"][k] for k in campos}, sort_keys=True,
                       separators=(",", ":"), ensure_ascii=False).encode()
    alterado["sha256"] = hashlib.sha256(canon).hexdigest()
    r = verificar(alterado)
    check("valor alterado + SHA-256 recalculado: hash passa", True, r["sha256_ok"])
    check("valor alterado + SHA-256 recalculado: HMAC detecta", False, r["hmac_ok"])
    check("veredito final", "ADULTERADO", r["veredito"])


def banco(rid: str) -> None:
    fin, _ = sessao(PAINEL, "fin@produtora.local")
    r = fin.get(f"{PAINEL}/financeiro/recibos/{rid}/verificar").json()
    print(json.dumps(r, ensure_ascii=False))
    check(f"recibo {rid} adulterado no banco: SHA-256 (recalculado) passa", True, r["sha256_ok"])
    check(f"recibo {rid} adulterado no banco: HMAC detecta", False, r["hmac_ok"])
    r1 = fin.get(f"{PAINEL}/financeiro/recibos/1/verificar").json()
    check("recibo 1 (não alterado) continua íntegro", "ÍNTEGRO", r1["veredito"])


def forca_bruta() -> None:
    codigos = [sessao(PORTAL, "bruno@cliente.local", f"chute{i}")[1] for i in range(6)]
    print("respostas às 6 tentativas:", codigos)
    check("5 primeiras tentativas erradas", [401] * 5, codigos[:5])
    check("6ª tentativa bloqueada", 429, codigos[5])
    check("senha certa durante o bloqueio também é recusada", 429, sessao(PORTAL, "bruno@cliente.local")[1])


if __name__ == "__main__":
    acao = sys.argv[1] if len(sys.argv) > 1 else "cliente"
    {"cliente": cliente, "mensagem": mensagem, "forca-bruta": forca_bruta,
     "banco": lambda: banco(sys.argv[2] if len(sys.argv) > 2 else "2")}[acao]()
    print(f"\n{'TODOS OS TESTES PASSARAM' if not falhas else f'{falhas} TESTE(S) FALHARAM'}")
    sys.exit(1 if falhas else 0)
