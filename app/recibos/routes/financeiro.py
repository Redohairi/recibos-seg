"""Painel do financeiro: emissão e verificação de integridade. Exige papel 'financeiro'."""
from __future__ import annotations

import sqlite3
from datetime import date
from html import escape
from typing import Any

from fastapi import APIRouter, Body, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import integrity
from ..db import get_db
from ..security import client_ip, exigir_papel
from ..ui import brl, pagina, parse_valor

apenas_financeiro = exigir_papel("financeiro")
# A dependência no router cobre todas as rotas abaixo, inclusive as que vierem depois.
router = APIRouter(prefix="/financeiro", dependencies=[Depends(apenas_financeiro)])


def _veredito(res: dict[str, bool]) -> str:
    return "ÍNTEGRO" if res["hmac_ok"] else "ADULTERADO"


@router.get("")
def painel(request: Request, usuario: sqlite3.Row = Depends(apenas_financeiro),
           conn: sqlite3.Connection = Depends(get_db)):
    key = request.app.state.settings.hmac_key
    linhas = conn.execute(
        "SELECT r.*, u.email FROM recibos r JOIN usuarios u ON u.id = r.cliente_id ORDER BY r.id"
    ).fetchall()
    corpo = ("<table><tr><th>Nº</th><th>Cliente</th><th>Descrição</th><th>Valor</th>"
             "<th>SHA-256</th><th>HMAC</th></tr>")
    for r in linhas:
        res = integrity.verificar(r, r["sha256"], r["hmac"], key)
        cls = lambda ok: "ok" if ok else "falha"  # noqa: E731
        corpo += (f"<tr><td>{r['id']}</td><td>{escape(r['email'])}</td>"
                  f"<td>{escape(r['descricao'])}</td><td>{brl(r['valor_centavos'])}</td>"
                  f"<td class='{cls(res['sha256_ok'])}'>{'ok' if res['sha256_ok'] else 'falhou'}</td>"
                  f"<td class='{cls(res['hmac_ok'])}'>{'ok' if res['hmac_ok'] else 'falhou'}</td></tr>")
    corpo += """</table><h4>Emitir recibo</h4>
<form method="post" action="/financeiro/recibos">
  <input name="cliente_email" type="email" placeholder="cliente@cliente.local" required>
  <input name="descricao" placeholder="Descrição do serviço" required maxlength="200">
  <input name="valor" placeholder="1.500,00" required>
  <button>Emitir</button>
</form>"""
    return pagina("Painel financeiro", corpo, usuario["email"])


@router.post("/recibos")
def emitir(request: Request, cliente_email: str = Form(...), descricao: str = Form(...),
           valor: str = Form(...), usuario: sqlite3.Row = Depends(apenas_financeiro),
           conn: sqlite3.Connection = Depends(get_db)):
    cliente = conn.execute(
        "SELECT id FROM usuarios WHERE email = ? AND papel = 'cliente'",
        (cliente_email.strip().lower(),)).fetchone()
    if cliente is None:
        raise HTTPException(status_code=422, detail="Cliente inexistente")
    try:
        centavos = parse_valor(valor)
    except ValueError:
        raise HTTPException(status_code=422, detail="Valor inválido") from None

    rid = emitir_recibo(conn, request.app.state.settings.hmac_key, cliente["id"],
                        descricao.strip()[:200], centavos, date.today().isoformat())
    request.app.state.audit.registrar(
        "recibo_emitido", "sucesso", ip=client_ip(request), usuario=usuario["email"],
        rota=request.url.path, recibo_id=rid, valor_centavos=centavos)
    return RedirectResponse("/financeiro", status_code=303)


def emitir_recibo(conn: sqlite3.Connection, key: bytes, cliente_id: int, descricao: str,
                  centavos: int, data_emissao: str) -> int:
    """Insere e assina na mesma transação (o id entra na assinatura)."""
    cur = conn.execute(
        "INSERT INTO recibos (cliente_id, descricao, valor_centavos, data_emissao, sha256, hmac) "
        "VALUES (?, ?, ?, ?, '', '')", (cliente_id, descricao, centavos, data_emissao))
    recibo = {"id": cur.lastrowid, "cliente_id": cliente_id, "descricao": descricao,
              "valor_centavos": centavos, "data_emissao": data_emissao}
    conn.execute("UPDATE recibos SET sha256 = ?, hmac = ? WHERE id = ?",
                 (integrity.sha256_hex(recibo), integrity.hmac_hex(recibo, key), cur.lastrowid))
    return cur.lastrowid


@router.get("/recibos/{rid}/verificar")
def verificar_armazenado(rid: int, request: Request,
                         usuario: sqlite3.Row = Depends(apenas_financeiro),
                         conn: sqlite3.Connection = Depends(get_db)):
    """Recalcula SHA-256 e HMAC do registro que está no banco agora."""
    r = conn.execute("SELECT * FROM recibos WHERE id = ?", (rid,)).fetchone()
    if r is None:
        raise HTTPException(status_code=404, detail="Recibo não encontrado")
    res = integrity.verificar(r, r["sha256"], r["hmac"], request.app.state.settings.hmac_key)
    request.app.state.audit.registrar(
        "verificacao_banco", _veredito(res), ip=client_ip(request), usuario=usuario["email"],
        rota=request.url.path, recibo_id=rid, **res)
    return {"recibo_id": rid, "valor_atual": brl(r["valor_centavos"]), **res,
            "veredito": _veredito(res)}


@router.post("/verificar")
def verificar_mensagem(request: Request, mensagem: dict[str, Any] = Body(...),
                       usuario: sqlite3.Row = Depends(apenas_financeiro)):
    """Verifica um comprovante recebido (JSON de /recibos/{id}/comprovante, talvez alterado)."""
    recibo = mensagem.get("recibo")
    if not isinstance(recibo, dict) or any(c not in recibo for c in integrity.CAMPOS_ASSINADOS):
        raise HTTPException(status_code=422, detail="Comprovante malformado")
    res = integrity.verificar(recibo, str(mensagem.get("sha256", "")),
                              str(mensagem.get("hmac", "")), request.app.state.settings.hmac_key)
    request.app.state.audit.registrar(
        "verificacao_mensagem", _veredito(res), ip=client_ip(request), usuario=usuario["email"],
        rota=request.url.path, recibo_id=recibo.get("id"),
        valor_centavos=recibo.get("valor_centavos"), **res)
    return {**res, "veredito": _veredito(res)}
