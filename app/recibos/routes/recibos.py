"""Área do cliente: cada um vê apenas os próprios recibos."""
from __future__ import annotations

import sqlite3
from html import escape

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from ..db import get_db
from ..integrity import CAMPOS_ASSINADOS
from ..security import client_ip, usuario_atual
from ..ui import brl, pagina

router = APIRouter(prefix="/recibos")


def _recibo_do_usuario(request: Request, conn: sqlite3.Connection, rid: int,
                       usuario: sqlite3.Row) -> sqlite3.Row:
    """Busca filtrando pelo dono. Recibo de outro cliente é tratado como inexistente (anti-IDOR)."""
    recibo = conn.execute(
        "SELECT * FROM recibos WHERE id = ? AND cliente_id = ?", (rid, usuario["id"])).fetchone()
    if recibo is None:
        existe = conn.execute("SELECT 1 FROM recibos WHERE id = ?", (rid,)).fetchone()
        if existe:
            request.app.state.audit.registrar(
                "tentativa_idor", "negado", ip=client_ip(request),
                usuario=usuario["email"], rota=request.url.path, recibo_id=rid)
        raise HTTPException(status_code=404, detail="Recibo não encontrado")
    return recibo


@router.get("")
def listar(usuario: sqlite3.Row = Depends(usuario_atual),
           conn: sqlite3.Connection = Depends(get_db)):
    if usuario["papel"] == "financeiro":
        return RedirectResponse("/financeiro", status_code=303)
    linhas = conn.execute(
        "SELECT id, descricao, valor_centavos, data_emissao FROM recibos "
        "WHERE cliente_id = ? ORDER BY id", (usuario["id"],)).fetchall()
    corpo = "<table><tr><th>Nº</th><th>Descrição</th><th>Valor</th><th>Emissão</th><th></th></tr>"
    for r in linhas:
        corpo += (f"<tr><td>{r['id']}</td><td>{escape(r['descricao'])}</td>"
                  f"<td>{brl(r['valor_centavos'])}</td><td>{r['data_emissao']}</td>"
                  f"<td><a href='/recibos/{r['id']}/comprovante'>comprovante (JSON)</a></td></tr>")
    corpo += "</table>"
    return pagina("Meus recibos", corpo, usuario["email"])


@router.get("/{rid}/comprovante")
def comprovante(rid: int, request: Request, usuario: sqlite3.Row = Depends(usuario_atual),
                conn: sqlite3.Connection = Depends(get_db)):
    """Comprovante digital: os campos assinados + a etiqueta HMAC emitida pelo financeiro.

    O cliente pode repassar esse JSON a terceiros; o financeiro valida em /financeiro/verificar.
    """
    recibo = _recibo_do_usuario(request, conn, rid, usuario)
    return {
        "recibo": {campo: recibo[campo] for campo in CAMPOS_ASSINADOS},
        "valor_formatado": brl(recibo["valor_centavos"]),
        "sha256": recibo["sha256"],
        "hmac": recibo["hmac"],
    }
