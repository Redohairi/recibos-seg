"""Login e logout."""
from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from ..db import get_db
from ..security import (COOKIE_SESSAO, client_ip, criar_sessao, encerrar_sessao,
                        verificar_senha)
from ..ui import pagina

router = APIRouter()

FORM_LOGIN = """
<form method="post" action="/login">
  <label>E-mail<br><input name="email" type="email" required autofocus></label><br>
  <label>Senha<br><input name="senha" type="password" required></label><br>
  <button>Entrar</button>
</form>"""


@router.get("/login")
def form_login():
    return pagina("Entrar", FORM_LOGIN)


@router.post("/login")
def login(request: Request, email: str = Form(...), senha: str = Form(...),
          conn: sqlite3.Connection = Depends(get_db)):
    state = request.app.state
    ip = client_ip(request)
    email = email.strip().lower()
    conta, origem = f"conta:{email}", f"ip:{ip}"

    if state.limite_conta.bloqueado(conta) or state.limite_ip.bloqueado(origem):
        state.audit.registrar("login", "bloqueado_rate_limit", ip=ip, usuario=email, rota="/login")
        return pagina("Muitas tentativas", "<p>Tente novamente em alguns minutos.</p>",
                      status_code=429)

    usuario = conn.execute(
        "SELECT id, email, senha_hash, papel FROM usuarios WHERE email = ?", (email,)).fetchone()
    senha_ok = verificar_senha(usuario["senha_hash"] if usuario else None, senha)

    if not senha_ok:
        state.limite_conta.registrar_falha(conta)
        state.limite_ip.registrar_falha(origem)
        state.audit.registrar("login", "falha", ip=ip, usuario=email, rota="/login")
        # Mensagem idêntica para e-mail inexistente e senha errada.
        return pagina("Entrar", '<p class="falha">E-mail ou senha inválidos.</p>' + FORM_LOGIN,
                      status_code=401)

    # Sucesso zera só a conta: o contador por IP não pode ser "limpo" logando na própria conta.
    state.limite_conta.resetar(conta)
    token = criar_sessao(conn, usuario["id"], state.settings.session_ttl_min)
    state.audit.registrar("login", "sucesso", ip=ip, usuario=email, rota="/login",
                          papel=usuario["papel"])

    destino = "/financeiro" if usuario["papel"] == "financeiro" else "/recibos"
    resp = RedirectResponse(destino, status_code=303)
    resp.set_cookie(
        COOKIE_SESSAO, token,
        max_age=state.settings.session_ttl_min * 60,
        httponly=True,
        samesite="strict",
        # Secure só quando o nginx avisa que a conexão original foi HTTPS;
        # no Módulo 1 (HTTP) o cookie trafega em claro, que é justamente a demonstração.
        secure=request.headers.get("x-forwarded-proto") == "https",
    )
    return resp


@router.post("/logout")
def logout(request: Request, conn: sqlite3.Connection = Depends(get_db)):
    encerrar_sessao(conn, request.cookies.get(COOKIE_SESSAO))
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(COOKIE_SESSAO)
    return resp
