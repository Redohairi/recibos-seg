"""Autenticação, sessões, controle de acesso (RBAC) e limite de tentativas de login."""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request

from .db import get_db

COOKIE_SESSAO = "sessao"

# Argon2id com os parâmetros padrão da biblioteca (RFC 9106, perfil de baixa memória).
_ph = PasswordHasher()
# Hash de uma senha qualquer: usado quando o e-mail não existe, para que o tempo
# de resposta não revele se a conta existe (enumeração de usuários).
_HASH_FICTICIO = _ph.hash(secrets.token_hex(16))


# ---------------------------------------------------------------- senhas
def hash_senha(senha: str) -> str:
    return _ph.hash(senha)


def verificar_senha(senha_hash: str | None, senha: str) -> bool:
    try:
        return _ph.verify(senha_hash or _HASH_FICTICIO, senha) and senha_hash is not None
    except (VerificationError, InvalidHashError):
        return False


# ---------------------------------------------------------------- IP do cliente
def client_ip(request: Request) -> str:
    """O app só enxerga o nginx. X-Real-IP só é aceito quando vem do proxy confiável."""
    peer = request.client.host if request.client else "?"
    if peer == request.app.state.settings.trusted_proxy:
        return request.headers.get("x-real-ip", peer)
    return peer


# ---------------------------------------------------------------- rate limit
class LoginRateLimiter:
    """Janela deslizante em memória. Suficiente para 1 worker; em produção iria para o Redis."""

    def __init__(self, max_falhas: int, janela_s: int) -> None:
        self.max_falhas = max_falhas
        self.janela_s = janela_s
        self._falhas: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _limpar(self, chave: str, agora: float) -> deque[float]:
        fila = self._falhas[chave]
        while fila and agora - fila[0] > self.janela_s:
            fila.popleft()
        return fila

    def bloqueado(self, *chaves: str) -> bool:
        agora = time.monotonic()
        with self._lock:
            return any(len(self._limpar(c, agora)) >= self.max_falhas for c in chaves)

    def registrar_falha(self, *chaves: str) -> None:
        agora = time.monotonic()
        with self._lock:
            for c in chaves:
                self._limpar(c, agora).append(agora)

    def resetar(self, *chaves: str) -> None:
        with self._lock:
            for c in chaves:
                self._falhas.pop(c, None)


# ---------------------------------------------------------------- sessões
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def criar_sessao(conn: sqlite3.Connection, usuario_id: int, ttl_min: int) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessoes (token_hash, usuario_id, expira_em) VALUES (?, ?, ?)",
        (_hash_token(token), usuario_id, int(time.time()) + ttl_min * 60),
    )
    return token


def encerrar_sessao(conn: sqlite3.Connection, token: str | None) -> None:
    if token:
        conn.execute("DELETE FROM sessoes WHERE token_hash = ?", (_hash_token(token),))


def _usuario_da_sessao(conn: sqlite3.Connection, token: str | None) -> sqlite3.Row | None:
    if not token:
        return None
    return conn.execute(
        """SELECT u.id, u.email, u.nome, u.papel FROM sessoes s
           JOIN usuarios u ON u.id = s.usuario_id
           WHERE s.token_hash = ? AND s.expira_em > ?""",
        (_hash_token(token), int(time.time())),
    ).fetchone()


# ---------------------------------------------------------------- dependências
def usuario_atual(request: Request, conn: sqlite3.Connection = Depends(get_db)) -> sqlite3.Row:
    usuario = _usuario_da_sessao(conn, request.cookies.get(COOKIE_SESSAO))
    if usuario is None:
        request.app.state.audit.registrar(
            "acesso_sem_sessao", "negado", ip=client_ip(request), rota=request.url.path)
        raise HTTPException(status_code=401, detail="Autenticação necessária")
    return usuario


def exigir_papel(papel: str) -> Callable[..., sqlite3.Row]:
    """RBAC: aplicado como dependência do router inteiro, então nenhuma rota nova fica de fora."""

    def _dep(request: Request, usuario: sqlite3.Row = Depends(usuario_atual)) -> sqlite3.Row:
        if usuario["papel"] != papel:
            request.app.state.audit.registrar(
                "acesso_sem_permissao", "negado", ip=client_ip(request),
                usuario=usuario["email"], rota=request.url.path, papel_exigido=papel)
            raise HTTPException(status_code=403, detail="Acesso restrito ao financeiro")
        return usuario

    return _dep
