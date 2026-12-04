"""Dados FICTÍCIOS e determinísticos para o laboratório. Só roda com o banco vazio."""
from __future__ import annotations

import os
import sqlite3

from .routes.financeiro import emitir_recibo
from .security import hash_senha

USUARIOS = [
    ("ana@cliente.local", "Ana Souza", "cliente"),
    ("bruno@cliente.local", "Bruno Lima", "cliente"),
    ("fin@produtora.local", "Financeiro", "financeiro"),
]

RECIBOS = [
    ("ana@cliente.local", "Captação de vídeo institucional (1 diária)", 150000, "2026-11-10"),
    ("ana@cliente.local", "Edição e color grading", 80000, "2026-11-18"),
    ("bruno@cliente.local", "Cobertura fotográfica de evento", 120000, "2026-11-12"),
    ("bruno@cliente.local", "Drone: imagens aéreas", 45000, "2026-11-25"),
]


def popular(conn: sqlite3.Connection, key: bytes) -> bool:
    if conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]:
        return False
    senha = os.getenv("SEED_SENHA", "Recibos@2026")
    ids: dict[str, int] = {}
    for email, nome, papel in USUARIOS:
        cur = conn.execute(
            "INSERT INTO usuarios (email, nome, senha_hash, papel) VALUES (?, ?, ?, ?)",
            (email, nome, hash_senha(senha), papel))
        ids[email] = cur.lastrowid
    for email, descricao, centavos, data in RECIBOS:
        emitir_recibo(conn, key, ids[email], descricao, centavos, data)
    conn.commit()
    return True
