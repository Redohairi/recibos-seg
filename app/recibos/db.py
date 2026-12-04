"""Acesso ao SQLite. Uma conexão por requisição; esquema criado na inicialização."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

from fastapi import Request

SCHEMA = """
CREATE TABLE IF NOT EXISTS usuarios (
    id          INTEGER PRIMARY KEY,
    email       TEXT NOT NULL UNIQUE,
    nome        TEXT NOT NULL,
    senha_hash  TEXT NOT NULL,
    papel       TEXT NOT NULL CHECK (papel IN ('cliente', 'financeiro'))
);

CREATE TABLE IF NOT EXISTS recibos (
    id              INTEGER PRIMARY KEY,
    cliente_id      INTEGER NOT NULL REFERENCES usuarios(id),
    descricao       TEXT NOT NULL,
    valor_centavos  INTEGER NOT NULL CHECK (valor_centavos > 0),
    data_emissao    TEXT NOT NULL,
    sha256          TEXT NOT NULL,   -- hash sem chave (contraexemplo didático)
    hmac            TEXT NOT NULL    -- HMAC-SHA256 com HMAC_KEY
);

CREATE TABLE IF NOT EXISTS sessoes (
    token_hash  TEXT PRIMARY KEY,    -- só o SHA-256 do token fica no banco
    usuario_id  INTEGER NOT NULL REFERENCES usuarios(id),
    expira_em   INTEGER NOT NULL
);
"""


def connect(path: str) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_schema(path: str) -> None:
    with connect(path) as conn:
        conn.executescript(SCHEMA)


def get_db(request: Request) -> Iterator[sqlite3.Connection]:
    conn = connect(request.app.state.settings.database_path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()
