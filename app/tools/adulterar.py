"""Simula um atacante com acesso ao banco (ex.: backup vazado) alterando um recibo.

Uso (dentro do container app):
    python -m tools.adulterar --id 1 --valor 15000,00            # altera só o valor
    python -m tools.adulterar --id 1 --valor 15000,00 --recalcular-sha256
        # o atacante também recalcula o SHA-256 (não tem a chave do HMAC)
"""
from __future__ import annotations

import argparse
import os
import sqlite3

from recibos import integrity
from recibos.ui import brl, parse_valor


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", type=int, required=True)
    ap.add_argument("--valor", required=True)
    ap.add_argument("--recalcular-sha256", action="store_true")
    args = ap.parse_args()

    conn = sqlite3.connect(os.getenv("DATABASE_PATH", "/data/recibos.db"))
    conn.row_factory = sqlite3.Row
    r = conn.execute("SELECT * FROM recibos WHERE id = ?", (args.id,)).fetchone()
    if r is None:
        raise SystemExit(f"recibo {args.id} não existe")

    novo = dict(r)
    novo["valor_centavos"] = parse_valor(args.valor)
    sha = integrity.sha256_hex(novo) if args.recalcular_sha256 else r["sha256"]
    conn.execute("UPDATE recibos SET valor_centavos = ?, sha256 = ? WHERE id = ?",
                 (novo["valor_centavos"], sha, args.id))
    conn.commit()
    print(f"recibo {args.id}: {brl(r['valor_centavos'])} -> {brl(novo['valor_centavos'])}"
          f" | sha256 {'recalculado' if args.recalcular_sha256 else 'mantido'} | hmac mantido")


if __name__ == "__main__":
    main()
