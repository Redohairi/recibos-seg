"""Log de auditoria em JSON Lines (uma linha por evento) — vira evidência do Módulo 3."""
from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_lock = threading.Lock()


class AuditLog:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def registrar(self, evento: str, resultado: str, *, ip: str, usuario: str | None = None,
                  rota: str | None = None, **detalhe: Any) -> None:
        linha = json.dumps({
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "evento": evento,
            "resultado": resultado,
            "ip": ip,
            "usuario": usuario,
            "rota": rota,
            **({"detalhe": detalhe} if detalhe else {}),
        }, ensure_ascii=False)
        with _lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(linha + "\n")
        print(f"[audit] {linha}", file=sys.stderr, flush=True)
