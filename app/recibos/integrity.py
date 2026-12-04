"""Integridade dos recibos.

Dois mecanismos lado a lado, de propósito:
- SHA-256 puro: detecta erro acidental, mas quem altera o recibo também recalcula o hash.
- HMAC-SHA256: só quem tem HMAC_KEY consegue gerar uma etiqueta válida.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Mapping

CAMPOS_ASSINADOS = ("id", "cliente_id", "descricao", "valor_centavos", "data_emissao")


def canonical(recibo: Mapping[str, Any]) -> bytes:
    """Serialização determinística: mesmos campos, mesma ordem, sem espaços."""
    dados = {campo: recibo[campo] for campo in CAMPOS_ASSINADOS}
    return json.dumps(dados, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(recibo: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(recibo)).hexdigest()


def hmac_hex(recibo: Mapping[str, Any], key: bytes) -> str:
    return hmac.new(key, canonical(recibo), hashlib.sha256).hexdigest()


def verificar(recibo: Mapping[str, Any], sha256: str, etiqueta: str, key: bytes) -> dict[str, bool]:
    return {
        "sha256_ok": hmac.compare_digest(sha256_hex(recibo), sha256 or ""),
        "hmac_ok": hmac.compare_digest(hmac_hex(recibo, key), etiqueta or ""),
    }
