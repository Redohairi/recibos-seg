"""Configuração lida do ambiente. Falha na inicialização se algum segredo for fraco."""
from __future__ import annotations

import os
from dataclasses import dataclass

SEGREDOS_PROIBIDOS = {"", "troque-me", "changeme", "secret"}


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    database_path: str
    audit_log_path: str
    hmac_key: bytes
    trusted_proxy: str          # único IP cujo X-Real-IP é aceito (o nginx)
    session_ttl_min: int
    login_max_falhas: int       # por conta
    login_max_falhas_ip: int    # por IP (várias contas a partir da mesma origem)
    login_janela_s: int
    expor_docs: bool


def _hmac_key() -> bytes:
    raw = os.getenv("HMAC_KEY", "")
    if raw.lower() in SEGREDOS_PROIBIDOS:
        raise ConfigError("HMAC_KEY ausente ou com valor padrão. Rode scripts/setup.sh.")
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ConfigError("HMAC_KEY deve ser hexadecimal (openssl rand -hex 32).") from exc
    if len(key) < 32:
        raise ConfigError("HMAC_KEY precisa ter pelo menos 32 bytes (64 caracteres hex).")
    return key


def load_settings() -> Settings:
    return Settings(
        database_path=os.getenv("DATABASE_PATH", "/data/recibos.db"),
        audit_log_path=os.getenv("AUDIT_LOG_PATH", "/logs/audit.jsonl"),
        hmac_key=_hmac_key(),
        trusted_proxy=os.getenv("TRUSTED_PROXY", "10.30.2.10"),
        session_ttl_min=int(os.getenv("SESSION_TTL_MIN", "30")),
        login_max_falhas=int(os.getenv("LOGIN_MAX_FALHAS", "5")),
        login_max_falhas_ip=int(os.getenv("LOGIN_MAX_FALHAS_IP", "20")),
        login_janela_s=int(os.getenv("LOGIN_JANELA_S", "300")),
        expor_docs=os.getenv("EXPOR_DOCS", "0") == "1",
    )
