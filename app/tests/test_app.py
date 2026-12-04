"""Testes do app sem Docker: pytest app/tests (rodar de dentro de app/)."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

SENHA = "Recibos@2026"


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    monkeypatch.setenv("HMAC_KEY", secrets.token_hex(32))
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "r.db"))
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("TRUSTED_PROXY", "testclient")
    from recibos.main import create_app
    return create_app(), tmp_path


def cliente(app, email=None):
    c = TestClient(app, follow_redirects=False)
    c.__enter__()
    if email:
        r = c.post("/login", data={"email": email, "senha": SENHA})
        assert r.status_code == 303, r.text
    return c


def test_segredo_fraco_aborta(monkeypatch):
    monkeypatch.setenv("HMAC_KEY", "troque-me")
    from recibos.config import ConfigError, load_settings
    with pytest.raises(ConfigError):
        load_settings()


def test_autenticacao(app_env):
    app, _ = app_env
    c = cliente(app)
    assert c.get("/recibos").status_code == 401
    assert c.post("/login", data={"email": "ana@cliente.local", "senha": "x"}).status_code == 401
    assert c.post("/login", data={"email": "naoexiste@x", "senha": "x"}).status_code == 401
    r = c.post("/login", data={"email": "ana@cliente.local", "senha": SENHA})
    assert r.status_code == 303 and r.headers["location"] == "/recibos"
    assert "httponly" in r.headers["set-cookie"].lower()
    assert c.get("/recibos").status_code == 200


def test_rbac_e_idor(app_env):
    app, tmp = app_env
    ana = cliente(app, "ana@cliente.local")
    assert ana.get("/financeiro").status_code == 403
    assert ana.post("/financeiro/verificar", json={}).status_code == 403
    assert ana.get("/recibos/1/comprovante").status_code == 200
    assert ana.get("/recibos/3/comprovante").status_code == 404   # recibo do Bruno
    fin = cliente(app, "fin@produtora.local")
    assert fin.get("/financeiro").status_code == 200
    eventos = [json.loads(l)["evento"] for l in (tmp / "audit.jsonl").read_text().splitlines()]
    assert "acesso_sem_permissao" in eventos and "tentativa_idor" in eventos


def test_hmac_mensagem(app_env):
    app, _ = app_env
    msg = cliente(app, "ana@cliente.local").get("/recibos/1/comprovante").json()
    fin = cliente(app, "fin@produtora.local")
    assert fin.post("/financeiro/verificar", json=msg).json()["veredito"] == "ÍNTEGRO"
    msg["recibo"]["valor_centavos"] = 1500000
    r = fin.post("/financeiro/verificar", json=msg).json()
    assert r["veredito"] == "ADULTERADO" and not r["sha256_ok"]
    # atacante recalcula o SHA-256 (sem chave): hash passa, HMAC não
    from recibos import integrity
    msg["sha256"] = integrity.sha256_hex(msg["recibo"])
    r = fin.post("/financeiro/verificar", json=msg).json()
    assert r["sha256_ok"] and not r["hmac_ok"] and r["veredito"] == "ADULTERADO"


def test_hmac_banco(app_env):
    app, tmp = app_env
    fin = cliente(app, "fin@produtora.local")
    assert fin.get("/financeiro/recibos/1/verificar").json()["veredito"] == "ÍNTEGRO"
    env = {**os.environ, "DATABASE_PATH": str(tmp / "r.db")}
    subprocess.run([sys.executable, "-m", "tools.adulterar", "--id", "1", "--valor", "15000,00",
                    "--recalcular-sha256"], check=True, env=env, cwd=Path(__file__).parents[1])
    r = fin.get("/financeiro/recibos/1/verificar").json()
    assert r["sha256_ok"] and not r["hmac_ok"] and r["valor_atual"] == "R$ 15.000,00"


def test_emitir(app_env):
    app, _ = app_env
    fin = cliente(app, "fin@produtora.local")
    r = fin.post("/financeiro/recibos", data={"cliente_email": "ana@cliente.local",
                                              "descricao": "Teste", "valor": "1.234,56"})
    assert r.status_code == 303
    assert fin.get("/financeiro/recibos/5/verificar").json()["veredito"] == "ÍNTEGRO"


def test_rate_limit_e_x_real_ip(app_env):
    app, tmp = app_env
    c = cliente(app)
    h = {"X-Real-IP": "10.30.1.66"}
    codigos = [c.post("/login", data={"email": "bruno@cliente.local", "senha": "errada"},
                      headers=h).status_code for _ in range(6)]
    assert codigos == [401] * 5 + [429]
    # mesmo com a senha certa, a conta segue bloqueada na janela
    assert c.post("/login", data={"email": "bruno@cliente.local", "senha": SENHA},
                  headers=h).status_code == 429
    ultimo = json.loads((tmp / "audit.jsonl").read_text().splitlines()[-1])
    assert ultimo["ip"] == "10.30.1.66"
