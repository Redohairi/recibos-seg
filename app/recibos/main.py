"""Ponto de entrada: monta o app, cria o esquema e popula o banco no primeiro start."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import HTTPException
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import db, seed
from .audit import AuditLog
from .config import load_settings
from .routes import auth, financeiro, recibos
from .security import LoginRateLimiter
from .ui import pagina


def create_app() -> FastAPI:
    settings = load_settings()  # falha aqui se HMAC_KEY for fraca

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db.init_schema(settings.database_path)
        conn = db.connect(settings.database_path)
        try:
            if seed.popular(conn, settings.hmac_key):
                print("[seed] banco populado com dados fictícios", flush=True)
        finally:
            conn.close()
        yield

    docs = "/docs" if settings.expor_docs else None
    app = FastAPI(title="Portal de Recibos", lifespan=lifespan, docs_url=docs,
                  redoc_url=None, openapi_url="/openapi.json" if docs else None)
    app.state.settings = settings
    app.state.audit = AuditLog(settings.audit_log_path)
    app.state.limite_conta = LoginRateLimiter(settings.login_max_falhas, settings.login_janela_s)
    app.state.limite_ip = LoginRateLimiter(settings.login_max_falhas_ip, settings.login_janela_s)

    @app.middleware("http")
    async def cabecalhos_seguranca(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.exception_handler(StarletteHTTPException)
    async def erro_http(request: Request, exc: HTTPException):
        if "text/html" in request.headers.get("accept", ""):
            if exc.status_code == 401:
                return RedirectResponse("/login", status_code=303)
            return pagina(f"Erro {exc.status_code}", f"<p>{exc.detail}</p>",
                          status_code=exc.status_code)
        return JSONResponse({"erro": exc.detail}, status_code=exc.status_code)

    @app.get("/")
    def raiz():
        return RedirectResponse("/recibos", status_code=303)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    app.include_router(auth.router)
    app.include_router(recibos.router)
    app.include_router(financeiro.router)
    return app


app = create_app()
