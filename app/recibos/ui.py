"""HTML mínimo renderizado no servidor. Todo dado dinâmico passa por escape()."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
from html import escape

from fastapi.responses import HTMLResponse

CSS = """
body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#1f2328}
header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #d0d7de;margin-bottom:1rem}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #d0d7de;padding:.4rem;text-align:left}
.ok{color:#1a7f37}.falha{color:#cf222e;font-weight:600}input,button{padding:.35rem;margin:.2rem 0}
form.inline{display:inline}
"""


def brl(centavos: int) -> str:
    reais = f"{centavos / 100:,.2f}"
    return "R$ " + reais.replace(",", "X").replace(".", ",").replace("X", ".")


def parse_valor(texto: str) -> int:
    """'1.500,00' | '1500,00' | '1500.00' -> 150000 centavos."""
    t = texto.strip().replace("R$", "").strip()
    if "," in t:
        t = t.replace(".", "").replace(",", ".")
    try:
        valor = Decimal(t)
    except InvalidOperation as exc:
        raise ValueError("valor inválido") from exc
    if valor <= 0 or valor.as_tuple().exponent < -2:
        raise ValueError("valor inválido")
    return int(valor * 100)


def pagina(titulo: str, corpo: str, usuario: str | None = None, status_code: int = 200) -> HTMLResponse:
    sair = ""
    if usuario:
        sair = (f'<span>{escape(usuario)} '
                '<form class="inline" method="post" action="/logout"><button>Sair</button></form></span>')
    html = f"""<!doctype html><html lang="pt-br"><head><meta charset="utf-8">
<title>{escape(titulo)} · Recibos</title><style>{CSS}</style></head><body>
<header><h2>Produtora · Portal de Recibos</h2>{sair}</header>
<h3>{escape(titulo)}</h3>{corpo}</body></html>"""
    return HTMLResponse(html, status_code=status_code)
