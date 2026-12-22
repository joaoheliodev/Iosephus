import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from . import auth, incidentes, ingestao, projetos
from .config import settings
from .db import mongo, mysql, utc, verificar_schema
from .limites import LimiteDeCorpo

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("iosephus")
ESTATICO = Path(__file__).parent / "static"


@asynccontextmanager
async def ciclo_de_vida(app: FastAPI):
    # Segredo vazio ou curto derruba a subida aqui, não na primeira requisição. O motor roda em outro
    # processo (python -m app.worker): esta API só atende requisições.
    settings().exigir_segredos_da_api()
    verificar_schema()
    yield


# A documentação interativa descreve cada rota e cada campo: só no laboratório, com API_DOCS=true (achado S8)
_docs = settings().api_docs
app = FastAPI(title="Iosephus SOC", version="0.2.0", lifespan=ciclo_de_vida,
              docs_url="/api/docs" if _docs else None, openapi_url="/api/openapi.json" if _docs else None,
              redoc_url=None)
app.include_router(auth.router)
app.include_router(ingestao.router)
app.include_router(incidentes.router)
app.include_router(projetos.router)
app.add_middleware(LimiteDeCorpo)  # antes do middleware abaixo: o 413 também leva os cabeçalhos


@app.middleware("http")
async def cabecalhos_de_seguranca(request: Request, call_next):
    resposta = await call_next(request)
    # Caminho que o roteador usou. request.url é remontado a partir do Host, que o cliente controla
    caminho = request.scope["path"]
    resposta.headers["X-Content-Type-Options"] = "nosniff"
    resposta.headers["X-Frame-Options"] = "DENY"
    resposta.headers["Referrer-Policy"] = "no-referrer"
    if caminho.startswith("/api/"):  # token, incidentes e evidências não ficam em cache
        resposta.headers["Cache-Control"] = "no-store"
    if not (caminho == "/api/docs" or caminho.startswith("/api/docs/")):
        resposta.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'none'")
    return resposta


def _estado_dos_bancos() -> dict:
    estado = {}
    try:
        with mysql().connect() as c:
            c.execute(text("SELECT 1"))
        estado["mysql"] = "ok"
    except Exception:
        estado["mysql"] = "erro"
    try:
        mongo().command("ping")
        estado["mongodb"] = "ok"
    except Exception:
        estado["mongodb"] = "erro"
    return estado


@app.get("/api/vivo", tags=["infra"])
def vivo():
    """O processo responde. Não olha os bancos: diz só se vale a pena reiniciar o processo."""
    return {"ok": True}


@app.get("/api/pronto", tags=["infra"])
def pronto():
    """Os dois bancos respondem, então a API pode receber tráfego. 503 se algum cair."""
    estado = _estado_dos_bancos()
    return JSONResponse(estado, status_code=200 if set(estado.values()) == {"ok"} else 503)


@app.get("/api/saude", tags=["infra"])
def saude():
    """Bancos e motor. 503 se um banco cair; um motor parado aparece em "motor", sem derrubar a API."""
    estado = _estado_dos_bancos()
    situacao = {"ultimo_ciclo": None, "atrasado": True}
    if estado["mongodb"] == "ok":
        batimento = mongo().motor_estado.find_one({"_id": "batimento"})
        if batimento:
            idade = (datetime.now(timezone.utc) - utc(batimento["em"])).total_seconds()
            situacao = {"ultimo_ciclo": utc(batimento["em"]),
                        "atrasado": idade > 3 * settings().correlacao_intervalo_s}
    codigo = 200 if estado["mysql"] == estado["mongodb"] == "ok" else 503
    return JSONResponse(jsonable_encoder(estado | {"motor": situacao}), status_code=codigo)


app.mount("/static", StaticFiles(directory=ESTATICO), name="static")


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(ESTATICO / "index.html")
