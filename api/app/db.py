"""Conexões. MySQL guarda decisões; MongoDB guarda fatos brutos."""
from datetime import datetime, timezone
from decimal import Decimal

from pymongo import MongoClient
from pymongo.database import Database
from pymongo.errors import OperationFailure
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import DBAPIError

from .config import settings

_engine: Engine | None = None
_mongo: Database | None = None

# Versão que este código espera dos dois bancos (db/mysql/01_schema.sql e db/mongo/01_init.js)
SCHEMA_VERSAO = 3


class SchemaDesatualizado(RuntimeError):
    """O banco é de outra versão do Iosephus: o processo recusa subir em vez de errar no meio do caminho."""


def _desatualizado(encontrado) -> SchemaDesatualizado:
    return SchemaDesatualizado(
        f"o banco é de outra versão do Iosephus (schema {encontrado}, este código espera {SCHEMA_VERSAO}). "
        "Os dados de demonstração não migram: recrie os volumes com `docker compose down -v` "
        "(veja \"Atualizar de uma versão anterior\" no README).")


def criar_engine(url: str) -> Engine:
    return create_engine(url, pool_pre_ping=True, pool_recycle=3600,
                         connect_args={"init_command": "SET time_zone = '+00:00'"})  # tudo em UTC


def mysql() -> Engine:
    global _engine
    if _engine is None:
        _engine = criar_engine(settings().mysql_url)
    return _engine


def mongo() -> Database:
    global _mongo
    if _mongo is None:
        if not settings().mongo_url:
            raise RuntimeError("MONGO_URL não definido para este processo")
        cliente = MongoClient(settings().mongo_url, tz_aware=True, serverSelectionTimeoutMS=5000)
        _mongo = cliente[settings().mongo_db]
    return _mongo


def verificar_schema(mongo_tambem: bool = True) -> None:
    """Chamado na subida da API, do motor e da CLI.

    Um banco criado por outra versão aparece de três jeitos: a conta deste processo não existe (1045),
    a tabela schema_versao não existe (1146) ou a versão gravada é outra.
    """
    try:
        with mysql().connect() as c:
            versao = c.execute(text("SELECT MAX(versao) FROM schema_versao")).scalar()
    except DBAPIError as erro:
        if erro.orig is not None and erro.orig.args and erro.orig.args[0] in (1045, 1142, 1146):
            raise _desatualizado("anterior") from None
        raise
    if versao != SCHEMA_VERSAO:
        raise _desatualizado(versao)
    if mongo_tambem:
        try:
            meta = mongo().meta.find_one({"_id": "schema"})
        except OperationFailure as erro:
            if erro.code in (13, 18):  # sem permissão / conta inexistente
                raise _desatualizado("anterior") from None
            raise
        if not meta or meta.get("versao") != SCHEMA_VERSAO:
            raise _desatualizado((meta or {}).get("versao", "anterior"))


def utc(dt: datetime | None) -> datetime | None:
    """O MySQL devolve DATETIME sem fuso; aqui tudo é UTC."""
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def linha(row) -> dict:
    """Converte uma linha do SQLAlchemy em dict pronto para JSON."""
    saida = {}
    for chave, valor in row._mapping.items():
        if isinstance(valor, datetime):
            valor = utc(valor)
        elif isinstance(valor, Decimal):
            valor = float(valor)
        saida[chave] = valor
    return saida
