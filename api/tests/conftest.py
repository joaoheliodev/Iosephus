"""Configuração comum dos testes.

Os testes marcados com `bancos` precisam de MySQL e MongoDB reais. O ./scripts/testar.sh sobe os dois com as
mesmas imagens e scripts de inicialização do docker-compose.yml, exporta as URLs e roda a suíte. Sem ele,
só os testes de unidade rodam (os outros aparecem como pulados).
"""
import os

import pytest

BANCOS = bool(os.environ.get("IOSEPHUS_TESTE_BANCOS"))

# Segredos de teste, iguais para todos os módulos: settings() é lido uma vez e fica em cache
os.environ["INGEST_API_KEY"] = "chave-de-teste-do-provedor-com-32-caracteres"
os.environ["INGEST_API_KEYS"] = "7:chave-de-teste-presa-a-organizacao-7"
os.environ["JWT_SECRET"] = "segredo-de-teste-com-tamanho-suficiente-32"
# Sem bancos, as URLs apontam para uma porta fechada: um teste de unidade que tocar o banco falha na hora
os.environ.setdefault("MYSQL_URL", "mysql+pymysql://app_soc:x@127.0.0.1:1/iosephus?charset=utf8mb4")
os.environ.setdefault("MONGO_URL", "mongodb://127.0.0.1:1/iosephus")


def pytest_collection_modifyitems(config, items):
    if BANCOS:
        return
    pular = pytest.mark.skip(reason="precisa de MySQL e MongoDB reais: rode ./scripts/testar.sh")
    for item in items:
        if "bancos" in item.keywords:
            item.add_marker(pular)


@pytest.fixture(scope="session")
def mongo_root():
    """Acesso de administrador ao MongoDB: prepara cenários e confere resultados. A API nunca usa."""
    import pymongo

    cliente = pymongo.MongoClient(os.environ["MONGO_ROOT_URL"], tz_aware=True)
    yield cliente["iosephus"]
    cliente.close()


@pytest.fixture(scope="session")
def mongo_app():
    """O MongoDB com a credencial da aplicação: o que a API consegue (e não consegue) fazer."""
    import pymongo

    cliente = pymongo.MongoClient(os.environ["MONGO_URL"], tz_aware=True)
    yield cliente.get_default_database()
    cliente.close()


@pytest.fixture(scope="session")
def mysql_root():
    from sqlalchemy import create_engine

    engine = create_engine(os.environ["MYSQL_ROOT_URL"])
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def mysql_app():
    from sqlalchemy import create_engine

    engine = create_engine(os.environ["MYSQL_URL"])
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def cliente_api():
    """A API em processo (TestClient), falando com os bancos reais pelas credenciais da aplicação."""
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as cliente:
        yield cliente
