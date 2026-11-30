"""Configuração comum dos testes.

Os testes marcados com `bancos` precisam de MySQL e MongoDB reais. O ./scripts/testar.sh sobe os dois com as
mesmas imagens e scripts de inicialização do docker-compose.yml, exporta as URLs e roda a suíte. Sem ele,
só os testes de unidade rodam (os outros aparecem como pulados).
"""
import os
from contextlib import contextmanager

import pytest

BANCOS = bool(os.environ.get("IOSEPHUS_TESTE_BANCOS"))

# Segredos de teste, iguais para todos os módulos: settings() é lido uma vez e fica em cache
os.environ["JWT_SECRET"] = "segredo-de-teste-com-tamanho-suficiente-32"
os.environ["MFA_CHAVE"] = "dGVzdGUtZGEtY2hhdmUtZmVybmV0LTMyLWJ5dGVzISE="   # 32 bytes, só para teste
# O segundo fator obrigatório é testado em test_auth.py, com relógio controlado; no resto da suíte, as
# contas entram só com senha (cada código TOTP vale uma vez, e os testes fazem vários logins por segundo)
os.environ["MFA_OBRIGATORIO"] = "false"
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


def _engine(variavel: str):
    from sqlalchemy import create_engine

    engine = create_engine(os.environ[variavel])
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def mysql_app():
    """A conta da API (ios_api)."""
    yield from _engine("MYSQL_URL")


@pytest.fixture(scope="session")
def mysql_motor():
    yield from _engine("MYSQL_MOTOR_URL")


@pytest.fixture(scope="session")
def mysql_admin():
    yield from _engine("MYSQL_ADMIN_URL")


@pytest.fixture(scope="session")
def mongo_motor():
    import pymongo

    cliente = pymongo.MongoClient(os.environ["MONGO_MOTOR_URL"], tz_aware=True)
    yield cliente.get_default_database()
    cliente.close()


@contextmanager
def _credenciais(mysql_url: str, mongo_url: str | None = None):
    """Troca as conexões do app.db durante o bloco: o teste roda o código de um processo com a conta dele."""
    import pymongo

    from app import db

    antes = (db._engine, db._mongo)
    engine = db.criar_engine(mysql_url)
    cliente = pymongo.MongoClient(mongo_url, tz_aware=True, serverSelectionTimeoutMS=5000) if mongo_url else None
    db._engine, db._mongo = engine, (cliente.get_default_database() if cliente else None)
    try:
        yield
    finally:
        engine.dispose()
        if cliente:
            cliente.close()
        db._engine, db._mongo = antes


@pytest.fixture
def como_motor():
    """with como_motor(): motor.correlacionar()  # com a conta do motor, como no container dele"""
    return lambda: _credenciais(os.environ["MYSQL_MOTOR_URL"], os.environ["MONGO_MOTOR_URL"])


@pytest.fixture
def como_admin():
    return lambda: _credenciais(os.environ["MYSQL_ADMIN_URL"])


@pytest.fixture(scope="session")
def cliente_api():
    """A API em processo (TestClient), falando com os bancos reais pelas credenciais da aplicação."""
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as cliente:
        yield cliente


@pytest.fixture(scope="session")
def novo_coletor():
    """novo_coletor(7) -> chave de um coletor novo da organização 7, criado com a conta de administração."""
    from itertools import count

    from app import coletores

    numero = count(1)

    def criar(organizacao_id: int = 7, dias: int | None = None) -> str:
        with _credenciais(os.environ["MYSQL_ADMIN_URL"]):
            return coletores.criar(organizacao_id, f"teste-{next(numero)}", dias)
    return criar


@pytest.fixture
def limites_limpos(mongo_root):
    """Zera os contadores do limitador compartilhado antes e depois do teste."""
    mongo_root.limites.delete_many({})
    yield
    mongo_root.limites.delete_many({})
