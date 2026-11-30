"""Garantias que só um banco de verdade confere: validação, permissões, gatilhos, índices e expiração.

Cada processo tem a sua conta (db/mysql/02_usuarios.sh, db/mongo/01_init.js), e estes testes conferem que
ela consegue o que o processo precisa e nada além. Vários reproduzem achados da auditoria
(docs/auditoria-e-evolucao.md) que esta versão corrige: o nome do achado está no texto do teste.
"""
import secrets
import time
from datetime import datetime, timezone

import pytest
from bson import ObjectId
from pymongo.errors import DuplicateKeyError, OperationFailure, WriteError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.dominio import hash_evento, historico_integro

pytestmark = pytest.mark.bancos

ANO_2000 = datetime(2000, 1, 1, tzinfo=timezone.utc)


def _evento(**extra) -> dict:
    """Documento que passa no $jsonSchema de eventos, com o hash calculado como na ingestão."""
    agora = datetime.now(timezone.utc).replace(microsecond=0)
    doc = {"organizacao_id": 7, "coletor_id": 1, "evento_uid": secrets.token_hex(32),
           "fonte": {"tipo": "dns", "produto": "teste"}, "ocorrido_em": agora, "recebido_em": agora,
           "bruto": "q"} | extra
    return doc | {"hash_evento": hash_evento(doc)}


def _negado_mongo(acao) -> int | None:
    try:
        acao()
    except OperationFailure as erro:
        return erro.code
    return None


# ------------------------------------------------------------------ MongoDB
def test_jsonschema_recusa_evento_fora_do_formato(mongo_app):
    with pytest.raises(WriteError) as erro:
        mongo_app.eventos.insert_one({"organizacao_id": 7})
    assert erro.value.code == 121  # DocumentValidationFailure


def test_ninguem_apaga_nem_derruba_eventos(mongo_app, mongo_motor):
    for banco in (mongo_app, mongo_motor):
        assert _negado_mongo(lambda: banco.eventos.delete_one({})) == 13  # Unauthorized
        assert _negado_mongo(lambda: banco.eventos.drop()) == 13


def test_ninguem_altera_evento_gravado(mongo_app, mongo_motor, mongo_root):
    """Achado C1: com update em eventos, marcar um evento como antigo bastava para o TTL apagá-lo."""
    oid = mongo_app.eventos.insert_one(_evento()).inserted_id
    try:
        for banco in (mongo_app, mongo_motor):
            assert _negado_mongo(lambda: banco.eventos.update_one(
                {"_id": oid}, {"$set": {"recebido_em": ANO_2000}})) == 13
            assert _negado_mongo(lambda: banco.eventos.update_one(
                {"_id": oid}, {"$set": {"rede.ip_origem": "198.51.100.77"}})) == 13
    finally:
        mongo_root.eventos.delete_one({"_id": oid})


def test_ttl_apaga_evento_vencido_e_nunca_a_evidencia(mongo_root):
    vencido = mongo_root.eventos.insert_one(_evento(recebido_em=ANO_2000)).inserted_id
    copia = _evento(recebido_em=ANO_2000)
    prova = mongo_root.evidencias.insert_one({
        "evento_id": ObjectId(), "primeiro_alerta_id": ObjectId(), "evento": copia,
        "hash_evento": copia["hash_evento"], "copiada_em": ANO_2000}).inserted_id
    try:
        for _ in range(30):  # o CI roda o MongoDB com ttlMonitorSleepSecs=1
            if not mongo_root.eventos.count_documents({"_id": vencido}):
                break
            time.sleep(0.5)
        assert mongo_root.eventos.count_documents({"_id": vencido}) == 0
        assert mongo_root.evidencias.count_documents({"_id": prova}) == 1   # sem TTL: retenção estrutural
    finally:
        mongo_root.eventos.delete_many({"_id": vencido})
        mongo_root.evidencias.delete_one({"_id": prova})


def test_evidencia_so_aceita_insercao_do_motor(mongo_app, mongo_motor, mongo_root):
    copia = _evento()
    doc = {"evento_id": ObjectId(), "primeiro_alerta_id": ObjectId(), "evento": copia,
           "hash_evento": copia["hash_evento"], "copiada_em": datetime.now(timezone.utc)}
    assert _negado_mongo(lambda: mongo_app.evidencias.insert_one(dict(doc))) == 13   # a API só lê
    oid = mongo_motor.evidencias.insert_one(dict(doc)).inserted_id
    try:
        with pytest.raises(DuplicateKeyError):                                        # uma cópia por evento
            mongo_motor.evidencias.insert_one(dict(doc))
        assert _negado_mongo(lambda: mongo_motor.evidencias.update_one(
            {"_id": oid}, {"$set": {"evento.bruto": "outro"}})) == 13
        assert _negado_mongo(lambda: mongo_motor.evidencias.delete_one({"_id": oid})) == 13
    finally:
        mongo_root.evidencias.delete_one({"_id": oid})


def test_um_documento_por_ioc(mongo_root):
    with pytest.raises(DuplicateKeyError):
        mongo_root.indicadores_ameaca.insert_one({"tipo": "ipv4", "valor": "203.0.113.45"})


# ------------------------------------------------------------------ MySQL
@pytest.fixture
def incidente(mysql_root):
    """Um incidente de teste em EM_ANALISE, criado e apagado como root."""
    with mysql_root.begin() as c:
        r = c.execute(text("""
            INSERT INTO incidentes (organizacao_id, titulo, severidade, status, aberto_em,
                                    prazo_resposta, prazo_resolucao)
            VALUES (7, 'teste de permissões', 'ALTA', 'EM_ANALISE', UTC_TIMESTAMP(),
                    UTC_TIMESTAMP(), UTC_TIMESTAMP())"""))
        incidente_id = r.lastrowid
    yield incidente_id
    with mysql_root.begin() as c:
        c.execute(text("DELETE FROM incidente_historico WHERE incidente_id = :i"), {"i": incidente_id})
        c.execute(text("DELETE FROM incidentes WHERE id = :i"), {"i": incidente_id})


def _erro_mysql(engine, sql: str, **parametros) -> int | None:
    """Código do erro do MySQL, ou None se o comando passou."""
    try:
        with engine.begin() as c:
            c.execute(text(sql), parametros)
    except DBAPIError as erro:
        return erro.orig.args[0]
    return None


def test_ninguem_apaga_evidencia_nem_historico(mysql_app, mysql_motor):
    for engine in (mysql_app, mysql_motor):
        assert _erro_mysql(engine, "DELETE FROM incidente_evidencia") == 1142
        assert _erro_mysql(engine, "DELETE FROM incidente_historico") == 1142
        assert _erro_mysql(engine, "UPDATE incidente_evidencia SET hash_sha256 = REPEAT('0', 64)") == 1142


def test_so_a_conta_admin_troca_senha(mysql_app, mysql_motor, mysql_admin):
    """Achado C4: com a credencial da API, trocar o hash do ADMIN dava acesso de ADMIN."""
    trocar = "UPDATE usuarios SET senha_hash = '!' WHERE email = 'admin@iosephus.local'"
    assert _erro_mysql(mysql_app, trocar) == 1143     # a API só atualiza a coluna mfa_ultimo_passo
    assert _erro_mysql(mysql_motor, trocar) == 1142   # o motor nem isso
    assert _erro_mysql(mysql_admin, trocar) is None
    assert _erro_mysql(mysql_admin, "UPDATE usuarios SET ativo = 0 WHERE id = 6") == 1143  # só a coluna da senha


def test_cli_troca_senha_com_a_conta_admin(como_admin, mysql_root, monkeypatch):
    from app import cli

    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "senha-de-teste-bem-longa")
    with como_admin():
        cli.definir_senha("analista3@iosephus.local")
    with mysql_root.connect() as c:
        h = c.execute(text("SELECT senha_hash FROM usuarios WHERE email = 'analista3@iosephus.local'")).scalar()
    assert h.startswith("$argon2id$")


def test_historico_nao_aceita_data_retroativa(mysql_app, mysql_root, incidente):
    """Achado C5: a aplicação escolhia a data (e o autor) de cada linha do histórico."""
    with mysql_app.begin() as c:
        c.execute(text("""
            INSERT INTO incidente_historico (incidente_id, usuario_id, status_novo, comentario, registrado_em)
            VALUES (:i, 6, 'EM_ANALISE', 'retroativo', '2020-01-01 00:00:00')"""), {"i": incidente})
    with mysql_root.connect() as c:
        ano = c.execute(text("SELECT YEAR(registrado_em) FROM incidente_historico WHERE incidente_id = :i"),
                        {"i": incidente}).scalar()
    assert ano == datetime.now(timezone.utc).year


def test_historico_encadeado_denuncia_alteracao_e_remocao(mysql_app, mysql_root, incidente):
    linhas = [(None, "EM_ANALISE", "Incidente assumido"), ("EM_ANALISE", "CONTIDO", "Porta 3389 fechada, 'ok'"),
              ("CONTIDO", "ERRADICADO", "Conta desativada e senha trocada")]
    for anterior, novo, comentario in linhas:
        with mysql_app.begin() as c:
            c.execute(text("""
                INSERT INTO incidente_historico (incidente_id, usuario_id, status_anterior, status_novo, comentario)
                VALUES (:i, 5, :a, :n, :c)"""), {"i": incidente, "a": anterior, "n": novo, "c": comentario})

    def cadeia():
        with mysql_root.connect() as c:
            return c.execute(text("SELECT * FROM incidente_historico WHERE incidente_id = :i ORDER BY id"),
                             {"i": incidente}).all()

    assert historico_integro(cadeia())                        # recalculada fora do banco, confere
    with mysql_root.begin() as c:                              # quem tem root no banco reescreve uma linha
        c.execute(text("UPDATE incidente_historico SET comentario = 'Falso positivo' "
                       "WHERE incidente_id = :i AND status_novo = 'CONTIDO'"), {"i": incidente})
    assert not historico_integro(cadeia())
    with mysql_root.begin() as c:
        c.execute(text("DELETE FROM incidente_historico WHERE incidente_id = :i AND status_novo = 'CONTIDO'"),
                  {"i": incidente})
    assert not historico_integro(cadeia())


def test_incidente_nao_muda_de_cliente(mysql_app, mysql_root, incidente):
    """Achado C6: a conta da API reescrevia qualquer coluna, e o incidente sumia do painel do cliente."""
    mudar = "UPDATE incidentes SET organizacao_id = 1 WHERE id = :i"
    assert _erro_mysql(mysql_app, mudar, i=incidente) == 1143     # a API não tem UPDATE nessa coluna
    assert _erro_mysql(mysql_root, mudar, i=incidente) == 1644    # e o gatilho barra até o root
    assert _erro_mysql(mysql_app, "UPDATE incidentes SET severidade = 'BAIXA' WHERE id = :i", i=incidente) == 1143


def test_status_do_incidente_so_avanca(mysql_app, incidente):
    assert _erro_mysql(mysql_app, "UPDATE incidentes SET status = 'ABERTO' WHERE id = :i", i=incidente) == 1644
    assert _erro_mysql(mysql_app, "UPDATE incidentes SET status = 'CONTIDO' WHERE id = :i", i=incidente) is None


def test_motor_nao_altera_incidente(mysql_motor, incidente):
    assert _erro_mysql(mysql_motor, "UPDATE incidentes SET titulo = 'x' WHERE id = :i", i=incidente) == 1142


def test_processo_recusa_banco_de_outra_versao(mysql_root, mongo_root):
    from app import db

    with mysql_root.begin() as c:
        c.execute(text("UPDATE schema_versao SET versao = 1"))
    try:
        with pytest.raises(db.SchemaDesatualizado, match="docker compose down -v"):
            db.verificar_schema()
    finally:
        with mysql_root.begin() as c:
            c.execute(text("UPDATE schema_versao SET versao = :v"), {"v": db.SCHEMA_VERSAO})
    db.verificar_schema()
