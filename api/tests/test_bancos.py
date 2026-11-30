"""Garantias que só um banco de verdade confere: validação, permissões, índices e expiração.

Os testes marcados com xfail(strict=True) reproduzem achados da auditoria (docs/auditoria-e-evolucao.md)
que ainda estão abertos. Eles falham hoje de propósito; quando a correção entrar, passam, e o strict faz o
pytest acusar o xfail que sobrou, para o marcador ser retirado junto com a correção.
"""
import time
from datetime import datetime, timezone

import pytest
from pymongo.errors import DuplicateKeyError, OperationFailure, WriteError
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

pytestmark = pytest.mark.bancos

ANO_2000 = datetime(2000, 1, 1, tzinfo=timezone.utc)


def _evento(**extra) -> dict:
    """Documento que passa no $jsonSchema de eventos."""
    agora = datetime.now(timezone.utc)
    return {"organizacao_id": 7, "fonte": {"tipo": "dns", "produto": "teste"}, "ocorrido_em": agora,
            "recebido_em": agora, "bruto": "q", "hash_bruto": "0" * 64, "preservado": False} | extra


# ------------------------------------------------------------------ MongoDB
def test_jsonschema_recusa_evento_fora_do_formato(mongo_app):
    with pytest.raises(WriteError) as erro:
        mongo_app.eventos.insert_one({"organizacao_id": 7})
    assert erro.value.code == 121  # DocumentValidationFailure


def test_app_nao_apaga_nem_derruba_eventos(mongo_app):
    with pytest.raises(OperationFailure) as erro:
        mongo_app.eventos.delete_one({})
    assert erro.value.code == 13  # Unauthorized
    with pytest.raises(OperationFailure) as erro:
        mongo_app.eventos.drop()
    assert erro.value.code == 13


def test_ttl_apaga_o_vencido_e_poupa_o_preservado(mongo_root):
    vencido = mongo_root.eventos.insert_one(_evento(recebido_em=ANO_2000)).inserted_id
    preservado = mongo_root.eventos.insert_one(_evento(recebido_em=ANO_2000, preservado=True)).inserted_id
    try:
        for _ in range(30):  # o CI roda o MongoDB com ttlMonitorSleepSecs=1
            if not mongo_root.eventos.count_documents({"_id": vencido}):
                break
            time.sleep(0.5)
        assert mongo_root.eventos.count_documents({"_id": vencido}) == 0
        assert mongo_root.eventos.count_documents({"_id": preservado}) == 1
    finally:
        mongo_root.eventos.delete_many({"_id": {"$in": [vencido, preservado]}})


def test_um_documento_por_ioc(mongo_root):
    with pytest.raises(DuplicateKeyError):
        mongo_root.indicadores_ameaca.insert_one({"tipo": "ipv4", "valor": "203.0.113.45"})


@pytest.mark.xfail(strict=True, reason="achado C1: a role iosephus_app tem update em eventos "
                                       "(e, com o TTL parcial, isso também apaga)")
def test_app_nao_altera_evento_gravado(mongo_app, mongo_root):
    oid = mongo_app.eventos.insert_one(_evento()).inserted_id
    try:
        with pytest.raises(OperationFailure):
            mongo_app.eventos.update_one({"_id": oid}, {"$set": {"preservado": False, "recebido_em": ANO_2000}})
    finally:
        mongo_root.eventos.delete_one({"_id": oid})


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


def _negado(engine, sql: str, **parametros) -> bool:
    try:
        with engine.begin() as c:
            c.execute(text(sql), parametros)
    except OperationalError:
        return True
    return False


def test_app_nao_apaga_evidencia_nem_historico(mysql_app):
    """GRANT: a aplicação só insere em evidência e histórico."""
    with pytest.raises(OperationalError) as erro, mysql_app.begin() as c:
        c.execute(text("DELETE FROM incidente_evidencia"))
    assert erro.value.orig.args[0] == 1142
    assert _negado(mysql_app, "DELETE FROM incidente_historico")
    assert _negado(mysql_app, "UPDATE incidente_evidencia SET hash_sha256 = REPEAT('0', 64)")


@pytest.mark.xfail(strict=True, reason="achado C4: a conta da API tem UPDATE (senha_hash) em usuarios")
def test_app_nao_troca_a_senha_de_ninguem(mysql_app):
    assert _negado(mysql_app, "UPDATE usuarios SET senha_hash = '!' WHERE email = 'admin@iosephus.local'")


@pytest.mark.xfail(strict=True, reason="achado C5: a aplicação escolhe a data das linhas do histórico")
def test_historico_nao_aceita_data_retroativa(mysql_app, mysql_root, incidente):
    with mysql_app.begin() as c:
        c.execute(text("""
            INSERT INTO incidente_historico (incidente_id, usuario_id, status_novo, comentario, registrado_em)
            VALUES (:i, 6, 'EM_ANALISE', 'retroativo', '2020-01-01 00:00:00')"""), {"i": incidente})
    with mysql_root.connect() as c:
        ano = c.execute(text("SELECT YEAR(registrado_em) FROM incidente_historico WHERE incidente_id = :i"),
                        {"i": incidente}).scalar()
    assert ano != 2020


@pytest.mark.xfail(strict=True, reason="achado C6: a conta da API reescreve qualquer coluna do incidente")
def test_incidente_nao_muda_de_cliente(mysql_app, incidente):
    assert _negado(mysql_app, "UPDATE incidentes SET organizacao_id = 1 WHERE id = :i", i=incidente)


@pytest.mark.xfail(strict=True, reason="achado C6: a máquina de estados existe só no Python")
def test_status_do_incidente_nao_volta(mysql_app, incidente):
    assert _negado(mysql_app, "UPDATE incidentes SET status = 'ABERTO' WHERE id = :i", i=incidente)
