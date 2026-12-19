"""Ingestão: credencial por coletor, reenvio idempotente, relógio do coletor e normalização OCSF."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.dominio import hash_evento

pytestmark = pytest.mark.bancos


def _agora(**delta) -> str:
    return (datetime.now(timezone.utc) + timedelta(**delta)).isoformat()


def _evento(**extra) -> dict:
    return {"organizacao_id": 7, "fonte": {"tipo": "dns", "produto": "x"}, "ocorrido_em": _agora(minutes=-1),
            "bruto": "q"} | extra


def _enviar(cliente, chave, eventos, **lote):
    return cliente.post("/api/eventos", json={"eventos": eventos} | lote, headers={"X-API-Key": chave})


def _id(chave: str) -> int:
    return int(chave.split("_")[1])


def test_chave_inventada_ou_alterada(cliente_api, novo_coletor):
    chave = novo_coletor()
    assert _enviar(cliente_api, chave, [_evento()]).status_code == 201
    adulterada = chave[:-1] + ("A" if chave[-1] != "A" else "B")
    for ruim in ("", "qualquer", adulterada, "ios_999999_" + "a" * 43):
        assert _enviar(cliente_api, ruim, [_evento()]).status_code == 401


def test_chave_revogada_para_de_valer_sem_reiniciar(cliente_api, novo_coletor, como_admin):
    from app import coletores

    chave = novo_coletor()
    assert _enviar(cliente_api, chave, [_evento()]).status_code == 201
    with como_admin():
        assert coletores.revogar(_id(chave))
    coletores.esquecer_cache()  # em produção, a revogação vale em até CACHE_S segundos
    assert _enviar(cliente_api, chave, [_evento()]).status_code == 401


def test_chave_vencida_para_de_valer(cliente_api, novo_coletor, mysql_root):
    from app import coletores

    chave = novo_coletor(dias=30)
    assert _enviar(cliente_api, chave, [_evento()]).status_code == 201
    with mysql_root.begin() as c:
        c.execute(text("UPDATE coletores SET expira_em = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE id = :i"),
                  {"i": _id(chave)})
    coletores.esquecer_cache()
    assert _enviar(cliente_api, chave, [_evento()]).status_code == 401


def test_uso_da_chave_fica_registrado(cliente_api, novo_coletor, mysql_root):
    chave = novo_coletor()
    _enviar(cliente_api, chave, [_evento()])
    with mysql_root.connect() as c:
        uso = c.execute(text("SELECT ultimo_uso_em FROM coletores WHERE id = :i"), {"i": _id(chave)}).scalar()
    assert uso is not None


def test_reenvio_do_mesmo_lote_nao_duplica(cliente_api, novo_coletor, mongo_root):
    """Achado M3: um reenvio depois de timeout dobrava as falhas e criava incidente falso."""
    chave = novo_coletor()
    lote = [_evento(bruto=f"linha {i}") for i in range(3)]
    primeiro = _enviar(cliente_api, chave, lote, lote_id="lote-0001").json()
    assert primeiro == {"recebidos": 3, "duplicados": 0, "lote_id": "lote-0001"}
    assert _enviar(cliente_api, chave, lote, lote_id="lote-0001").json()["duplicados"] == 3
    assert mongo_root.eventos.count_documents({"coletor_id": _id(chave), "lote_id": "lote-0001"}) == 3
    # O mesmo nome de lote vindo de outro coletor é outro lote
    outro = novo_coletor()
    assert _enviar(cliente_api, outro, lote, lote_id="lote-0001").json()["recebidos"] == 3


def test_id_de_origem_nao_duplica_nem_em_outro_lote(cliente_api, novo_coletor, mongo_root):
    """Quem lê o CloudWatch com sobreposição manda o mesmo evento em lotes diferentes: entra uma vez só."""
    chave = novo_coletor()
    a = [_evento(bruto="linha a", id_origem="3700000000000000000000000001"),
         _evento(bruto="linha b", id_origem="3700000000000000000000000002")]
    assert _enviar(cliente_api, chave, a, lote_id="cw-1").json()["recebidos"] == 2
    b = [_evento(bruto="linha b", id_origem="3700000000000000000000000002"),
         _evento(bruto="linha c", id_origem="3700000000000000000000000003")]
    r = _enviar(cliente_api, chave, b, lote_id="cw-2").json()
    assert (r["recebidos"], r["duplicados"]) == (1, 1)
    docs = list(mongo_root.eventos.find({"coletor_id": _id(chave)}))
    assert sorted(d["bruto"] for d in docs) == ["linha a", "linha b", "linha c"]
    doc = next(d for d in docs if d["bruto"] == "linha c")
    assert doc["id_origem"] == "3700000000000000000000000003" and doc["hash_evento"] == hash_evento(doc)
    # O mesmo id vindo de outro coletor é outro evento; id com caractere estranho é recusado
    assert _enviar(cliente_api, novo_coletor(), b).json()["recebidos"] == 2
    assert _enviar(cliente_api, chave, [_evento(id_origem='{"$ne": 1}')]).status_code == 422


def test_relogio_do_coletor(cliente_api, novo_coletor):
    """Data no futuro (relógio adiantado, ou eventos plantados) e mais antiga que a retenção: 422."""
    chave = novo_coletor()
    r = _enviar(cliente_api, chave, [_evento(), _evento(ocorrido_em=_agora(hours=1))])
    assert r.status_code == 422 and r.json()["detail"]["eventos"] == [1]
    assert _enviar(cliente_api, chave, [_evento(ocorrido_em=_agora(days=-200))]).status_code == 422
    assert _enviar(cliente_api, chave, [_evento(ocorrido_em=_agora(minutes=4))]).status_code == 201  # tolerância


def test_inteiro_maior_que_64_bits_e_422_e_nao_500(cliente_api, novo_coletor):
    r = _enviar(cliente_api, novo_coletor(), [_evento(dados={"contador": 2 ** 70})])
    assert r.status_code == 422


def test_quem_entregou_fica_selado_no_evento(cliente_api, novo_coletor, mongo_root):
    chave = novo_coletor()
    _enviar(cliente_api, chave, [_evento(bruto="selado")], lote_id="selo")
    doc = mongo_root.eventos.find_one({"coletor_id": _id(chave), "lote_id": "selo"})
    assert doc["hash_evento"] == hash_evento(doc)
    assert hash_evento(doc | {"coletor_id": doc["coletor_id"] + 1}) != doc["hash_evento"]


def test_normalizacao_ocsf_na_entrada(cliente_api, novo_coletor, mongo_root):
    chave = novo_coletor()
    windows = _evento(fonte={"tipo": "autenticacao", "produto": "Windows Security", "formato": "windows-security"},
                      rede={"ip_origem": "203.0.113.45", "ip_destino": "10.20.0.15"},
                      dados={"evento_id": 4625, "usuario_alvo": "administrador"}, bruto="<Event>4625</Event>")
    pg = {"tipo": "banco_dados", "produto": "PostgreSQL", "formato": "postgresql"}
    prefixo = "2026-11-29 03:22:11 UTC:203.0.113.45(40112):postgres@loja:[12399]:"
    linhas = [f'{prefixo}FATAL:  password authentication failed for user "postgres"',
              f'{prefixo}LOG:  AUDIT: SESSION,4,1,ROLE,GRANT,,,"GRANT rds_superuser TO app_loja",<not logged>',
              f"{prefixo}LOG:  AUDIT: SESSION,5,1,DDL,DROP TABLE,TABLE,public.pedidos,drop table pedidos;,<not logged>",
              f"{prefixo}LOG:  checkpoint starting: time"]
    eventos = [windows] + [_evento(fonte=pg, bruto=b, rede={"ip_destino": "10.20.0.15"}) for b in linhas]
    assert _enviar(cliente_api, chave, eventos, lote_id="ocsf").json()["recebidos"] == 5
    docs = list(mongo_root.eventos.find({"coletor_id": _id(chave), "lote_id": "ocsf"}).sort("evento_uid", 1))
    por_bruto = {d["bruto"]: d.get("ocsf") for d in docs}
    assert {k: por_bruto["<Event>4625</Event>"][k] for k in ("class_uid", "activity_id", "status_id")} == \
        {"class_uid": 3002, "activity_id": 1, "status_id": 2}
    assert por_bruto[linhas[0]]["class_uid"] == 3002 and por_bruto[linhas[0]]["status_id"] == 2
    assert por_bruto[linhas[0]]["src_endpoint"]["ip"] == "203.0.113.45"
    assert (por_bruto[linhas[1]]["class_uid"], por_bruto[linhas[1]]["activity_id"]) == (3005, 1)
    assert (por_bruto[linhas[2]]["class_uid"], por_bruto[linhas[2]]["activity_id"]) == (6005, 7)
    assert por_bruto[linhas[3]] is None                       # linha não reconhecida: entra só com o bruto
    assert all(d["hash_evento"] == hash_evento(d) for d in docs)  # o corpo derivado fica fora do hash
