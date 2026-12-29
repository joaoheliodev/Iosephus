"""Fluxo completo: ingestão -> correlação -> incidente -> dashboard -> reconciliação.

Roda contra MySQL e MongoDB reais, com o schema, os GRANTs e as roles do repositório:
  ./scripts/testar.sh
O cenário é preparado e conferido com as contas de administrador (mongo_root, mysql_root); a API usa as
credenciais da aplicação, como em produção.
"""
import importlib.util
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import text

from app.dominio import hash_evento

pytestmark = pytest.mark.bancos

RAIZ = Path(__file__).resolve().parents[2]
SENHA = "senha-de-teste-123"


def _simulador():
    """Carrega scripts/simular_ataque.py como módulo, só para usar montar_cenario()."""
    spec = importlib.util.spec_from_file_location("simulador", RAIZ / "scripts" / "simular_ataque.py")
    argv, sys.argv = sys.argv, ["simular_ataque.py"]
    os.environ.setdefault("COLETOR_CHAVE", "nao-usada-nos-testes")  # o script exige ao carregar
    try:
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


@pytest.fixture(scope="module")
def chave(novo_coletor):
    """Chave de um coletor da Prefeitura de Vale Verde (organização 7)."""
    return novo_coletor(7)


@pytest.fixture(scope="module")
def ambiente(mongo_root, mysql_root):
    from fastapi.testclient import TestClient

    from app.auth import gerar_hash
    from app.main import app

    with mysql_root.begin() as c:
        for email in ("analista2@iosephus.local", "analista3@iosephus.local", "ti@valeverde.example",
                      "motor@iosephus.local"):
            c.execute(text("UPDATE usuarios SET senha_hash = :h WHERE email = :e"),
                      {"h": gerar_hash(SENHA), "e": email})
    with TestClient(app) as cliente:
        yield cliente, mongo_root


def _login(cliente, email):
    r = cliente.post("/api/auth/login", json={"email": email, "senha": SENHA})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _evento(**extra):
    ontem = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    return {"organizacao_id": 7, "fonte": {"tipo": "dns", "produto": "x"}, "ocorrido_em": ontem,
            "bruto": "q"} | extra


def test_ingestao_exige_chave_e_organizacao(ambiente, chave):
    cliente, _ = ambiente
    assert cliente.post("/api/eventos", json={"eventos": [_evento()]}).status_code == 401
    r = cliente.post("/api/eventos", json={"eventos": [_evento(organizacao_id=999)]},
                     headers={"X-API-Key": chave})
    assert r.status_code == 403


def test_fluxo_completo(ambiente, como_motor, chave, mysql_root):
    from app import motor
    from app.incidentes import conferir_custodia

    cliente, m = ambiente
    m.eventos.delete_many({})
    eventos = _simulador().montar_cenario()
    r = cliente.post("/api/eventos", json={"eventos": eventos}, headers={"X-API-Key": chave})
    assert r.status_code == 201 and r.json()["recebidos"] == 45

    # Ingestão: hash do evento inteiro e ativo resolvido pelo IP de destino
    doc = m.eventos.find_one({"dados.evento_id": 4624})
    assert doc["ativo_id"] == 42 and doc["hash_evento"] == hash_evento(doc)

    # Correlação (com a conta do motor): 1 alerta, o ruído da funcionária não dispara, e deduplicação
    with como_motor():
        novos = motor.correlacionar()
        assert len(novos) == 1
        assert motor.correlacionar() == []
    alerta = m.alertas.find_one({"_id": novos[0]})
    assert alerta["severidade"] == "CRITICA"            # sucesso + IP em IoC (semeado pelo 01_init.js)
    assert alerta["status"] == "PROMOVIDO"
    assert alerta["resumo"]["falhas"] == 37 and alerta["resumo"]["sucessos"] == 1

    # Promoção: incidente com prazos do SLA e 38 evidências, copiadas para a coleção só de acréscimo
    with motor.mysql().connect() as c:
        inc = c.execute(text("SELECT * FROM incidentes WHERE alerta_origem_id = :a"),
                        {"a": str(alerta["_id"])}).first()
        n_evid = c.execute(text("SELECT COUNT(*) FROM incidente_evidencia WHERE incidente_id = :i"),
                           {"i": inc.id}).scalar()
    assert inc.severidade == "CRITICA" and inc.status == "ABERTO"
    assert (inc.prazo_resolucao - inc.aberto_em) == timedelta(minutes=240)
    assert n_evid == 38
    assert m.evidencias.count_documents({"primeiro_alerta_id": alerta["_id"]}) == 38

    # Dashboard: fila, detalhe, integridade, vulnerabilidade cruzada
    h = _login(cliente, "analista2@iosephus.local")
    fila = cliente.get("/api/incidentes", headers=h).json()
    assert [i["id"] for i in fila] == [inc.id]
    d = cliente.get(f"/api/incidentes/{inc.id}", headers=h).json()
    assert {e["integridade"] for e in d["evidencias"]} == {"INTEGRA"}
    assert d["vulnerabilidades"][0]["cve_id"] == "CVE-2019-0708"
    assert d["alerta"]["enriquecimento"] == {"ip": "203.0.113.45", "tags": ["rdp-bruteforce", "botnet"],
                                             "confianca": 90}
    assert d["incidente"]["aberto_em"].endswith("Z") or "+00:00" in d["incidente"]["aberto_em"]

    # Quem tem root no MongoDB e altera a evidência é denunciado pelo hash guardado no MySQL: tanto no
    # log bruto quanto no que o analista lê (achado C2: antes, trocar o IP não quebrava o selo)
    for campo, valor in (("evento.bruto", doc["bruto"].replace("10", "11")),
                         ("evento.rede.ip_origem", "198.51.100.77")):
        original = m.evidencias.find_one({"evento_id": doc["_id"]})["evento"]
        m.evidencias.update_one({"evento_id": doc["_id"]}, {"$set": {campo: valor}})
        d = cliente.get(f"/api/incidentes/{inc.id}", headers=h).json()
        assert [e["integridade"] for e in d["evidencias"]].count("ADULTERADA") == 1, campo
        assert inc.id in conferir_custodia()["evidencia_com_problema"]
        m.evidencias.update_one({"evento_id": doc["_id"]}, {"$set": {"evento": original}})
    d = cliente.get(f"/api/incidentes/{inc.id}", headers=h).json()
    assert {e["integridade"] for e in d["evidencias"]} == {"INTEGRA"}

    # Assumir: concorrência otimista (o segundo leva 409)
    h3 = _login(cliente, "analista3@iosephus.local")
    assert cliente.post(f"/api/incidentes/{inc.id}/assumir", headers=h).status_code == 200
    assert cliente.post(f"/api/incidentes/{inc.id}/assumir", headers=h3).status_code == 409

    # Status: só o responsável muda, só para frente, com comentário
    corpo = {"status_novo": "CONTIDO", "comentario": "RDP bloqueado no FW-BORDA"}
    assert cliente.post(f"/api/incidentes/{inc.id}/status", json=corpo, headers=h3).status_code == 403
    assert cliente.post(f"/api/incidentes/{inc.id}/status", json=corpo, headers=h).status_code == 200
    volta = {"status_novo": "ABERTO", "comentario": "tentando voltar"}
    assert cliente.post(f"/api/incidentes/{inc.id}/status", json=volta, headers=h).status_code == 422
    fim = {"status_novo": "ENCERRADO", "comentario": "Senha trocada, BlueKeep corrigido"}
    assert cliente.post(f"/api/incidentes/{inc.id}/status", json=fim, headers=h).status_code == 200
    d = cliente.get(f"/api/incidentes/{inc.id}", headers=h).json()
    assert d["incidente"]["encerrado_em"] is not None
    assert [x["status_novo"] for x in d["historico"]] == ["ABERTO", "EM_ANALISE", "CONTIDO", "ENCERRADO"]
    assert d["historico_integro"] is True and "hash_linha" not in d["historico"][0]
    conferencia = conferir_custodia()
    assert inc.id not in conferencia["historico_quebrado"] + conferencia["evidencia_com_problema"]

    # Quem tem root no MySQL e reescreve a trilha também aparece no painel: a cadeia de hash quebra
    with mysql_root.begin() as c:
        c.execute(text("UPDATE incidente_historico SET comentario = 'Falso positivo' "
                       "WHERE incidente_id = :i AND status_novo = 'CONTIDO'"), {"i": inc.id})
    assert cliente.get(f"/api/incidentes/{inc.id}", headers=h).json()["historico_integro"] is False
    assert inc.id in conferir_custodia()["historico_quebrado"]

    # Gestor do cliente vê, mas não altera
    hg = _login(cliente, "ti@valeverde.example")
    assert cliente.get(f"/api/incidentes/{inc.id}", headers=hg).status_code == 200
    assert cliente.post(f"/api/incidentes/{inc.id}/assumir", headers=hg).status_code == 403


def test_reconciliacao(ambiente, como_motor):
    from app import motor

    _, m = ambiente
    # Caso 1: caiu depois do COMMIT no MySQL, antes de atualizar o MongoDB
    alerta = m.alertas.find_one({"status": "PROMOVIDO"})
    m.alertas.update_one({"_id": alerta["_id"]},
                         {"$set": {"status": "NOVO", "incidente_id": None,
                                   "criado_em": datetime.now(timezone.utc) - timedelta(minutes=5)}})
    with como_motor():
        r = motor.reconciliar()
        assert r == {"promovidos": 0, "alertas_corrigidos": 1}
        assert m.alertas.find_one({"_id": alerta["_id"]})["status"] == "PROMOVIDO"
        # A cópia repetida esbarrou no índice único (contadas só as deste alerta: outros testes também
        # promovem alertas)
        assert m.evidencias.count_documents({"primeiro_alerta_id": alerta["_id"]}) == 38
        # Idempotente: rodar de novo não muda nada
        assert motor.reconciliar() == {"promovidos": 0, "alertas_corrigidos": 0}


def test_login_negado(ambiente):
    cliente, _ = ambiente
    ruim = {"email": "analista2@iosephus.local", "senha": "errada"}
    assert cliente.post("/api/auth/login", json=ruim).status_code == 401
    assert cliente.post("/api/auth/login", json={"email": "ninguem@x.com", "senha": "x"}).status_code == 401
    servico = {"email": "motor@iosephus.local", "senha": SENHA}
    assert cliente.post("/api/auth/login", json=servico).status_code == 401   # conta de serviço
    assert cliente.get("/api/incidentes").status_code == 401


def test_chave_presa_a_organizacao(ambiente, chave, novo_coletor):
    """Toda chave é de um coletor de um cliente: não grava eventos em nome de outro."""
    cliente, _ = ambiente
    h = {"X-API-Key": chave}
    assert cliente.post("/api/eventos", json={"eventos": [_evento()]}, headers=h).status_code == 201
    outro = {"eventos": [_evento(), _evento(organizacao_id=1)]}
    assert cliente.post("/api/eventos", json=outro, headers=h).status_code == 403
    h_provedor = {"X-API-Key": novo_coletor(1)}   # nem a chave de um coletor do próprio provedor
    assert cliente.post("/api/eventos", json={"eventos": [_evento()]}, headers=h_provedor).status_code == 403


def test_ativo_de_outra_organizacao(ambiente, chave, novo_coletor):
    """ativo_id informado pelo coletor precisa ser da organização do evento."""
    cliente, _ = ambiente
    h_provedor = {"X-API-Key": novo_coletor(1)}
    for ativo in (42, 999999):  # 42 é da organização 7; 999999 não existe
        r = cliente.post("/api/eventos", json={"eventos": [_evento(organizacao_id=1, ativo_id=ativo)]},
                         headers=h_provedor)
        assert r.status_code == 422, r.text
    assert cliente.post("/api/eventos", json={"eventos": [_evento(ativo_id=42)]},
                        headers={"X-API-Key": chave}).status_code == 201


def test_limite_de_tentativas_de_login(ambiente, limites_limpos):
    cliente, _ = ambiente
    errada = {"email": "analista3@iosephus.local", "senha": "errada"}
    for _ in range(5):
        assert cliente.post("/api/auth/login", json=errada).status_code == 401
    certa = {"email": "analista3@iosephus.local", "senha": SENHA}
    r = cliente.post("/api/auth/login", json=certa)
    assert r.status_code == 429 and "Retry-After" in r.headers
    # Outra conta do mesmo IP ainda entra (o limite por IP é maior, e só vale para IP público)
    _login(cliente, "analista2@iosephus.local")


def test_conta_sem_senha_gasta_argon2(ambiente, monkeypatch, limites_limpos):
    """Conta com senha_hash "!" não pode responder mais rápido que e-mail inexistente."""
    from app import auth

    cliente, _ = ambiente
    chamadas = []
    original = auth._verificar_senha
    monkeypatch.setattr(auth, "_verificar_senha", lambda h, s: chamadas.append(h) or original(h, s))
    for email in ("admin@iosephus.local", "ninguem@iosephus.local"):  # sem senha / inexistente
        assert cliente.post("/api/auth/login", json={"email": email, "senha": "x"}).status_code == 401
    assert chamadas == [auth._HASH_FALSO, auth._HASH_FALSO]
