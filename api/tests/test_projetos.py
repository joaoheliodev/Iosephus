"""Projetos conectados: situação do coletor, sinal de vida e o que a aba mostra."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from app.coletores import SINAL_S, situacao

SENHA = "senha-de-teste-123"


def test_situacao_do_coletor():
    agora = datetime(2026, 12, 22, 23, 0, tzinfo=timezone.utc)

    def de(**campos):
        # O MySQL devolve DATETIME sem fuso
        base = {"revogado_em": None, "expira_em": None, "ultimo_uso_em": agora.replace(tzinfo=None)}
        return situacao(SimpleNamespace(**base | campos), agora)
    ha = lambda segundos: (agora - timedelta(seconds=segundos)).replace(tzinfo=None)
    assert de() == de(ultimo_uso_em=ha(SINAL_S)) == de(expira_em=ha(-60)) == "ATIVO"
    assert de(ultimo_uso_em=ha(SINAL_S + 1)) == "SEM_SINAL"
    assert de(ultimo_uso_em=None) == "NUNCA_USADO"
    assert de(expira_em=ha(0)) == "VENCIDO"                          # mesmo que a chave tenha sido usada agora
    assert de(expira_em=ha(60), revogado_em=ha(3600)) == "REVOGADO"


@pytest.fixture(scope="module")
def entrar(cliente_api, mysql_root):
    from app.auth import gerar_hash

    with mysql_root.begin() as c:
        c.execute(text("UPDATE usuarios SET senha_hash = :h "
                       "WHERE email IN ('analista2@iosephus.local', 'ti@valeverde.example')"), {"h": gerar_hash(SENHA)})

    def login(email: str) -> dict:
        r = cliente_api.post("/api/auth/login", json={"email": email, "senha": SENHA})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}
    return login


@pytest.fixture
def projeto(mysql_root):
    """Uma organização nova com dois ativos em uso e um desativado."""
    with mysql_root.begin() as c:
        org = c.execute(text("INSERT INTO organizacoes (nome, cnpj) VALUES ('Projeto de teste', 'PROJETOTESTE01')")).lastrowid
        ativos = [c.execute(text("""INSERT INTO ativos (organizacao_id, hostname, tipo, criticidade, desativado_em)
                                    VALUES (:o, :h, 'SERVIDOR', 'ALTA', :d)"""), {"o": org, "h": h, "d": d}).lastrowid
                  for h, d in (("app", None), ("banco", None), ("velho", "2026-01-01"))]
    yield org, ativos
    with mysql_root.begin() as c:
        for tabela in ("coletores", "ativos"):
            c.execute(text(f"DELETE FROM {tabela} WHERE organizacao_id = :o"), {"o": org})
        c.execute(text("DELETE FROM organizacoes WHERE id = :o"), {"o": org})


@pytest.mark.bancos
def test_vida_de_um_projeto(cliente_api, entrar, projeto, novo_coletor, mysql_root, mongo_root):
    from app import coletores

    org, (app, banco, _) = projeto
    h = entrar("analista2@iosephus.local")

    def ver():
        r = cliente_api.get("/api/projetos", headers=h)
        assert r.status_code == 200 and "segredo" not in r.text      # nem o hash da chave sai
        return next((p for p in r.json() if p["id"] == org), None)

    assert ver() is None                                             # sem coletor, não está conectado
    chave = {"X-API-Key": novo_coletor(org)}
    p = ver()
    assert (p["situacao"], p["ultimo_contato"], p["incidentes_abertos"]) == ("NUNCA_USADO", None, 0)
    assert [f["ativo"] for f in p["fontes"]] == ["app", "banco"]      # o desativado não aparece

    # O sinal conecta o projeto sem gravar evento nenhum
    assert cliente_api.post("/api/sinal").status_code == 401
    assert cliente_api.post("/api/sinal", headers=chave).json() == {"ok": True}
    p = ver()
    assert p["situacao"] == "ATIVO" and p["ultimo_contato"] is not None
    assert mongo_root.eventos.count_documents({"organizacao_id": org}) == 0

    agora = datetime.now(timezone.utc)

    def evento(ha: timedelta, **extra):
        return {"organizacao_id": org, "ocorrido_em": (agora - ha).isoformat(), "bruto": "x",
                "fonte": {"tipo": "autenticacao", "produto": "Site"}} | extra
    lote = [evento(timedelta(hours=2), ativo_id=app), evento(timedelta(days=3), ativo_id=app),
            evento(timedelta(minutes=1), fonte={"tipo": "dns", "produto": "Roteador"}),      # fora do inventário
            evento(timedelta(days=8), ativo_id=banco)]                                          # antigo demais
    assert cliente_api.post("/api/eventos", json={"eventos": lote}, headers=chave).status_code == 201
    fontes = ver()["fontes"]
    assert [(f["ativo"], f["tipo"], f["produto"], f["eventos_24h"]) for f in fontes] == [
        (None, "dns", "Roteador", 1), ("app", "autenticacao", "Site", 1), ("banco", None, None, 0)]
    assert datetime.fromisoformat(fontes[1]["ultimo_evento"]) == \
        (agora - timedelta(hours=2)).replace(microsecond=agora.microsecond // 1000 * 1000)

    # O coletor parou: aparece, e volta quando ele volta
    with mysql_root.begin() as c:
        c.execute(text("UPDATE coletores SET ultimo_uso_em = UTC_TIMESTAMP() - INTERVAL 1 HOUR "
                       "WHERE organizacao_id = :o"), {"o": org})
    assert ver()["situacao"] == "SEM_SINAL"
    coletores.esquecer_cache()                                        # o último uso é gravado 1 vez por minuto
    cliente_api.post("/api/sinal", headers=chave)
    assert ver()["situacao"] == "ATIVO"

    # Chave trocada: a revogada some da lista. Sem outra, o projeto fica como desligado
    with mysql_root.begin() as c:
        c.execute(text("UPDATE coletores SET revogado_em = UTC_TIMESTAMP() WHERE organizacao_id = :o"), {"o": org})
    p = ver()
    assert p["situacao"] == "REVOGADO" and p["coletores"] == [] and p["ultimo_contato"] is not None
    novo_coletor(org)
    p = ver()
    assert p["situacao"] == "NUNCA_USADO" and [c["situacao"] for c in p["coletores"]] == ["NUNCA_USADO"]


@pytest.mark.bancos
def test_gestor_so_ve_o_projeto_dele(cliente_api, entrar, projeto, novo_coletor):
    org, _ = projeto
    novo_coletor(org)
    novo_coletor(7)
    todos = {p["id"] for p in cliente_api.get("/api/projetos", headers=entrar("analista2@iosephus.local")).json()}
    assert {org, 7} <= todos
    assert [p["id"] for p in cliente_api.get("/api/projetos", headers=entrar("ti@valeverde.example")).json()] == [7]
    assert cliente_api.get("/api/projetos").status_code == 401
