"""Regras de banco de dados e do SystemAgro (db/mysql/04_regras_banco_de_dados.sql), de ponta a ponta.

Os eventos entram pela API como o coletor do CloudWatch mandaria (linha do plugin de auditoria do MySQL,
linha JSON do log de segurança do SystemAgro); o motor roda com a conta dele. Cada teste usa um IP próprio
da faixa de documentação 192.0.2.0/24.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import coletor_cloudwatch as coletor

pytestmark = pytest.mark.bancos

MYSQL = {"tipo": "banco_dados", "produto": "MySQL 8.0 (RDS)", "formato": "mysql-audit"}
SYS = {"tipo": "autenticacao", "produto": "SystemAgro", "formato": "systemagro-campo"}
AGRO_ANTIGO = {"tipo": "autenticacao", "produto": "SystemAgro", "formato": "agrogestor-campo"}


def _agora() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _linha(quando: datetime, usuario: str, host: str, operacao: str, objeto: str = "", retorno: int = 0) -> str:
    """Uma linha do plugin de auditoria no formato do RDS (11 campos, consulta entre aspas e escapada)."""
    consulta = "'" + objeto.replace("\\", "\\\\").replace("'", "\\'") + "'" if objeto else ""
    return f"{quando:%Y%m%d %H:%M:%S},ip-10-0-1-5,{usuario},{host},31,7,{operacao},agrogestor,{consulta},{retorno},TCP/IP"


def _mysql(quando: datetime, *args, **kwargs) -> dict:
    return {"organizacao_id": 7, "ativo_id": 42, "ocorrido_em": quando.isoformat(), "fonte": MYSQL,
            "bruto": _linha(quando, *args, **kwargs)}


def _agro(quando: datetime, *, formato: str = "systemagro-campo", **campos) -> dict:
    linha = {"quando": quando.isoformat().replace("+00:00", "Z"), "origem": formato} | campos
    fonte = AGRO_ANTIGO if formato == "agrogestor-campo" else SYS
    return {"organizacao_id": 7, "ativo_id": 42, "ocorrido_em": quando.isoformat(), "fonte": fonte,
            "bruto": json.dumps(linha, ensure_ascii=False)}


def _enviar(cliente, chave: str, eventos: list[dict]) -> None:
    r = cliente.post("/api/eventos", json={"eventos": eventos}, headers={"X-API-Key": chave})
    assert r.status_code == 201, r.text


@pytest.fixture(scope="module")
def chave(novo_coletor):
    return novo_coletor(7)


@pytest.fixture
def correlacionar(como_motor):
    from app import motor

    def rodar():
        with como_motor():
            return motor.correlacionar()
    return rodar


def _alertas(mongo_root, regra: int, **filtro) -> list[dict]:
    return list(mongo_root.alertas.find({"regra.id": regra} | filtro).sort("criado_em", 1))


def _incidente(mysql_root, incidente_id: int):
    with mysql_root.connect() as c:
        inc = c.execute(text("SELECT * FROM incidentes WHERE id = :i"), {"i": incidente_id}).first()
        historico = c.execute(text("SELECT comentario FROM incidente_historico WHERE incidente_id = :i ORDER BY id"),
                              {"i": incidente_id}).scalars().all()
        evidencias = c.execute(text("SELECT COUNT(*) FROM incidente_evidencia WHERE incidente_id = :i"),
                               {"i": incidente_id}).scalar()
    return inc, historico, evidencias


def test_grant_vira_incidente_com_quem_fez_e_a_consulta(cliente_api, chave, correlacionar, mongo_root, mysql_root):
    ip = "192.0.2.10"
    _enviar(cliente_api, chave, [_mysql(_agora() - timedelta(minutes=1), "app", ip, "QUERY",
                                        "GRANT ALL ON *.* TO 'app'@'%'")])
    correlacionar()
    [alerta] = _alertas(mongo_root, 20, **{"resumo.ip_origem": ip})
    assert alerta["severidade"] == "ALTA" and alerta["status"] == "PROMOVIDO"
    assert alerta["resumo"]["consulta"] == "GRANT ALL ON *.* TO 'app'@'%'" and alerta["resumo"]["usuarios"] == ["app"]
    inc, historico, evidencias = _incidente(mysql_root, alerta["incidente_id"])
    assert inc.titulo == "Privilégio ou conta alterada no banco de dados em SRV-ARQUIVOS"
    assert historico == [f"Promovido pelo motor: GRANT por app de {ip}"] and evidencias == 1
    # Na tabela de evidências do painel, o IP, o comando e a conta vêm do corpo OCSF (o bruto não tem rede.*)
    from app.incidentes import _evidencia
    copia = mongo_root.evidencias.find_one({"evento_id": alerta["eventos_ids"][0]})
    linha = _evidencia(str(copia["evento_id"]), copia["hash_evento"], copia["evento"])
    assert (linha["ip_origem"], linha["evento"], linha["usuario_alvo"], linha["integridade"]) == (ip, "GRANT", "app", "INTEGRA")


def test_drop_table_e_critico_e_delete_de_linha_nao(cliente_api, chave, correlacionar, mongo_root):
    agora = _agora() - timedelta(minutes=1)
    _enviar(cliente_api, chave, [
        _mysql(agora, "app", "192.0.2.11", "QUERY", "DROP TABLE IF EXISTS `aplicacao`"),
        _mysql(agora, "app", "192.0.2.12", "QUERY", "DELETE FROM aplicacao WHERE id = 3"),   # auditoria de DML
        _mysql(agora, "app", "192.0.2.12", "QUERY", "CREATE TABLE temporaria (id INT)"),
    ])
    correlacionar()
    [drop] = _alertas(mongo_root, 22, **{"resumo.ip_origem": "192.0.2.11"})
    assert drop["severidade"] == "CRITICA" and drop["resumo"]["acao"] == "DROP TABLE"
    assert mongo_root.alertas.count_documents({"resumo.ip_origem": "192.0.2.12"}) == 0


def test_cada_evento_um_alerta_no_mesmo_incidente_sem_repetir(cliente_api, chave, correlacionar, mongo_root,
                                                              mysql_root):
    ip = "192.0.2.13"
    agora = _agora() - timedelta(minutes=2)
    _enviar(cliente_api, chave, [_mysql(agora, "app", ip, "QUERY", "GRANT SELECT ON mysql.* TO 'app'@'%'"),
                                 _mysql(agora + timedelta(seconds=5), "app", ip, "QUERY",
                                        "REVOKE SELECT ON mysql.* FROM 'app'@'%'", retorno=1142)])
    correlacionar()
    correlacionar()                                    # a sobreposição relê os mesmos eventos: nada repete
    alertas = _alertas(mongo_root, 20, **{"resumo.ip_origem": ip})
    assert len(alertas) == 2 and alertas[0]["incidente_id"] == alertas[1]["incidente_id"]
    _, historico, evidencias = _incidente(mysql_root, alertas[0]["incidente_id"])
    assert evidencias == 2 and len(historico) == 2
    assert historico[1] == f"Novo alerta do mesmo ataque, agrupado pelo motor: REVOKE (recusado pelo banco) por app de {ip}"


def test_grant_pelo_socket_sem_ip_tambem_vira_alerta(cliente_api, chave, correlacionar, mongo_root):
    _enviar(cliente_api, chave, [_mysql(_agora() - timedelta(minutes=1), "dba_socket", "localhost", "QUERY",
                                        "GRANT ALL ON agrogestor.* TO 'dba_socket'@'localhost'")])
    correlacionar()
    [alerta] = _alertas(mongo_root, 20, **{"resumo.usuarios": ["dba_socket"]})
    assert alerta["resumo"]["ip_origem"] is None and alerta["status"] == "PROMOVIDO"
    assert alerta["resumo"]["descricao"] == "GRANT por dba_socket de origem sem IP"


def _inicio_num_balde(duracao: timedelta, janela_min: int) -> datetime:
    """Começo (no passado) de uma rajada de `duracao` que cabe inteira num balde da janela da regra.

    O limiar_por_ip avalia um alerta por balde fixo de `janela_min`. Uma rajada com mais eventos que o limiar
    que atravessa a divisa entre dois baldes pode passar do limiar nos dois e gerar 2 alertas (agrupados no
    mesmo incidente). Para o teste contar 1 alerta sem depender do relógio, a rajada cabe num balde só.
    """
    tamanho = janela_min * 60
    agora = _agora()
    comeco = agora - timedelta(seconds=agora.timestamp() % tamanho)
    if agora - comeco <= duracao:
        comeco -= timedelta(seconds=tamanho)
    return comeco


def test_senhas_erradas_sem_acerto(cliente_api, chave, correlacionar, mongo_root):
    inicio = _inicio_num_balde(timedelta(seconds=10 * 11), janela_min=10)   # regra 23: janela de 10 min
    eventos = [_mysql(inicio + timedelta(seconds=10 * i), "admin", "192.0.2.14", "FAILED_CONNECT", retorno=1045)
               for i in range(12)]
    eventos += [_mysql(inicio + timedelta(seconds=10 * i), "admin", "192.0.2.15", "FAILED_CONNECT", retorno=1045)
                for i in range(9)]                     # abaixo do limiar
    _enviar(cliente_api, chave, eventos)
    correlacionar()
    [alerta] = _alertas(mongo_root, 23, **{"resumo.ip_origem": "192.0.2.14"})
    assert alerta["resumo"]["eventos"] == 12 and alerta["resumo"]["usuarios"] == ["admin"]
    assert alerta["severidade"] == "ALTA" and len(alerta["eventos_ids"]) == 12
    assert _alertas(mongo_root, 23, **{"resumo.ip_origem": "192.0.2.15"}) == []
    assert _alertas(mongo_root, 15, **{"resumo.ip_origem": "192.0.2.14"}) == []   # nenhum acerto


def test_log_atrasado_cai_na_janela_de_quando_aconteceu(cliente_api, chave, correlacionar, mongo_root):
    """Rajada de 40 minutos atrás chegando agora, junto com uma falha solta de agora: a rajada é vista."""
    ip = "192.0.2.16"
    atras = _agora() - timedelta(minutes=40)
    eventos = [_mysql(atras + timedelta(seconds=5 * i), "admin", ip, "FAILED_CONNECT", retorno=1045)
               for i in range(10)]
    eventos.append(_mysql(_agora() - timedelta(seconds=30), "admin", ip, "FAILED_CONNECT", retorno=1045))
    _enviar(cliente_api, chave, eventos)
    correlacionar()
    [alerta] = _alertas(mongo_root, 23, **{"resumo.ip_origem": ip})
    assert alerta["resumo"]["eventos"] == 10


def test_pins_errados_no_celular_e_pin_trocado(cliente_api, chave, correlacionar, mongo_root, mysql_root):
    ip, agora = "192.0.2.17", _agora() - timedelta(minutes=3)
    eventos = [_agro(agora + timedelta(seconds=3 * i), evento="login_falhou", motivo="pin_errado", usuario_id=7,
                     usuario=nome, papel="trabalhador", ip=ip)
               for i, nome in enumerate(["Maria"] * 5 + ["Zé"] * 5)]
    eventos.append(_agro(agora + timedelta(seconds=40), evento="login_ok", usuario="Maria", ip=ip))
    eventos.append(_agro(agora + timedelta(seconds=50), evento="pin_trocado", usuario_id=7, usuario="Maria",
                         papel="trabalhador", por_id=1, por="joao", ip="192.0.2.18"))
    _enviar(cliente_api, chave, eventos)
    correlacionar()
    [pins] = _alertas(mongo_root, 24, **{"resumo.ip_origem": ip})
    assert pins["severidade"] == "MEDIA" and pins["resumo"]["usuarios"] == ["Maria", "Zé"]
    inc, historico, _ = _incidente(mysql_root, pins["incidente_id"])
    assert historico == [f"Promovido pelo motor: 10 eventos de {ip} em até 15 min (usuários: Maria, Zé)"]
    [troca] = _alertas(mongo_root, 25, **{"resumo.ip_origem": "192.0.2.18"})
    assert troca["severidade"] == "BAIXA" and troca["resumo"]["descricao"] == "pin_trocado (conta Maria) por joao de 192.0.2.18"


def test_login_de_ip_fora_da_lista(cliente_api, chave, correlacionar, mongo_root, mysql_root):
    """A regra 26 vem desligada; ligada com a rede da aplicação, só o login de fora vira alerta."""
    with mysql_root.connect() as c:
        original = c.execute(text("SELECT condicao FROM regras_deteccao WHERE id = 26")).scalar()
    with mysql_root.begin() as c:
        c.execute(text("""UPDATE regras_deteccao SET ativa = TRUE, versao = versao + 1,
                              condicao = JSON_SET(condicao, '$.ip_fora_de', JSON_ARRAY('192.0.2.0/28'))
                           WHERE id = 26"""))
    try:
        agora = _agora() - timedelta(minutes=1)
        _enviar(cliente_api, chave, [_mysql(agora, "app", "192.0.2.5", "CONNECT"),
                                     _mysql(agora, "app", "192.0.2.200", "CONNECT"),
                                     _mysql(agora, "app", "192.0.2.200", "CONNECT")])
        correlacionar()
        assert _alertas(mongo_root, 26, **{"resumo.ip_origem": "192.0.2.5"}) == []
        [fora] = _alertas(mongo_root, 26, **{"resumo.ip_origem": "192.0.2.200"})
        assert fora["resumo"]["eventos"] == 2
    finally:
        with mysql_root.begin() as c:
            c.execute(text("UPDATE regras_deteccao SET ativa = FALSE, condicao = :c WHERE id = 26"), {"c": original})


def test_filtro_com_operador_do_mongodb_e_recusado(cliente_api, chave, correlacionar, mongo_root, mysql_root):
    """O caminho e os valores do filtro vêm da tabela de regras: nada ali vira operador do MongoDB."""
    with mysql_root.begin() as c:
        c.execute(text("""INSERT INTO regras_deteccao (id, nome, tecnica_mitre, severidade, condicao, criada_por)
                          VALUES (98, 'Regra com operador', 'T0000', 'ALTA',
                                  '{"tipo": "evento_unico", "filtro": {"classe_ocsf": 3005,
                                    "campos": {"$where": ["1"]}}}', 5)"""))
    try:
        ip = "192.0.2.19"
        _enviar(cliente_api, chave, [_mysql(_agora() - timedelta(minutes=1), "app", ip, "QUERY",
                                            "GRANT ALL ON *.* TO 'app'@'%'")])
        correlacionar()
        assert [a["regra"]["id"] for a in mongo_root.alertas.find({"resumo.ip_origem": ip})] == [20]
    finally:
        with mysql_root.begin() as c:
            c.execute(text("DELETE FROM regras_deteccao WHERE id = 98"))


def test_regras_do_arquivo_existem_e_rodar_de_novo_nao_muda_nada(mysql_root):
    from pathlib import Path

    sql = (Path(__file__).resolve().parents[2] / "db" / "mysql" / "04_regras_banco_de_dados.sql").read_text("utf-8")
    with mysql_root.connect() as c:
        antes = c.execute(text("SELECT id, versao, condicao FROM regras_deteccao "
                               "WHERE id BETWEEN 20 AND 26 OR id = 31")).all()
    assert [r.id for r in antes] == [20, 21, 22, 23, 24, 25, 26, 31]
    sem_comentarios = "\n".join(l for l in sql.splitlines() if not l.lstrip().startswith("--"))
    with mysql_root.begin() as c:
        for comando in (p.strip() for p in sem_comentarios.split(";")):
            if comando:
                c.exec_driver_sql(comando)
    with mysql_root.connect() as c:
        depois = c.execute(text("SELECT id, versao, condicao FROM regras_deteccao "
                                "WHERE id BETWEEN 20 AND 26 OR id = 31")).all()
    assert depois == antes


def test_regra_27_administrador_criado_ou_reativado(cliente_api, chave, correlacionar, mongo_root):
    agora = _agora() - timedelta(minutes=1)
    _enviar(cliente_api, chave, [
        _agro(agora, evento="conta_criada", usuario_id=7, usuario="Gerente Exemplo", papel="administrador",
              por_id=1, por="Dono Exemplo", ip="203.0.113.10"),
        _agro(agora, evento="conta_criada", usuario_id=8, usuario="Trabalhador Exemplo", papel="trabalhador",
              por_id=1, por="Dono Exemplo", ip="203.0.113.11"),
    ])
    correlacionar()
    [alerta] = _alertas(mongo_root, 27, **{"resumo.ip_origem": "203.0.113.10"})
    assert alerta["severidade"] == "MEDIA" and alerta["status"] == "PROMOVIDO"
    assert alerta["resumo"]["usuarios"] == ["Dono Exemplo", "Gerente Exemplo"]
    assert _alertas(mongo_root, 27, **{"resumo.ip_origem": "203.0.113.11"}) == []
    # Apelido antigo continua disparando a mesma regra.
    _enviar(cliente_api, chave, [
        _agro(agora, formato="agrogestor-campo", evento="conta_criada", usuario_id=9,
              usuario="Gerente Legado", papel="administrador", por_id=1, por="Dono Exemplo",
              ip="203.0.113.16"),
    ])
    correlacionar()
    [legado] = _alertas(mongo_root, 27, **{"resumo.ip_origem": "203.0.113.16"})
    assert legado["severidade"] == "MEDIA" and legado["status"] == "PROMOVIDO"
    # Reativar um administrador antigo dá o mesmo poder que criar um (visto na simulação de 21/12/2026)
    _enviar(cliente_api, chave, [
        _agro(agora, evento="conta_reativada", usuario_id=5, usuario="Admin Antigo", papel="administrador",
              por_id=1, por="Dono Exemplo", ip="203.0.113.17"),
        _agro(agora, evento="conta_reativada", usuario_id=4, usuario="Trabalhador Exemplo", papel="trabalhador",
              por_id=1, por="Dono Exemplo", ip="203.0.113.18"),
    ])
    correlacionar()
    [reativado] = _alertas(mongo_root, 27, **{"resumo.ip_origem": "203.0.113.17"})
    assert reativado["resumo"]["descricao"] == "conta_reativada (conta Admin Antigo) por Dono Exemplo de 203.0.113.17"
    assert _alertas(mongo_root, 27, **{"resumo.ip_origem": "203.0.113.18"}) == []


def test_regra_28_administrador_desativado(cliente_api, chave, correlacionar, mongo_root):
    agora = _agora() - timedelta(minutes=1)
    _enviar(cliente_api, chave, [
        _agro(agora, evento="conta_desativada", usuario_id=7, usuario="Gerente Exemplo", papel="administrador",
              por_id=1, por="Dono Exemplo", ip="203.0.113.12"),
        _agro(agora, evento="conta_desativada", usuario_id=4, usuario="Trabalhador Exemplo", papel="trabalhador",
              por_id=1, por="Dono Exemplo", ip="203.0.113.13"),
        _agro(agora, evento="conta_reativada", usuario_id=7, usuario="Gerente Exemplo", papel="administrador",
              por_id=1, por="Dono Exemplo", ip="203.0.113.13"),
    ])
    correlacionar()
    [alerta] = _alertas(mongo_root, 28, **{"resumo.ip_origem": "203.0.113.12"})
    assert alerta["severidade"] == "MEDIA" and alerta["status"] == "PROMOVIDO"
    assert alerta["resumo"]["usuarios"] == ["Dono Exemplo", "Gerente Exemplo"]
    assert _alertas(mongo_root, 28, **{"resumo.ip_origem": "203.0.113.13"}) == []


def test_regra_29_folha_de_pagamento_aberta(cliente_api, chave, correlacionar, mongo_root):
    agora = _agora() - timedelta(minutes=1)
    _enviar(cliente_api, chave, [
        _agro(agora, evento="senha_confirmada", motivo="abrir_folha", usuario_id=1, usuario="Dono Exemplo",
              papel="administrador", ip="203.0.113.14"),
        _agro(agora, evento="senha_confirmada", motivo="novo_administrador", usuario_id=1, usuario="Dono Exemplo",
              papel="administrador", ip="203.0.113.15"),
        _agro(agora, evento="login_falhou", motivo="pin_errado", usuario_id=1, usuario="Dono Exemplo",
              papel="administrador", ip="203.0.113.15"),
    ])
    correlacionar()
    [alerta] = _alertas(mongo_root, 29, **{"resumo.ip_origem": "203.0.113.14"})
    assert alerta["severidade"] == "BAIXA" and alerta["status"] == "PROMOVIDO"
    assert alerta["resumo"]["descricao"] == "senha_confirmada (abrir_folha) por Dono Exemplo de 203.0.113.14"
    assert alerta["resumo"]["usuarios"] == ["Dono Exemplo"]
    assert _alertas(mongo_root, 29, **{"resumo.ip_origem": "203.0.113.15"}) == []


def test_regra_30_conta_bloqueada_pega_ataque_espalhado(cliente_api, chave, correlacionar, mongo_root):
    """Visto na simulação de 20/12/2026: 18 PINs errados no José vindos de 9 IPs (2 por IP) ficam abaixo da
    regra 24, mas o SystemAgro bloqueia a conta, e o bloqueio vira alerta."""
    agora = _agora() - timedelta(minutes=2)
    eventos = [_agro(agora + timedelta(seconds=i), evento="login_falhou", motivo="pin_errado", usuario_id=3,
                     usuario="José", papel="trabalhador", ip=f"198.51.100.{100 + i // 2}") for i in range(18)]
    eventos.insert(5, _agro(agora + timedelta(seconds=4), evento="usuario_bloqueado", usuario_id=3, usuario="José",
                            papel="trabalhador", ip="198.51.100.102"))
    eventos.append(_agro(agora + timedelta(seconds=30), evento="login_falhou", motivo="bloqueado", usuario_id=3,
                         usuario="José", papel="trabalhador", ip="198.51.100.110"))
    _enviar(cliente_api, chave, eventos)
    correlacionar()
    ips = [f"198.51.100.{i}" for i in range(100, 111)]
    assert mongo_root.alertas.count_documents({"regra.id": 24, "resumo.ip_origem": {"$in": ips}}) == 0
    [alerta] = _alertas(mongo_root, 30, **{"resumo.ip_origem": "198.51.100.102"})
    assert alerta["severidade"] == "MEDIA" and alerta["status"] == "PROMOVIDO"
    assert alerta["resumo"]["descricao"] == "usuario_bloqueado por José de 198.51.100.102"
    assert mongo_root.alertas.count_documents({"regra.id": 30, "resumo.ip_origem": "198.51.100.110"}) == 0


def test_regra_31_estrutura_alterada_e_drop_disfarcado(cliente_api, chave, correlacionar, mongo_root):
    """Os disfarces que passaram na simulação de 20/12/2026: comentário executável, coluna apagada, tabela
    renomeada e cópia dos dados para uma tabela nova."""
    agora = _agora() - timedelta(minutes=1)
    _enviar(cliente_api, chave, [
        _mysql(agora, "admin", "192.0.2.30", "QUERY", "/*!DROP TABLE folha_pagamento*/"),
        _mysql(agora, "admin", "192.0.2.31", "QUERY", "ALTER TABLE aplicacao DROP COLUMN dose"),
        _mysql(agora, "admin", "192.0.2.32", "QUERY", "RENAME TABLE aplicacao TO lixo"),
        _mysql(agora, "admin", "192.0.2.33", "QUERY", "CREATE TABLE copia AS SELECT * FROM usuario_campo"),
        _mysql(agora, "admin", "192.0.2.34", "QUERY", "CREATE TABLE nova (id INT)"),
        _mysql(agora, "admin", "192.0.2.34", "QUERY", "CREATE TABLE nota (t VARCHAR(60) DEFAULT 'ALTER TABLE x')"),
    ])
    correlacionar()
    [drop] = _alertas(mongo_root, 22, **{"resumo.ip_origem": "192.0.2.30"})
    assert drop["severidade"] == "CRITICA" and drop["resumo"]["acao"] == "DROP TABLE"
    acoes = {ip: [a["resumo"]["acao"] for a in _alertas(mongo_root, 31, **{"resumo.ip_origem": ip})]
             for ip in ("192.0.2.31", "192.0.2.32", "192.0.2.33", "192.0.2.34")}
    assert acoes == {"192.0.2.31": ["ALTER TABLE"], "192.0.2.32": ["RENAME TABLE"],
                     "192.0.2.33": ["CREATE TABLE AS SELECT"], "192.0.2.34": []}
    assert _alertas(mongo_root, 31, **{"resumo.ip_origem": "192.0.2.31"})[0]["severidade"] == "MEDIA"


def test_regras_equipe_e_folha_existem_e_rodar_de_novo_nao_muda_nada(mysql_root):
    from pathlib import Path

    sql = (Path(__file__).resolve().parents[2] / "db" / "mysql" / "05_regras_equipe_e_folha.sql").read_text("utf-8")
    with mysql_root.connect() as c:
        antes = c.execute(text("SELECT id, versao, condicao FROM regras_deteccao WHERE id BETWEEN 27 AND 30")).all()
    assert [r.id for r in antes] == [27, 28, 29, 30]
    sem_comentarios = "\n".join(l for l in sql.splitlines() if not l.lstrip().startswith("--"))
    with mysql_root.begin() as c:
        for comando in (p.strip() for p in sem_comentarios.split(";")):
            if comando:
                c.exec_driver_sql(comando)
    with mysql_root.connect() as c:
        depois = c.execute(text("SELECT id, versao, condicao FROM regras_deteccao WHERE id BETWEEN 27 AND 30")).all()
    assert depois == antes


def test_regras_login_existem_disparam_e_rodar_de_novo_nao_muda_nada(mysql_root, mongo_root, correlacionar, chave, cliente_api):
    from pathlib import Path

    sql = (Path(__file__).resolve().parents[2] / "db" / "mysql" / "06_regras_login.sql").read_text("utf-8")
    with mysql_root.connect() as c:
        antes = c.execute(text("SELECT id, versao, condicao FROM regras_deteccao WHERE id BETWEEN 32 AND 33")).all()
    assert [r.id for r in antes] == [32, 33]
    sem_comentarios = "\n".join(l for l in sql.splitlines() if not l.lstrip().startswith("--"))
    with mysql_root.begin() as c:
        for comando in (p.strip() for p in sem_comentarios.split(";")):
            if comando:
                c.exec_driver_sql(comando)
    with mysql_root.connect() as c:
        depois = c.execute(text("SELECT id, versao, condicao FROM regras_deteccao WHERE id BETWEEN 32 AND 33")).all()
    assert depois == antes

    agora = _agora() - timedelta(minutes=1)
    _enviar(cliente_api, chave, [
        # Deve disparar regra 32 (admin + aparelho_conhecido=false)
        _agro(agora, evento="login_ok", usuario_id=1, usuario="Dono Exemplo",
              papel="administrador", ip="192.0.2.201", aparelho_conhecido=False),
        # NÃO deve disparar regra 32 (true, ausente, trabalhador)
        _agro(agora, evento="login_ok", usuario_id=1, usuario="Dono Exemplo",
              papel="administrador", ip="192.0.2.202", aparelho_conhecido=True),
        _agro(agora, evento="login_ok", usuario_id=1, usuario="Dono Exemplo",
              papel="administrador", ip="192.0.2.203"),
        _agro(agora, evento="login_ok", usuario_id=2, usuario="Trabalhador Exemplo",
              papel="trabalhador", ip="192.0.2.204", aparelho_conhecido=False),
        # Deve disparar regra 33 já no 1º evento (ALTA)
        _agro(agora, evento="login_falhou", motivo="formato_invalido",
              ip="198.51.100.151"),
    ])
    correlacionar()

    a32 = _alertas(mongo_root, 32)
    ips32 = [a["resumo"]["ip_origem"] for a in a32]
    assert ips32 == ["192.0.2.201"]
    assert a32[0]["severidade"] == "MEDIA" and a32[0]["status"] == "PROMOVIDO"

    a33 = _alertas(mongo_root, 33, **{"resumo.ip_origem": "198.51.100.151"})
    assert len(a33) == 1
    assert a33[0]["severidade"] == "ALTA" and a33[0]["status"] == "PROMOVIDO"


def test_do_cloudwatch_ao_incidente(cliente_api, novo_coletor, como_motor, mongo_root, tmp_path):
    """Linha do plugin de auditoria no "CloudWatch" -> coletor -> API -> motor -> incidente, duas vezes."""
    from app import motor
    from tests.test_coletor_cloudwatch import CloudWatchFalso, _cw, _fontes
    from tests.test_coletor_cloudwatch import _linha as _linha_cw

    estado = tmp_path / "cloudwatch.json"

    chave = novo_coletor(7)
    agora = datetime.now(timezone.utc).replace(microsecond=0)
    t = agora - timedelta(minutes=2)
    ip = "192.0.2.77"
    cw = CloudWatchFalso([_cw(t, _linha_cw(t, "app", ip, "CONNECT"), 1),
                          _cw(t, _linha_cw(t, "app", ip, "QUERY", "GRANT ALL ON *.* TO 'app'@'%'"), 2)])

    def enviar(lote):
        r = cliente_api.post("/api/eventos", json=lote, headers={"X-API-Key": chave})
        return r.status_code, r.json(), dict(r.headers)

    [r1] = coletor.ciclo(_fontes(), lambda regiao: cw, enviar, estado, agora=agora).values()
    [r2] = coletor.ciclo(_fontes(), lambda regiao: cw, enviar, estado, agora=agora + timedelta(minutes=1)).values()
    assert (r1.enviados, r2.enviados, r2.duplicados) == (2, 0, 2)
    with como_motor():
        motor.correlacionar()
    [alerta] = mongo_root.alertas.find({"regra.id": 20, "resumo.ip_origem": ip})
    assert alerta["status"] == "PROMOVIDO" and alerta["resumo"]["acao"] == "GRANT"


# ------------------------------------------------------------------ IPv6: quem troca de IP dentro da rede (/64)
def _pins_errados(rede: str, quantos: int, inicio: datetime) -> list[dict]:
    """PINs errados no celular, cada um de um IP diferente da mesma rede."""
    return [_agro(inicio + timedelta(seconds=3 * i), evento="login_falhou", motivo="pin_errado", usuario_id=7,
                  usuario="Maria", papel="trabalhador", ip=f"{rede}::{i + 1:x}") for i in range(quantos)]


def test_ipv6_trocando_de_ip_a_cada_tentativa_conta_como_um_so(cliente_api, chave, correlacionar, mongo_root,
                                                              mysql_root):
    inicio = _inicio_num_balde(timedelta(seconds=60), janela_min=15)      # regra 24: 10 em 15 min
    _enviar(cliente_api, chave, _pins_errados("2001:db8:24:1", 10, inicio)
            + _pins_errados("2001:db8:24:2", 9, inicio) + _pins_errados("2001:db8:24:3", 1, inicio)   # redes vizinhas
            + _pins_errados("fd00:0:0:24", 10, inicio))                   # rede local: 10 aparelhos, 1 erro cada
    correlacionar()
    correlacionar()                                                       # a sobreposição relê: nada repete
    [alerta] = _alertas(mongo_root, 24, **{"resumo.ip_origem": {"$regex": "^(2001:db8:24:|fd00:)"}})
    assert alerta["resumo"]["ip_origem"] == "2001:db8:24:1::/64" and alerta["resumo"]["eventos"] == 10
    _, historico, evidencias = _incidente(mysql_root, alerta["incidente_id"])
    assert historico == ["Promovido pelo motor: 10 eventos de 2001:db8:24:1::/64 em até 15 min (usuários: Maria)"]
    assert evidencias == 10


def test_ipv6_acerto_de_outro_ip_da_mesma_rede(cliente_api, chave, correlacionar, mongo_root):
    """Regra 15: as falhas vêm de um IP e o login certo de outro, da mesma casa."""
    agora = _agora() - timedelta(minutes=5)
    eventos = [_mysql(agora + timedelta(seconds=5 * i), "app", f"2001:db8:15::a:{i:x}", "FAILED_CONNECT", retorno=1045)
               for i in range(20)]
    certo = agora + timedelta(seconds=110)
    _enviar(cliente_api, chave, eventos + [_mysql(certo, "app", "2001:db8:15:0:1:2:3:4", "CONNECT"),
                                           _mysql(certo, "app", "2001:db8:15:1::1", "CONNECT")])   # outra rede
    correlacionar()
    [alerta] = _alertas(mongo_root, 15, **{"resumo.ip_origem": {"$regex": "^2001:db8:15:"}})
    assert alerta["resumo"]["ip_origem"] == "2001:db8:15::/64" and alerta["resumo"]["falhas"] == 20


def test_ipv6_eventos_da_mesma_rede_no_mesmo_incidente(cliente_api, chave, correlacionar, mongo_root):
    agora = _agora() - timedelta(minutes=1)
    _enviar(cliente_api, chave, [_mysql(agora, "app", ip, "QUERY", "GRANT ALL ON *.* TO 'app'@'%'")
                                 for ip in ("2001:db8:20::1", "2001:db8:20::2", "2001:db8:20:1::1")])
    correlacionar()
    incidente = {a["resumo"]["ip_origem"]: a["incidente_id"]
                 for a in _alertas(mongo_root, 20, **{"resumo.ip_origem": {"$regex": "^2001:db8:20:"}})}
    assert len(incidente) == 3                                            # um alerta por evento, com o IP exato
    assert incidente["2001:db8:20::1"] == incidente["2001:db8:20::2"] != incidente["2001:db8:20:1::1"]


def test_ipv6_malicioso_no_meio_da_rede_eleva_a_severidade(cliente_api, chave, correlacionar, mongo_root):
    """O IP conhecido fez só uma das tentativas, e não foi a última."""
    inicio = _inicio_num_balde(timedelta(seconds=60), janela_min=15)
    mongo_root.indicadores_ameaca.insert_one({"tipo": "ipv6", "valor": "2001:db8:66::3", "tags": ["botnet"],
                                              "fontes": [{"nome": "teste", "confianca": 80}]})
    try:
        _enviar(cliente_api, chave, _pins_errados("2001:db8:66", 10, inicio))
        correlacionar()
    finally:
        mongo_root.indicadores_ameaca.delete_one({"valor": "2001:db8:66::3"})
    [alerta] = _alertas(mongo_root, 24, **{"resumo.ip_origem": "2001:db8:66::/64"})
    assert alerta["severidade"] == "CRITICA" and alerta["enriquecimento"]["ip"] == "2001:db8:66::3"


def test_ipv6_com_lista_de_ips_cada_um_conta_sozinho(cliente_api, chave, correlacionar, mongo_root, mysql_root):
    """Regra 26: o servidor liberado e o vizinho dele têm a mesma rede, e só o vizinho é estranho."""
    with mysql_root.connect() as c:
        original = c.execute(text("SELECT condicao FROM regras_deteccao WHERE id = 26")).scalar()
    with mysql_root.begin() as c:
        c.execute(text("""UPDATE regras_deteccao SET ativa = TRUE, versao = versao + 1,
                              condicao = JSON_SET(condicao, '$.ip_fora_de',
                                                  JSON_ARRAY('2001:db8:26::5/128', '0.0.0.0/0'))
                           WHERE id = 26"""))
    try:
        agora = _agora() - timedelta(minutes=1)
        _enviar(cliente_api, chave, [_mysql(agora, "app", ip, "CONNECT")
                                     for ip in ("2001:db8:26::5", "2001:db8:26::5", "2001:db8:26::6")])
        correlacionar()
        [fora] = _alertas(mongo_root, 26, **{"resumo.ip_origem": {"$regex": "^2001:db8:26:"}})
        assert fora["resumo"]["ip_origem"] == "2001:db8:26::6" and fora["resumo"]["eventos"] == 1
    finally:
        with mysql_root.begin() as c:
            c.execute(text("UPDATE regras_deteccao SET ativa = FALSE, condicao = :c WHERE id = 26"), {"c": original})


def test_ipv6_busca_so_o_pedaco_do_indice_daquela_rede(mongo_root):
    """Senão, cada PIN errado de IPv6 faria o motor ler todas as falhas guardadas."""
    from app.motor import _toda_a_rede_de

    plano = mongo_root.eventos.find({"organizacao_id": 7, "ocsf.src_endpoint.ip": _toda_a_rede_de("2001:db8:1::1"),
                                     "ativo_id": 42, "ocsf.class_uid": 3002, "ocsf.status_id": 2}).explain()
    plano = str(plano["queryPlanner"]["winningPlan"])
    assert '["2001:db8:1::", "2001:db8:1:;")' in plano and '["2001:db8:1:0:", "2001:db8:1:0;")' in plano, plano
