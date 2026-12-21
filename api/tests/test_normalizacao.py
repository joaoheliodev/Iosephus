"""Parsers de log -> corpo OCSF (sem banco)."""
import json
from datetime import datetime, timezone
from pathlib import Path

from app.normalizacao import normalizar

QUANDO = datetime(2026, 11, 29, 3, 22, 2, tzinfo=timezone.utc)
PREFIXO = "2026-11-29 03:22:02 UTC:10.0.1.25(51234):app_loja@loja:[12345]:"


def _pg(linha: str) -> dict | None:
    return normalizar({"fonte": {"tipo": "banco_dados", "produto": "PostgreSQL", "formato": "postgresql"},
                       "ocorrido_em": QUANDO, "bruto": linha})


def test_windows_logon():
    evento = {"fonte": {"tipo": "autenticacao", "produto": "Windows Security", "formato": "windows-security"},
              "ocorrido_em": QUANDO, "rede": {"ip_origem": "203.0.113.45", "ip_destino": "10.20.0.15"},
              "dados": {"evento_id": 4624, "usuario_alvo": "administrador"}}
    corpo = normalizar(evento)
    assert (corpo["class_uid"], corpo["activity_id"], corpo["status_id"]) == (3002, 1, 1)
    assert corpo["user"]["name"] == "administrador" and corpo["src_endpoint"]["ip"] == "203.0.113.45"
    assert corpo["metadata"]["parser"] == "windows-security@1"
    assert normalizar(evento | {"dados": {"evento_id": 4688}}) is None   # outro evento do Windows


def test_sem_formato_nao_normaliza():
    assert normalizar({"fonte": {"tipo": "dns", "produto": "x"}, "bruto": "q"}) is None


def test_pgaudit_leitura_com_csv_de_verdade():
    corpo = _pg(f'{PREFIXO}LOG:  AUDIT: SESSION,3,1,READ,SELECT,TABLE,public.clientes,'
                f'"select nome, cpf from clientes where obs = \'a, b\'",<not logged>')
    assert (corpo["class_uid"], corpo["activity_id"]) == (6005, 4)
    assert corpo["table"]["name"] == "public.clientes"
    assert corpo["query_info"]["query_string"] == "select nome, cpf from clientes where obs = 'a, b'"
    assert corpo["actor"]["user"]["name"] == "app_loja" and corpo["src_endpoint"] == {"ip": "10.0.1.25", "port": 51234}


def test_pgaudit_privilegio_e_sabotagem():
    grant = _pg(f'{PREFIXO}LOG:  AUDIT: SESSION,4,1,ROLE,GRANT,,,"GRANT rds_superuser TO ""app_loja""",<not logged>')
    assert (grant["class_uid"], grant["activity_id"]) == (3005, 1)
    assert grant["query_info"]["query_string"] == 'GRANT rds_superuser TO "app_loja"'
    drop = _pg(f"{PREFIXO}LOG:  AUDIT: SESSION,5,1,DDL,DROP TABLE,TABLE,public.pedidos,drop table pedidos;,<none>")
    assert (drop["class_uid"], drop["activity_id"]) == (6005, 7)


def test_pgaudit_conta_linhas_quando_ha():
    corpo = _pg(f"{PREFIXO}LOG:  AUDIT: SESSION,6,1,READ,SELECT,TABLE,public.clientes,select * from clientes,<none>,18234")
    assert corpo["unmapped"]["linhas"] == "18234"


def test_login_do_postgresql():
    falha = _pg('2026-11-29 03:22:11 UTC:203.0.113.45(40112):postgres@loja:[12399]:FATAL:  '
                'password authentication failed for user "postgres"')
    assert (falha["class_uid"], falha["status_id"]) == (3002, 2) and falha["user"]["name"] == "postgres"
    ok = _pg(f"{PREFIXO}LOG:  connection authorized: user=app_loja database=loja SSL enabled")
    assert (ok["class_uid"], ok["status_id"]) == (3002, 1)


def test_linha_desconhecida_ou_quebrada():
    assert _pg("linha em formato desconhecido") is None
    assert _pg(f"{PREFIXO}LOG:  checkpoint starting: time") is None
    assert _pg(f'{PREFIXO}LOG:  AUDIT: SESSION,"aspas sem fim') is None   # o parser falha, a ingestão não


# ---------------------------------------------------------------------------
# MySQL e MariaDB: plugin de auditoria (server_audit), o que o RDS para MySQL usa
# ---------------------------------------------------------------------------
AMOSTRA_MARIADB = Path(__file__).parent / "amostras" / "mariadb-server_audit.log"


def _my(linha: str) -> dict | None:
    return normalizar({"fonte": {"tipo": "banco_dados", "produto": "MySQL 8.0", "formato": "mysql-audit"},
                       "ocorrido_em": QUANDO, "bruto": linha})


def _amostra() -> list[str]:
    return AMOSTRA_MARIADB.read_text(encoding="utf-8").splitlines()


def test_mysql_amostra_real_do_mariadb_toda_reconhecida():
    """Linhas gravadas por um MariaDB 11.4 de verdade: toda linha vira OCSF, menos o DISCONNECT."""
    for linha in _amostra():
        corpo = _my(linha)
        if ",DISCONNECT," in linha:
            assert corpo is None, linha
        else:
            assert corpo is not None, linha
            assert corpo["metadata"]["parser"] == "mysql-audit@2"


def test_mysql_login_pela_rede():
    linhas = [l for l in _amostra() if ",172.17.0.3," in l and "CONNECT" in l and "DISCONNECT" not in l]
    corpos = [_my(l) for l in linhas]
    assert [(c["class_uid"], c["status_id"]) for c in corpos] == [(3002, 2)] * 3 + [(3002, 1), (3002, 2)]
    assert corpos[0]["src_endpoint"] == {"ip": "172.17.0.3"} and corpos[0]["user"]["name"] == "app"
    assert corpos[0]["time"] == datetime(2026, 12, 19, 21, 34, 42, tzinfo=timezone.utc)   # sem fuso: UTC
    assert corpos[-1]["user"]["name"] == "naoexiste" and corpos[-1]["unmapped"]["codigo_retorno"] == 1045


def test_mysql_privilegio_conta_e_sabotagem():
    por_comando = {}
    for linha in _amostra():
        corpo = _my(linha)
        if corpo and corpo["class_uid"] != 3002:
            por_comando.setdefault(corpo["unmapped"]["comando"], corpo)
    assert (por_comando["GRANT"]["class_uid"], por_comando["GRANT"]["activity_id"]) == (3005, 1)
    assert (por_comando["REVOKE"]["class_uid"], por_comando["REVOKE"]["activity_id"]) == (3005, 2)
    assert (por_comando["CREATE USER"]["class_uid"], por_comando["CREATE USER"]["activity_id"]) == (3001, 1)
    assert (por_comando["DROP USER"]["class_uid"], por_comando["DROP USER"]["activity_id"]) == (3001, 6)
    assert por_comando["RENAME USER"]["class_uid"] == 3001
    for cmd, tabela in [("DROP TABLE", "aplicacao"), ("TRUNCATE TABLE", "aplicacao")]:
        assert (por_comando[cmd]["class_uid"], por_comando[cmd]["activity_id"]) == (6005, 7)
        assert por_comando[cmd]["table"]["name"] == tabela
    assert (por_comando["DROP DATABASE"]["class_uid"], por_comando["DROP DATABASE"]["activity_id"]) == (6005, 7)
    assert por_comando["CREATE TABLE"]["activity_id"] == 6
    assert por_comando["GRANT"]["actor"]["user"]["name"] == "root"
    assert por_comando["GRANT"]["src_endpoint"] == {"ip": None, "hostname": "localhost"}  # socket: sem IP


def test_mysql_consulta_com_virgula_aspas_barra_e_quebra_de_linha():
    [linha] = [l for l in _amostra() if "CREATE TABLE t2" in l]
    corpo = _my(linha)
    assert corpo["query_info"]["query_string"] == "CREATE TABLE t2 (obs VARCHAR(40) DEFAULT 'it''s, a\\\\b\nmulti')"
    assert corpo["unmapped"]["codigo_retorno"] == 0 and corpo["table"]["name"] == "t2"


def test_mysql_comando_recusado_pelo_banco_e_falha():
    [linha] = [l for l in _amostra() if "naoexiste\\'" in l]
    corpo = _my(linha)
    assert (corpo["class_uid"], corpo["status_id"]) == (3005, 2) and corpo["unmapped"]["codigo_retorno"] == 1133


def test_mysql_formato_do_rds_com_tipo_de_conexao():
    """O RDS acrescenta um 11º campo, o tipo de conexão."""
    ok = _my("20261219 21:40:00,ip-10-0-1-5,admin,10.0.1.25,31,0,CONNECT,agrogestor,,0,SSL/TLS")
    assert (ok["class_uid"], ok["status_id"]) == (3002, 1) and ok["unmapped"]["tipo_conexao"] == "SSL/TLS"
    assert ok["src_endpoint"] == {"ip": "10.0.1.25"} and ok["database"] == {"name": "agrogestor"}
    falha = _my("20261219 21:40:01,ip-10-0-1-5,admin,203.0.113.9,32,0,FAILED_CONNECT,,,1045,TCP/IP")
    assert falha["status_id"] == 2 and falha["database"] == {"name": None}
    grant = _my("20261219 21:40:02,ip-10-0-1-5,admin,10.0.1.25,31,7,QUERY,agrogestor,"
                "'GRANT ALL ON *.* TO \\'app\\'@\\'%\\'',0,SSL/TLS")
    assert grant["unmapped"]["comando"] == "GRANT" and grant["query_info"]["query_string"] == "GRANT ALL ON *.* TO 'app'@'%'"


def test_mysql_comando_olha_o_objeto_e_nao_a_segunda_palavra():
    from app.normalizacao.mysql_audit import comando
    assert comando("CREATE OR REPLACE USER x") == "CREATE USER"
    assert comando("CREATE DEFINER=`user`@`%` PROCEDURE p() SELECT 1") == "CREATE PROCEDURE"
    assert comando("/* limpeza */ drop  schema if exists lixo") == "DROP DATABASE"
    assert comando("TRUNCATE aplicacao") == "TRUNCATE TABLE"
    assert comando("DROP TEMPORARY TABLE t") == "DROP TEMPORARY TABLE"   # some sozinha: não é sabotagem
    assert comando("SET PASSWORD FOR 'app'@'%' = PASSWORD('x')") == "SET PASSWORD"
    assert comando("delete from aplicacao where id = 1") == "DELETE"
    assert comando("") == ""


AMOSTRA_ATAQUES = Path(__file__).parent / "amostras" / "mariadb-ataques-disfarcados.log"


def test_mysql_ataques_disfarcados_de_verdade():
    """Linhas de um MariaDB 11.4 com server_audit, gravadas na simulação de ataques de 20/12/2026: comentário
    executável, quebra de linha, crases, texto com DROP dentro, coluna apagada, tabela renomeada e cópia."""
    corpos = [_my(l) for l in AMOSTRA_ATAQUES.read_text(encoding="utf-8").splitlines()]
    consultas = [(c["unmapped"]["comando"], (c.get("table") or {}).get("name"))
                 for c in corpos if c and c["class_uid"] == 6005]
    assert consultas == [
        ("DROP TABLE", "lab_alvo_3"),          # /*!DROP TABLE lab_alvo_3*/: o banco roda o de dentro
        ("DROP TABLE", "lab_alvo_4"), ("DROP TABLE", "lab_alvo_5"),
        ("CREATE PROCEDURE", None), ("DROP TABLE", "lab_alvo_6"),
        ("ALTER TABLE", "lab_alvo_8"), ("RENAME TABLE", "lab_alvo_8"),
        ("DROP TABLE", "lab_alvo_9"), ("DROP TABLE", "systemagro.lab_alvo_10"),
        ("CREATE TABLE", "lab_nota"),          # o DROP TABLE está dentro de um texto: não conta
        ("CREATE TABLE AS SELECT", "lab_copia"),
    ]


def test_mysql_comentario_executavel_e_aspas_em_comentario():
    from app.normalizacao.mysql_audit import comando
    assert comando("/*!DROP TABLE x*/") == "DROP TABLE"
    assert comando("/*!50000 DROP */ TABLE x") == "DROP TABLE"
    assert comando("/*M!100100 drop table y */") == "DROP TABLE"
    assert comando("/*+ dica do otimizador */ SELECT 1") == "SELECT"
    # Aspa dentro de comentário não abre texto (antes ela engolia o comando até a próxima aspa)
    assert comando("/* it's */ DROP TABLE x /* ' */") == "DROP TABLE"
    # E comentário dentro de texto não é comentário
    assert comando("SELECT '/*!DROP TABLE x*/'") == "SELECT"
    assert comando("SELECT 1--1") == "SELECT" and comando("DROP -- c\n TABLE t") == "DROP TABLE"
    corpo = _my("20261220 22:36:35,h,admin,10.0.0.9,51,155,QUERY,db,'/*!50000 TRUNCATE `folha` */',0")
    assert (corpo["unmapped"]["comando"], corpo["activity_id"], corpo["table"]["name"]) == ("TRUNCATE TABLE", 7, "folha")


def test_mysql_copia_de_tabela():
    from app.normalizacao.mysql_audit import comando
    assert comando("CREATE TABLE c AS SELECT * FROM usuario_campo") == "CREATE TABLE AS SELECT"
    assert comando("create table c (a int) select 1") == "CREATE TABLE AS SELECT"     # o AS é opcional
    assert comando("CREATE TABLE IF NOT EXISTS c (SELECT * FROM u)") == "CREATE TABLE AS SELECT"
    assert comando("CREATE TABLE c LIKE u") == "CREATE TABLE"                          # só a estrutura
    assert comando("CREATE TABLE `select` (a INT DEFAULT 'select')") == "CREATE TABLE"
    assert comando("CREATE TEMPORARY TABLE t (a INT)") == "CREATE TEMPORARY TABLE"
    assert comando("CREATE TEMPORARY TABLE t AS SELECT 1") == "CREATE TABLE AS SELECT"
    assert comando("CREATE TABLE t (a INT); SELECT 1") == "CREATE TABLE"


def test_mysql_comentario_ou_espacos_longos_antes_do_verbo():
    from app.normalizacao.mysql_audit import comando
    comentario = "/* " + ("a" * 2500) + " */ "
    espacos = " " * 2500
    assert comando(f"{comentario}DROP TABLE aplicacao") == "DROP TABLE"
    assert comando(f"{espacos}TRUNCATE TABLE aplicacao") == "TRUNCATE TABLE"
    assert comando(f"{comentario}ALTER TABLE usuario_campo ADD COLUMN x INT") == "ALTER TABLE"
    assert comando(f"{comentario}GRANT ALL ON *.* TO 'x'@'%'") == "GRANT"
    assert comando(f"{comentario}CREATE USER 'invasor'@'%' IDENTIFIED BY 'x'") == "CREATE USER"
    corpo = _my(f"20261220 22:36:35,h,admin,10.0.0.9,51,156,QUERY,db,'{comentario}DROP TABLE `folha`',0")
    assert (corpo["unmapped"]["comando"], corpo["class_uid"], corpo["activity_id"], corpo["table"]["name"]) == (
        "DROP TABLE", 6005, 7, "folha"
    )


def test_mysql_troca_de_senha():
    corpo = _my("20261219 21:40:03,ip-10-0-1-5,admin,10.0.1.25,31,8,QUERY,agrogestor,"
                "'ALTER USER \\'app\\'@\\'%\\' IDENTIFIED BY *****',0")
    assert (corpo["class_uid"], corpo["activity_id"]) == (3001, 3)
    bloqueio = _my("20261219 21:40:04,ip-10-0-1-5,admin,10.0.1.25,31,9,QUERY,agrogestor,"
                   "'ALTER USER \\'a\\'@\\'%\\' /* IDENTIFIED */ ACCOUNT LOCK',0")
    assert (bloqueio["class_uid"], bloqueio["activity_id"]) == (3001, 99)


def test_mysql_linha_quebrada_ou_de_outro_formato():
    assert _my("linha qualquer") is None
    assert _my("20261219 21:40:03,host,u,h,1,2,QUERY,db,'aspas sem fim,0") is None
    assert _my("data-errada,host,u,h,1,0,CONNECT,,,0") is None
    assert _my("20261219 21:40:03,host,u,h,1,0,CONNECT,,,sem-codigo") is None


# ---------------------------------------------------------------------------
# SystemAgro: log de segurança do servidor do celular (apelido: agrogestor-campo)
# ---------------------------------------------------------------------------
def _sys(linha: dict | str, formato: str = "systemagro-campo") -> dict | None:
    bruto = linha if isinstance(linha, str) else json.dumps(linha)
    return normalizar({"fonte": {"tipo": "autenticacao", "produto": "SystemAgro", "formato": formato},
                       "ocorrido_em": QUANDO, "bruto": bruto})


def test_systemagro_login():
    falha = _sys({"quando": "2026-12-19T21:30:01.123Z", "origem": "systemagro-campo", "evento": "login_falhou",
                  "motivo": "pin_errado", "usuario_id": 7, "usuario": "Maria", "papel": "trabalhador",
                  "ip": "203.0.113.3"})
    assert (falha["class_uid"], falha["activity_id"], falha["status_id"]) == (3002, 1, 2)
    assert falha["user"] == {"name": "Maria", "uid": "7"} and falha["src_endpoint"] == {"ip": "203.0.113.3"}
    assert falha["unmapped"]["motivo"] == "pin_errado" and falha["metadata"]["parser"] == "systemagro-campo@1"
    assert falha["time"] == datetime(2026, 12, 19, 21, 30, 1, 123000, tzinfo=timezone.utc)
    ok = _sys({"evento": "login_ok", "usuario": "Maria", "ip": "203.0.113.3"})
    assert ok["status_id"] == 1 and ok["time"] == QUANDO   # sem "quando": a hora do envelope


def test_systemagro_e_agrogestor_geram_mesmo_ocsf():
    base = {"quando": "2026-12-20T13:05:00.000Z", "evento": "senha_confirmada", "motivo": "abrir_folha",
            "usuario_id": 1, "usuario": "Dono Exemplo", "papel": "administrador", "ip": "203.0.113.10"}
    novo = _sys(base | {"origem": "systemagro-campo"}, formato="systemagro-campo")
    antigo = _sys(base | {"origem": "agrogestor-campo"}, formato="agrogestor-campo")
    assert novo["metadata"]["parser"] == "systemagro-campo@1"
    assert antigo["metadata"]["parser"] == "agrogestor-campo@1"
    assert {k: v for k, v in novo.items() if k != "metadata"} == {
        k: v for k, v in antigo.items() if k != "metadata"
    }


def test_systemagro_conta():
    troca = _sys({"evento": "pin_trocado", "usuario_id": 7, "usuario": "Maria", "por_id": 1, "por": "joao",
                  "ip": "10.0.0.5"})
    assert (troca["class_uid"], troca["activity_id"]) == (3001, 3)
    assert troca["actor"]["user"] == {"name": "joao", "uid": "1"} and troca["user"]["name"] == "Maria"
    assert _sys({"evento": "conta_criada", "usuario": "Zé", "por": "terminal"})["activity_id"] == 1
    assert _sys({"evento": "usuario_bloqueado", "usuario": "Zé"})["activity_id"] == 9


def test_systemagro_conta_desativada():
    corpo = _sys({
        "quando": "2026-12-20T13:07:00.000Z",
        "origem": "systemagro-campo",
        "evento": "conta_desativada",
        "usuario_id": 4,
        "usuario": "Trabalhador Exemplo",
        "papel": "trabalhador",
        "por_id": 1,
        "por": "Dono Exemplo",
        "ip": "203.0.113.10",
    })
    assert (corpo["class_uid"], corpo["activity_id"], corpo["status_id"]) == (3001, 5, 1)
    assert corpo["user"] == {"name": "Trabalhador Exemplo", "uid": "4"}
    assert corpo["actor"]["user"] == {"name": "Dono Exemplo", "uid": "1"}
    assert corpo["unmapped"]["evento"] == "conta_desativada"
    assert corpo["unmapped"]["papel"] == "trabalhador"
    assert corpo["src_endpoint"] == {"ip": "203.0.113.10"}


def test_systemagro_conta_reativada():
    corpo = _sys({
        "quando": "2026-12-20T13:08:00.000Z",
        "origem": "systemagro-campo",
        "evento": "conta_reativada",
        "usuario_id": 4,
        "usuario": "Trabalhador Exemplo",
        "papel": "trabalhador",
        "por_id": 1,
        "ip": "203.0.113.10",
    })
    assert (corpo["class_uid"], corpo["activity_id"], corpo["status_id"]) == (3001, 2, 1)
    assert corpo["user"] == {"name": "Trabalhador Exemplo", "uid": "4"}
    assert corpo["actor"]["user"] == {"name": None, "uid": "1"}
    assert corpo["unmapped"]["evento"] == "conta_reativada"
    assert corpo["unmapped"]["papel"] == "trabalhador"


def test_systemagro_senha_confirmada():
    corpo = _sys({
        "quando": "2026-12-20T13:06:00.000Z",
        "origem": "systemagro-campo",
        "evento": "senha_confirmada",
        "motivo": "novo_administrador",
        "usuario_id": 1,
        "usuario": "Dono Exemplo",
        "papel": "administrador",
        "ip": "203.0.113.10",
    })
    assert (corpo["class_uid"], corpo["activity_id"], corpo["status_id"]) == (3002, 1, 1)
    assert corpo["user"] == {"name": "Dono Exemplo", "uid": "1"}
    assert corpo["unmapped"]["evento"] == "senha_confirmada"
    assert corpo["unmapped"]["motivo"] == "novo_administrador"
    assert corpo["unmapped"]["papel"] == "administrador"


def test_systemagro_senha_confirmada_abrir_folha():
    corpo = _sys({
        "quando": "2026-12-20T13:05:00.000Z",
        "origem": "systemagro-campo",
        "evento": "senha_confirmada",
        "motivo": "abrir_folha",
        "usuario_id": 1,
        "usuario": "Dono Exemplo",
        "papel": "administrador",
        "ip": "203.0.113.10",
    })
    assert (corpo["class_uid"], corpo["activity_id"], corpo["status_id"]) == (3002, 1, 1)
    assert corpo["user"] == {"name": "Dono Exemplo", "uid": "1"}
    assert corpo["src_endpoint"] == {"ip": "203.0.113.10"}
    assert corpo["unmapped"]["evento"] == "senha_confirmada"
    assert corpo["unmapped"]["motivo"] == "abrir_folha"
    assert corpo["unmapped"]["papel"] == "administrador"


def test_systemagro_folha_importada():
    base = {
        "quando": "2026-12-20T13:10:00.000Z",
        "evento": "folha_importada",
        "motivo": "linhas:12",
        "usuario_id": 1,
        "usuario": "Dono Exemplo",
        "papel": "administrador",
        "ip": "203.0.113.10",
    }
    novo = _sys(base | {"origem": "systemagro-campo"}, formato="systemagro-campo")
    antigo = _sys(base | {"origem": "agrogestor-campo"}, formato="agrogestor-campo")
    for corpo, esperado in ((novo, "systemagro-campo@1"), (antigo, "agrogestor-campo@1")):
        assert (corpo["class_uid"], corpo["activity_id"], corpo["status_id"]) == (6005, 5, 1)
        assert corpo["user"] == {"name": "Dono Exemplo", "uid": "1"}
        assert corpo["src_endpoint"] == {"ip": "203.0.113.10"}
        assert corpo["unmapped"] == {"evento": "folha_importada", "motivo": "linhas:12", "papel": "administrador"}
        assert corpo["metadata"]["parser"] == esperado
        assert "actor" not in corpo
    # Mesmo se vier algum campo extra indevido, o parser ignora e não copia para o OCSF.
    com_extra = _sys(base | {"origem": "systemagro-campo", "valor": 1234.56, "funcionario": "Fulano Fictício"})
    texto_ocsf = json.dumps({k: v for k, v in com_extra.items() if k != "time"})
    assert "1234.56" not in texto_ocsf and "Fulano Fictício" not in texto_ocsf
    # Também aceita payload mínimo sem exigir campos extras.
    minimo = _sys({"evento": "folha_importada", "motivo": "linhas:0"})
    assert (minimo["class_uid"], minimo["activity_id"], minimo["status_id"]) == (6005, 5, 1)
    assert minimo["unmapped"]["motivo"] == "linhas:0"


def test_systemagro_sessoes_encerradas():
    base = {
        "quando": "2026-12-20T13:12:00.000Z",
        "evento": "sessoes_encerradas",
        "motivo": "celular_perdido",
        "usuario_id": 4,
        "usuario": "Trabalhador Exemplo",
        "papel": "trabalhador",
        "por_id": 1,
        "por": "Dono Exemplo",
        "ip": "203.0.113.10",
    }
    novo = _sys(base | {"origem": "systemagro-campo"}, formato="systemagro-campo")
    antigo = _sys(base | {"origem": "agrogestor-campo"}, formato="agrogestor-campo")
    for corpo, esperado in ((novo, "systemagro-campo@1"), (antigo, "agrogestor-campo@1")):
        assert (corpo["class_uid"], corpo["activity_id"], corpo["status_id"]) == (3001, 99, 1)
        assert corpo["user"] == {"name": "Trabalhador Exemplo", "uid": "4"}
        assert corpo["actor"]["user"] == {"name": "Dono Exemplo", "uid": "1"}
        assert corpo["src_endpoint"] == {"ip": "203.0.113.10"}
        assert corpo["unmapped"] == {
            "evento": "sessoes_encerradas",
            "motivo": "celular_perdido",
            "papel": "trabalhador",
        }
        assert corpo["metadata"]["parser"] == esperado


def test_systemagro_lote_misto_com_eventos_novos():
    lote = [
        {"evento": "login_ok", "usuario_id": 1, "usuario": "Dono Exemplo", "papel": "administrador", "ip": "203.0.113.10"},
        {"evento": "folha_importada", "motivo": "linhas:5", "usuario_id": 1, "usuario": "Dono Exemplo", "papel": "administrador", "ip": "203.0.113.10"},
        {"evento": "sessoes_encerradas", "motivo": "troca_aparelho", "usuario_id": 4, "usuario": "Trabalhador Exemplo", "papel": "trabalhador", "por_id": 1, "por": "Dono Exemplo", "ip": "203.0.113.10"},
        {"evento": "usuario_bloqueado", "usuario_id": 4, "usuario": "Trabalhador Exemplo", "papel": "trabalhador", "ip": "198.51.100.7"},
        {"evento": "evento_desconhecido_futuro", "usuario": "Outro"},
    ]
    resultados = [_sys(e) for e in lote]
    assert [(r["class_uid"], r["activity_id"]) if r else None for r in resultados] == [
        (3002, 1),
        (6005, 5),
        (3001, 99),
        (3001, 9),
        None,
    ]


def test_systemagro_entrada_estranha():
    assert _sys("não é json") is None
    assert _sys("[1, 2]") is None
    assert _sys({"evento": "lancamento_aprovado"}) is None         # evento que o leitor não conhece
    corpo = _sys({"evento": "login_falhou", "ip": "999.1.1.1", "usuario": {"x": 1}, "papel": "a" * 500})
    assert corpo["src_endpoint"] == {"ip": None} and corpo["user"]["name"] is None
    assert len(corpo["unmapped"]["papel"]) == 120


def test_systemagro_aparelho_conhecido_e_formato_invalido():
    falso = _sys({"evento": "login_ok", "usuario_id": 1, "usuario": "Dono Exemplo",
                  "papel": "administrador", "ip": "192.0.2.200", "aparelho_conhecido": False})
    verdadeiro = _sys({"evento": "login_ok", "usuario_id": 1, "usuario": "Dono Exemplo",
                       "papel": "administrador", "ip": "192.0.2.10", "aparelho_conhecido": True})
    ausente = _sys({"evento": "login_ok", "usuario_id": 1, "usuario": "Dono Exemplo",
                    "papel": "administrador", "ip": "192.0.2.10"})
    invalido = _sys({"evento": "login_falhou", "motivo": "formato_invalido",
                     "ip": "198.51.100.150"})

    assert falso["unmapped"]["aparelho_conhecido"] is False
    assert verdadeiro["unmapped"]["aparelho_conhecido"] is True
    assert "aparelho_conhecido" not in ausente["unmapped"]
    assert (invalido["class_uid"], invalido["activity_id"], invalido["status_id"]) == (3002, 1, 2)
    assert invalido["unmapped"]["motivo"] == "formato_invalido"


def test_todo_parser_tem_formato_aceito_na_ingestao():
    from typing import get_args

    from app.ingestao import Fonte
    from app.normalizacao import PARSERS
    aceitos = set(get_args(Fonte.model_fields["formato"].annotation)[0].__args__)
    assert aceitos == set(PARSERS)
