"""Parsers de log -> corpo OCSF (sem banco)."""
from datetime import datetime, timezone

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
