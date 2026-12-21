"""MySQL e MariaDB: o log do plugin de auditoria do MariaDB (server_audit), o que o RDS para MySQL usa.

No RDS ele entra pelo option group (MARIADB_AUDIT_PLUGIN) e vai para o CloudWatch Logs com a exportação
"audit". Uma linha por evento, em CSV, sem cabeçalho:

  timestamp,serverhost,username,host,connectionid,queryid,operation,database,object,retcode[,connection_type]

  20261219 21:34:42,ip-10-0-1-5,app,172.17.0.3,5,0,FAILED_CONNECT,,,1045
  20261219 21:34:43,ip-10-0-1-5,root,localhost,10,12,QUERY,agrogestor,'DROP TABLE IF EXISTS `aplicacao`',0
  20261219 21:34:44,ip-10-0-1-5,root,10.0.1.9,12,23,QUERY,agrogestor,'GRANT ALL ON *.* TO \'x\'@\'%\'',1133,TCP/IP

O MariaDB grava 10 campos; o RDS acrescenta o tipo de conexão no fim. A consulta vem entre aspas simples,
com \\' para aspa, \\\\ para barra e \\n para quebra de linha, então pode ter vírgula à vontade: não dá para
cortar a linha com split(","). A hora não tem fuso: o RDS grava em UTC, e é assim que ela é lida.

Conferido com linhas de um MariaDB 11.4 de verdade (api/tests/amostras/mariadb-server_audit.log).
"""
import ipaddress
import re
from datetime import datetime, timezone

VERSAO = 2
TIPOS_DE_CONEXAO = {"Undefined", "TCP/IP", "Socket", "Named pipe", "SSL/TLS", "Shared memory", "SOCKET"}
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "'": "'", '"': '"', "\\": "\\"}

# Comando (as primeiras palavras da consulta, já normalizadas) -> (class_uid, activity_id)
#   3001 Account Change: 1 Create · 3 Password Change · 6 Delete · 99 Other
#   3005 User Access Management: 1 Assign Privileges · 2 Revoke Privileges
#   6005 Datastore Activity: 2 Update · 4 Query · 5 Write · 6 Create · 7 Delete · 99 Other
COMANDOS = {
    "GRANT": (3005, 1), "REVOKE": (3005, 2),
    "CREATE USER": (3001, 1), "DROP USER": (3001, 6), "SET PASSWORD": (3001, 3),
    "ALTER USER": (3001, 99), "RENAME USER": (3001, 99),
    "CREATE ROLE": (3001, 1), "DROP ROLE": (3001, 6),
    "CREATE TABLE": (6005, 6), "CREATE TABLE AS SELECT": (6005, 6),
    "CREATE DATABASE": (6005, 6), "CREATE INDEX": (6005, 6), "CREATE VIEW": (6005, 6),
    "DROP TABLE": (6005, 7), "DROP DATABASE": (6005, 7), "TRUNCATE TABLE": (6005, 7),
    "DROP INDEX": (6005, 7), "DROP VIEW": (6005, 7),
    "ALTER TABLE": (6005, 99), "ALTER DATABASE": (6005, 99), "RENAME TABLE": (6005, 99),
    # Só aparecem se a auditoria de DML estiver ligada (QUERY_DML)
    "SELECT": (6005, 4), "INSERT": (6005, 5), "REPLACE": (6005, 5), "UPDATE": (6005, 2), "DELETE": (6005, 7),
}
# Palavra que diz o que um CREATE, DROP, ALTER ou RENAME atinge. A primeira que aparecer vale: em
# "CREATE OR REPLACE USER" e "CREATE DEFINER=x PROCEDURE" o objeto não é a segunda palavra.
OBJETOS = {"TABLE", "DATABASE", "SCHEMA", "INDEX", "VIEW", "USER", "ROLE", "TRIGGER", "PROCEDURE", "FUNCTION",
           "EVENT", "SERVER", "TABLESPACE"}
# Uma passada só, da esquerda para a direita, como o próprio banco lê: o que vem primeiro decide se é texto
# ou comentário. Assim um ' dentro de comentário não engole o resto da consulta, e um /* dentro de texto não
# vira comentário.
#   /*!50000 DROP TABLE x */ e /*M!100100 ... */ são comentários EXECUTÁVEIS: o banco roda o que está dentro.
#   Aqui sempre se abre o de dentro, mesmo quando a versão pedida é maior que a do servidor (aí o banco não
#   roda): um alerta a mais nesse caso raro é melhor que um DROP escondido.
#   -- só é comentário com espaço depois (no MySQL, 1--1 é conta).
LEXICO = re.compile(r"""
    (?P<executavel>/\*M?!\d*)
  | (?P<comentario>/\*.*?(?:\*/|\Z)|--(?=\s|\Z)[^\n]*|\#[^\n]*)
  | (?P<texto>`(?:[^`]|``)*`|'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")
""", re.S | re.X)
PALAVRA = re.compile(r"[A-Za-z]+")
# CREATE TABLE t AS SELECT ..., CREATE TABLE t SELECT ... (o AS é opcional) e o mesmo com (SELECT ...)
COPIA = re.compile(r"\bSELECT\b", re.I)
TABELA = re.compile(r"\b(?:TRUNCATE(?:\s+TABLE)?|TABLE)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?((?:`[^`]+`|[\w$]+)(?:\.(?:`[^`]+`|[\w$]+))?)",
                    re.I)


def _campos(linha: str) -> list[str] | None:
    """Divide a linha respeitando a consulta entre aspas. None se a linha não tiver o formato."""
    partes = linha.rstrip("\r\n").split(",", 8)   # os 8 primeiros campos nunca têm vírgula
    if len(partes) < 9:
        return None
    resto = partes[8]
    if resto.startswith("'"):
        i, objeto = 1, []
        while i < len(resto):
            c = resto[i]
            if c == "\\" and i + 1 < len(resto):
                objeto.append(ESCAPES.get(resto[i + 1], resto[i + 1]))
                i += 2
                continue
            if c == "'":
                break
            objeto.append(c)
            i += 1
        else:
            return None                                # aspas sem fim: linha cortada
        cauda = resto[i + 1:]
        if not cauda.startswith(","):
            return None
        return partes[:8] + ["".join(objeto)] + cauda[1:].split(",")
    objeto, _, cauda = resto.partition(",")
    return partes[:8] + [objeto] + cauda.split(",")


def _limpar(consulta: str, *, manter_nomes: bool = False) -> str:
    """Tira os comentários (abrindo os executáveis) e os textos entre aspas. Os nomes entre crases (`tabela`)
    ficam só com manter_nomes."""
    def troca(m: re.Match) -> str:
        if manter_nomes and m.group(0).startswith("`"):
            return m.group(0)
        return " "                     # o fim */ de um executável fica sozinho e não tem letra: não atrapalha
    return LEXICO.sub(troca, consulta)


def comando(consulta: str) -> str:
    """'  /* x */ drop  table if exists t' -> 'DROP TABLE'. Nomes entre aspas e comentários não contam,
    mas o que está num comentário executável (/*! ... */) conta, porque o banco roda."""
    limpa = _limpar(consulta)
    palavras = [p.upper() for p in PALAVRA.findall(limpa)[:12]]
    if not palavras:
        return ""
    verbo = palavras[0]
    if verbo == "TRUNCATE":                               # TABLE é opcional no MySQL
        return "TRUNCATE TABLE"
    if verbo in ("CREATE", "DROP", "ALTER", "RENAME"):
        primeiro_comando = limpa.split(";", 1)[0]
        for p in palavras[1:]:
            if p == "TEMPORARY":                          # tabela temporária some sozinha no fim da sessão
                if verbo == "CREATE" and COPIA.search(primeiro_comando):
                    return "CREATE TABLE AS SELECT"       # copia os dados de outra tabela (staging)
                return f"{verbo} TEMPORARY TABLE"
            if p in OBJETOS:
                if verbo == "CREATE" and p == "TABLE" and COPIA.search(primeiro_comando):
                    return "CREATE TABLE AS SELECT"         # copia os dados de outra tabela
                return f"{verbo} {'DATABASE' if p == 'SCHEMA' else p}"
        return verbo
    if palavras[:2] == ["SET", "PASSWORD"]:
        return "SET PASSWORD"
    return verbo


def _ip(host: str) -> str | None:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def normalizar(evento: dict) -> dict | None:
    campos = _campos(evento.get("bruto") or "")
    if campos is None:
        return None
    quando, _servidor, usuario, host, conexao, _consulta_id, operacao, banco, objeto, *fim = campos
    fim = [f for f in fim if f != ""]
    tipo_conexao = fim.pop() if fim and fim[-1] in TIPOS_DE_CONEXAO else None
    if not fim or not fim[-1].lstrip("-").isdigit():
        return None
    retorno = int(fim[-1])
    try:
        hora = datetime.strptime(quando, "%Y%m%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    ip = _ip(host)
    origem = {"ip": ip} if ip or not host else {"ip": None, "hostname": host}
    base = {"time": hora, "src_endpoint": origem, "database": {"name": banco or None},
            "unmapped": {"operacao": operacao, "conexao_id": conexao, "codigo_retorno": retorno,
                         "tipo_conexao": tipo_conexao}}
    status = 1 if retorno == 0 else 2                      # OCSF status_id: 1 = sucesso, 2 = falha

    if operacao in ("CONNECT", "FAILED_CONNECT"):
        return base | {"class_uid": 3002, "activity_id": 1, "user": {"name": usuario},
                       "status_id": 2 if operacao == "FAILED_CONNECT" else status}
    if operacao != "QUERY":
        # DISCONNECT, CHANGEUSER, READ/WRITE de tabela: o bruto fica guardado, mas não entra nas regras.
        # Um DISCONNECT como "login com sucesso" faria a regra de força bruta ver sucesso onde não houve.
        return None
    cmd = comando(objeto)
    class_uid, atividade = COMANDOS.get(cmd, (6005, 99))
    if cmd == "ALTER USER":
        limpa = _limpar(objeto)
        if re.search(r"\bIDENTIFIED\b", limpa, re.I):
            atividade = 3                                  # troca de senha
    corpo = base | {"class_uid": class_uid, "activity_id": atividade, "status_id": status,
                    "actor": {"user": {"name": usuario}}, "query_info": {"query_string": objeto}}
    corpo["unmapped"] = base["unmapped"] | {"comando": cmd}
    if "TABLE" in cmd and (m := TABELA.search(_limpar(objeto, manter_nomes=True))):
        corpo["table"] = {"name": m.group(1).replace("`", "")}
    return corpo
