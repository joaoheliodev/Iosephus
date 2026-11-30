"""PostgreSQL: linhas de log do RDS/Aurora (log_line_prefix %t:%r:%u@%d:[%p]:), com e sem pgaudit.

  2026-11-29 03:22:02 UTC:10.0.1.25(51234):app_loja@loja:[12345]:LOG:  AUDIT: SESSION,3,1,READ,SELECT,...
  2026-11-29 03:22:11 UTC:203.0.113.45(40112):postgres@loja:[12399]:FATAL:  password authentication failed ...

A parte depois de "AUDIT: " é CSV de verdade: a consulta pode ter vírgula, aspas e quebra de linha.
"""
import csv
import io
import re
from datetime import datetime, timezone

VERSAO = 1
PREFIXO_RDS = re.compile(
    r"^(?P<quando>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC:(?P<ip>[^(:]*)(?:\((?P<porta>\d+)\))?:"
    r"(?P<usuario>[^@]*)@(?P<banco>[^:]*):\[(?P<pid>\d+)\]:(?P<nivel>[A-Z]+):\s+(?P<msg>.*)$", re.S)
# (classe do pgaudit, comando) -> (class_uid, activity_id)
ATIVIDADE = {
    ("READ", "SELECT"): (6005, 4),            # Datastore Activity: Query
    ("WRITE", "INSERT"): (6005, 5),           # Write
    ("WRITE", "UPDATE"): (6005, 2),           # Update
    ("WRITE", "DELETE"): (6005, 7),           # Delete
    ("WRITE", "TRUNCATE TABLE"): (6005, 7),
    ("DDL", "CREATE TABLE"): (6005, 6),       # Create
    ("DDL", "DROP TABLE"): (6005, 7),
    ("DDL", "DROP DATABASE"): (6005, 7),
    ("ROLE", "GRANT"): (3005, 1),             # User Access Management: Assign Privileges
    ("ROLE", "REVOKE"): (3005, 2),            # Revoke Privileges
    ("ROLE", "CREATE ROLE"): (3001, 1),       # Account Change: Create
    ("ROLE", "ALTER ROLE"): (3001, 99),       # Other
    ("ROLE", "DROP ROLE"): (3001, 6),         # Delete
}


def normalizar(evento: dict) -> dict | None:
    m = PREFIXO_RDS.match(evento.get("bruto") or "")
    if not m:
        return None
    base = {"time": datetime.strptime(m["quando"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc),
            "src_endpoint": {"ip": m["ip"] or None, "port": int(m["porta"]) if m["porta"] else None},
            "database": {"name": m["banco"]}}
    msg = m["msg"]
    if msg.startswith("AUDIT: "):
        campos = next(csv.reader(io.StringIO(msg[len("AUDIT: "):])))
        classe, comando, objeto, consulta = campos[3], campos[4], campos[6], campos[7]
        class_uid, atividade = ATIVIDADE.get((classe, comando), (6005, 99))
        corpo = base | {"class_uid": class_uid, "activity_id": atividade, "status_id": 1,
                        "actor": {"user": {"name": m["usuario"]}},
                        "query_info": {"query_string": consulta},
                        "unmapped": {"pgaudit_classe": classe, "comando": comando,
                                     "linhas": campos[9] if len(campos) > 9 else None}}
        if objeto:
            corpo["table"] = {"name": objeto}
        return corpo
    if "password authentication failed" in msg:
        return base | {"class_uid": 3002, "activity_id": 1, "status_id": 2, "user": {"name": m["usuario"]}}
    if msg.startswith("connection authorized"):
        return base | {"class_uid": 3002, "activity_id": 1, "status_id": 1, "user": {"name": m["usuario"]}}
    return None
