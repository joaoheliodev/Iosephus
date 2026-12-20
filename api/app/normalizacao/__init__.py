"""Normalização: cada formato de log vira o mesmo corpo OCSF, e as regras do motor leem só esse corpo.

O corpo é derivado e fica fora do hash do evento (app.dominio.CAMPOS_DO_HASH): se um parser melhorar, dá
para refazê-lo a partir do bruto e dos campos enviados pelo coletor.

Perfil usado (OCSF 1.x), o mínimo que as regras precisam:
  Authentication 3002 · Account Change 3001 · User Access Management 3005 · Datastore Activity 6005
Os números de classe e de atividade vêm do OCSF; confira em schema.ocsf.io para a versão que fixar.
"""
import logging

from . import mysql_audit, postgresql, systemagro, windows

log = logging.getLogger("iosephus.normalizacao")
VERSAO_OCSF = "1.3.0"
PARSERS = {"windows-security": windows, "postgresql": postgresql, "mysql-audit": mysql_audit,
           "systemagro-campo": systemagro, "agrogestor-campo": systemagro}


def normalizar(evento: dict) -> dict | None:
    """Corpo OCSF do evento, ou None se o formato não for conhecido ou a linha não for reconhecida."""
    formato = (evento.get("fonte") or {}).get("formato")
    modulo = PARSERS.get(formato)
    if modulo is None:
        return None
    try:
        corpo = modulo.normalizar(evento)
    except Exception:  # um parser com defeito não pode derrubar a ingestão: o evento entra só com o bruto
        log.exception("normalização %s falhou", formato)
        return None
    if corpo is not None:
        corpo["metadata"] = {"version": VERSAO_OCSF, "parser": f"{formato}@{modulo.VERSAO}"}
    return corpo
