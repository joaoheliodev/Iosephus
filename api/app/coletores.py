"""Credenciais dos coletores: uma por coletor, presa a um cliente, revogável sem reiniciar nada.

Formato da chave: ios_<id>_<segredo>. O banco guarda só o SHA-256 do segredo, então a chave aparece uma
única vez, na criação. SHA-256, e não Argon2 como nas senhas, porque o segredo tem 256 bits aleatórios: não
há dicionário que o adivinhe, e um hash lento a cada requisição de ingestão viraria um jeito fácil de
derrubar a API.

Trocar a chave sem parar a coleta: crie um coletor novo, troque a chave no agente e revogue o antigo.
"""
import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from .db import mysql, utc

FORMATO = re.compile(r"^ios_([1-9][0-9]{0,9})_([A-Za-z0-9_-]{43})$")
CACHE_S = 30   # uma revogação vale em até 30 s, sem reiniciar a API
USO_S = 60     # ultimo_uso_em é gravado no máximo uma vez por minuto por coletor
SINAL_S = 300  # um coletor vivo usa a chave a cada ciclo (POST /api/sinal); passou disso, está sem sinal
_HASH_FALSO = hashlib.sha256(secrets.token_bytes(32)).hexdigest()

_cache: dict[int, tuple[float, object]] = {}
_ultimo_uso: dict[int, float] = {}
_trava = threading.Lock()


@dataclass(frozen=True)
class Coletor:
    id: int
    organizacao_id: int


def _sha256(texto: str) -> str:
    return hashlib.sha256(texto.encode()).hexdigest()


def _buscar(coletor_id: int):
    agora = time.monotonic()
    with _trava:
        item = _cache.get(coletor_id)
        if item and agora - item[0] < CACHE_S:
            return item[1]
    with mysql().connect() as c:
        linha = c.execute(text("""
            SELECT id, organizacao_id, segredo_sha256, expira_em, revogado_em
              FROM coletores WHERE id = :i"""), {"i": coletor_id}).first()
    with _trava:
        if len(_cache) >= 10_000:  # memória limitada, mesmo com ids inventados
            _cache.clear()
        _cache[coletor_id] = (agora, linha)
    return linha


def _registrar_uso(coletor_id: int) -> None:
    agora = time.monotonic()
    with _trava:
        if agora - _ultimo_uso.get(coletor_id, -USO_S) < USO_S:
            return
        _ultimo_uso[coletor_id] = agora
    with mysql().begin() as c:
        c.execute(text("UPDATE coletores SET ultimo_uso_em = UTC_TIMESTAMP() WHERE id = :i"), {"i": coletor_id})


def autenticar(chave: str) -> Coletor | None:
    """O coletor dono da chave, ou None se ela for inválida, revogada ou vencida."""
    encontrado = FORMATO.match(chave or "")
    linha = _buscar(int(encontrado.group(1))) if encontrado else None
    # Compara sempre, com ou sem coletor: o tempo de resposta não diz qual parte da chave estava certa
    recebido = _sha256(encontrado.group(2) if encontrado else (chave or ""))
    confere = secrets.compare_digest(recebido, linha.segredo_sha256 if linha else _HASH_FALSO)
    if not (linha and confere):
        return None
    if linha.revogado_em is not None:
        return None
    if linha.expira_em is not None and utc(linha.expira_em) <= datetime.now(timezone.utc):
        return None
    _registrar_uso(linha.id)
    return Coletor(linha.id, linha.organizacao_id)


def situacao(coletor, agora: datetime) -> str:
    """REVOGADO, VENCIDO, NUNCA_USADO, SEM_SINAL ou ATIVO, a partir de uma linha da tabela coletores."""
    if coletor.revogado_em is not None:
        return "REVOGADO"
    if coletor.expira_em is not None and utc(coletor.expira_em) <= agora:
        return "VENCIDO"
    if coletor.ultimo_uso_em is None:
        return "NUNCA_USADO"
    return "SEM_SINAL" if agora - utc(coletor.ultimo_uso_em) > timedelta(seconds=SINAL_S) else "ATIVO"


def esquecer_cache() -> None:
    with _trava:
        _cache.clear()
        _ultimo_uso.clear()


# --------------------------------------------------------------- administração (CLI, conta ios_admin)
def criar(organizacao_id: int, nome: str, dias: int | None = None) -> str:
    """Cria o coletor e devolve a chave. Ela não fica guardada em lugar nenhum: só o hash."""
    segredo = secrets.token_urlsafe(32)  # 32 bytes aleatórios = 43 caracteres
    expira = (datetime.now(timezone.utc) + timedelta(days=dias)).replace(tzinfo=None) if dias else None
    with mysql().begin() as c:
        r = c.execute(text("""
            INSERT INTO coletores (organizacao_id, nome, segredo_sha256, expira_em)
            VALUES (:o, :n, :h, :e)"""), {"o": organizacao_id, "n": nome, "h": _sha256(segredo), "e": expira})
    return f"ios_{r.lastrowid}_{segredo}"


def revogar(coletor_id: int) -> bool:
    with mysql().begin() as c:
        r = c.execute(text("UPDATE coletores SET revogado_em = UTC_TIMESTAMP() "
                           "WHERE id = :i AND revogado_em IS NULL"), {"i": coletor_id})
    return r.rowcount == 1


def listar(organizacao_id: int | None = None) -> list:
    with mysql().connect() as c:
        return c.execute(text("""
            SELECT c.id, o.nome AS cliente, c.nome, c.criado_em, c.expira_em, c.revogado_em, c.ultimo_uso_em
              FROM coletores c JOIN organizacoes o ON o.id = c.organizacao_id
             WHERE (:org IS NULL OR c.organizacao_id = :org)
             ORDER BY c.id"""), {"org": organizacao_id}).all()
