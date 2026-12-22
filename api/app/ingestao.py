"""Ingestão: o coletor manda o lote, a API valida, sela (hash) e grava o fato bruto no MongoDB."""
import ipaddress
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from pymongo.errors import BulkWriteError
from sqlalchemy import bindparam, text

from .auth import chave_coletor
from .coletores import Coletor
from .config import settings
from .db import mongo, mysql
from .dominio import em_milissegundos, hash_evento, sha256
from .normalizacao import normalizar

router = APIRouter(prefix="/api", tags=["ingestão"])
MAX_ID = 4_294_967_295  # INT UNSIGNED do MySQL
INT64 = 2 ** 63


def _cabe_no_bson(valor) -> bool:
    """O BSON guarda inteiros de até 64 bits: um maior derrubaria a gravação com erro 500."""
    if isinstance(valor, bool):
        return True
    if isinstance(valor, int):
        return -INT64 <= valor < INT64
    if isinstance(valor, dict):
        return all(_cabe_no_bson(v) for v in valor.values())
    if isinstance(valor, list):
        return all(_cabe_no_bson(v) for v in valor)
    return True


class Fonte(BaseModel):
    tipo: Literal["autenticacao", "firewall", "ids", "edr", "dns", "banco_dados"]
    produto: str = Field(max_length=80)
    coletor: str | None = Field(default=None, max_length=80)   # rótulo declarado pelo agente
    # Escolhe o parser (app.normalizacao.PARSERS)
    formato: Literal["windows-security", "postgresql", "mysql-audit", "systemagro-campo", "agrogestor-campo"] | None = None


class Rede(BaseModel):
    ip_origem: str | None = Field(default=None, max_length=45)
    ip_destino: str | None = Field(default=None, max_length=45)
    porta_destino: int | None = Field(default=None, ge=0, le=65535)
    protocolo: str | None = Field(default=None, max_length=10)

    @field_validator("ip_origem", "ip_destino")
    @classmethod
    def ip_valido(cls, v: str | None) -> str | None:
        """Só aceita IP de verdade: o valor vai para título, histórico e log do motor."""
        if v is None or v.strip() in ("", "-"):  # o Windows grava "-" quando não há IP
            return None
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("IP inválido") from None
        return v


class EventoIn(BaseModel):
    organizacao_id: int = Field(gt=0, le=MAX_ID)
    ativo_id: int | None = Field(default=None, gt=0, le=MAX_ID)  # se vier vazio, resolve pelo IP de destino
    fonte: Fonte
    ocorrido_em: datetime
    severidade: int | None = Field(default=None, ge=0, le=10)
    rede: Rede | None = None
    dados: dict[str, Any] = Field(default_factory=dict)
    bruto: str = Field(min_length=1, max_length=65536)  # o log original, como chegou
    # Identificador do evento na origem (o eventId do CloudWatch Logs, por exemplo). Com ele, o mesmo evento
    # nunca entra duas vezes, mesmo que o coletor o mande de novo em outro lote: quem lê com sobreposição
    # (para não perder log atrasado) não precisa lembrar o que já mandou.
    id_origem: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:/=+-]{1,128}$")

    @field_validator("ocorrido_em")
    @classmethod
    def em_utc(cls, v: datetime) -> datetime:
        return em_milissegundos(v)

    @field_validator("dados")
    @classmethod
    def numeros_que_cabem(cls, v: dict[str, Any]) -> dict[str, Any]:
        if not _cabe_no_bson(v):
            raise ValueError("número inteiro fora do intervalo de 64 bits")
        return v


class Lote(BaseModel):
    # Escolhido pelo coletor e repetido no reenvio: o mesmo lote nunca entra duas vezes.
    # Sem ele, a API sorteia um, e um reenvio depois de timeout duplica os eventos.
    lote_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    eventos: list[EventoIn] = Field(min_length=1, max_length=1000)


def _resolver_ativos(eventos: list[EventoIn]) -> dict[tuple[int, str], int]:
    """(organizacao_id, ip) -> ativo_id, uma consulta por lote (usa o índice organizacao_id, ip)."""
    pares = {(e.organizacao_id, e.rede.ip_destino) for e in eventos
             if e.ativo_id is None and e.rede and e.rede.ip_destino}
    if not pares:
        return {}
    ips = sorted({ip for _, ip in pares})
    with mysql().connect() as c:
        rows = c.execute(text("""
            SELECT id, organizacao_id, ip FROM ativos
             WHERE ip IN :ips AND desativado_em IS NULL""").bindparams(bindparam("ips", expanding=True)),
            {"ips": ips}).all()
    return {(r.organizacao_id, r.ip): r.id for r in rows}


def _fora_do_prazo(eventos: list[EventoIn], agora: datetime) -> list[int]:
    """Índices com data impossível: no futuro além da tolerância, ou mais antiga que a retenção.

    Sem isso, um coletor com relógio errado (ou uma chave vazada) plantaria eventos no futuro, para
    disparar ou esconder correlações, ou no passado, onde nenhuma regra olha.
    """
    cfg = settings()
    limite_futuro = agora + timedelta(seconds=cfg.relogio_tolerancia_s)
    limite_passado = agora - timedelta(days=cfg.retencao_dias)
    return [i for i, e in enumerate(eventos) if not limite_passado <= e.ocorrido_em <= limite_futuro]


@router.post("/eventos", status_code=201)
def receber(lote: Lote, coletor: Coletor = Depends(chave_coletor)):
    # Toda chave é presa a um cliente: o coletor só grava eventos do próprio cliente
    if any(e.organizacao_id != coletor.organizacao_id for e in lote.eventos):
        raise HTTPException(403, "Esta chave de coletor só envia eventos da própria organização")
    agora = em_milissegundos(datetime.now(timezone.utc))
    fora = _fora_do_prazo(lote.eventos, agora)
    if fora:
        raise HTTPException(422, {"erro": "ocorrido_em fora do intervalo aceito (confira o relógio do coletor)",
                                  "eventos": fora[:50]})
    informados = sorted({e.ativo_id for e in lote.eventos if e.ativo_id is not None})
    if informados:
        with mysql().connect() as c:
            dono_do_ativo = dict(c.execute(
                text("SELECT id, organizacao_id FROM ativos WHERE id IN :ids")
                .bindparams(bindparam("ids", expanding=True)), {"ids": informados}).all())
        # ativo_id de outro cliente ligaria o incidente (e o detalhe que o gestor vê) a um ativo alheio
        alheios = sorted({e.ativo_id for e in lote.eventos
                          if e.ativo_id is not None and dono_do_ativo.get(e.ativo_id) != e.organizacao_id})
        if alheios:
            raise HTTPException(422, f"Ativo inexistente na organização do evento: {alheios}")

    ativos = _resolver_ativos(lote.eventos)
    lote_id = lote.lote_id or uuid.uuid4().hex
    documentos = []
    for i, e in enumerate(lote.eventos):
        ativo_id = e.ativo_id
        if ativo_id is None and e.rede and e.rede.ip_destino:
            ativo_id = ativos.get((e.organizacao_id, e.rede.ip_destino))
        doc = {
            "organizacao_id": e.organizacao_id,
            "coletor_id": coletor.id,                 # quem entregou, autenticado (não o rótulo declarado)
            "lote_id": lote_id,
            # Índice único: o reenvio não duplica. O uid entra no hash, então a origem fica selada junto
            "evento_uid": (sha256(f"{coletor.id}|origem|{e.id_origem}") if e.id_origem
                           else sha256(f"{coletor.id}|{lote_id}|{i}")),
            "ativo_id": ativo_id,                     # None = fora do inventário
            "fonte": e.fonte.model_dump(exclude_none=True),
            "ocorrido_em": e.ocorrido_em,
            "recebido_em": agora,
            "severidade": e.severidade,
            "rede": e.rede.model_dump(exclude_none=True) if e.rede else None,
            "dados": json.loads(json.dumps(e.dados)),  # garante JSON puro
            "bruto": e.bruto,
        }
        if e.id_origem:
            doc["id_origem"] = e.id_origem             # fora do hash (eventos antigos não têm o campo), mas o
                                                       # evento_uid, que entra, é derivado dele
        doc["hash_evento"] = hash_evento(doc)          # base da cadeia de custódia: cobre o evento inteiro
        corpo = normalizar(doc)                        # derivado, fora do hash: refeito a partir do bruto
        if corpo:
            doc["ocsf"] = corpo
        documentos.append(doc)

    inseridos = len(documentos)
    try:
        mongo().eventos.insert_many(documentos, ordered=False)
    except BulkWriteError as erro:
        if any(w["code"] != 11000 for w in erro.details["writeErrors"]):
            raise
        inseridos = erro.details["nInserted"]          # o resto já tinha chegado num envio anterior
    return {"recebidos": inseridos, "duplicados": len(documentos) - inseridos, "lote_id": lote_id}


@router.post("/sinal")
def sinal(coletor: Coletor = Depends(chave_coletor)):
    """O coletor leu todas as fontes, mesmo sem nada novo para mandar. Conferir a chave já grava o último uso
    dela, que o painel mostra como último contato do projeto (app.projetos)."""
    return {"ok": True}
