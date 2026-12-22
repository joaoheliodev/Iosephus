"""Motor: correlaciona eventos (MongoDB), cria alertas e promove a incidente (MySQL).

Detecção: o gatilho é a CHEGADA de um evento interessante (recebido_em depois do checkpoint da regra), e a
janela é medida no TEMPO DO EVENTO, para trás a partir dele. Assim um log que chega atrasado, ou um motor
que ficou parado, não faz o ataque sumir; e a ordem dos fatos importa (falhas e depois o sucesso).

Ordem que garante consistência entre os dois bancos:
  1. alerta com chave de deduplicação única (dois motores ao mesmo tempo: o banco aceita um só)
  2. copia os eventos do alerta para evidencias (MongoDB, só acréscimo, sem TTL)
  3. transação no MySQL: incidente novo, ou o incidente aberto do mesmo ataque, + evidências + histórico
  4. só depois marca o alerta como PROMOVIDO
Se cair no meio, a reconciliação conserta: cada passo é idempotente (índice único na cópia, chave primária
em incidente_alerta).
"""
import hashlib
import ipaddress
import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated, Iterator, Literal, Union

from bson import ObjectId
from bson.regex import Regex
from pydantic import BaseModel, ConfigDict, Field, IPvAnyNetwork, StrictBool, TypeAdapter, ValidationError, field_validator
from pymongo.errors import BulkWriteError, DuplicateKeyError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from .config import settings
from .db import mongo, mysql
from .dominio import (MAX_REFERENCIAS_ALERTA, em_milissegundos, hash_evento, origem_de, padroes_da_origem,
                      severidade_alerta)

log = logging.getLogger("iosephus.motor")
EPOCA = datetime(1970, 1, 1, tzinfo=timezone.utc)
# Volta um pouco a cada ciclo: duas réplicas da API podem gravar lotes com recebido_em fora de ordem, e um
# lote gravado um instante depois de o checkpoint avançar seria pulado para sempre. Reprocessar não repete
# alerta (chave_dedup é única).
SOBREPOSICAO = timedelta(minutes=2)
TETO_CONTAGEM = 10_000  # o resumo diz "10000 ou mais": contar 1 milhão de falhas não muda a decisão


class SemSLA(Exception):
    """Nem o cliente nem o provedor têm SLA para a severidade: o incidente não pode nascer sem prazo."""


# ---------------------------------------------------------------------------
# Regras: a condição é validada antes de rodar; uma regra malformada é pulada, as outras seguem
# ---------------------------------------------------------------------------
class ForcaBrutaComSucesso(BaseModel):
    """N falhas de login e depois 1 sucesso, do mesmo IP contra o mesmo ativo, dentro da janela.
    No IPv6 da internet, "mesmo IP" é a mesma rede /64, aqui e nas outras condições (dominio.origem_de)."""
    tipo: Literal["forca_bruta_com_sucesso"]
    classe_ocsf: Literal[3002] = 3002            # Authentication: Windows, PostgreSQL, ... (app.normalizacao)
    limiar_falhas: int = Field(ge=2, le=100_000)
    janela_min: int = Field(ge=1, le=24 * 60)


CAMPO_OCSF = re.compile(r"^[a-z][a-z_]*(\.[a-z][a-z_]*){0,4}$")   # caminho no corpo OCSF, sem operador


class FiltroEventos(BaseModel):
    """Quais eventos uma regra olha. Cada item é uma igualdade com um dos valores listados.

    Os valores são só texto ou número: nada do que vem da tabela de regras vira operador do MongoDB.
    """
    model_config = ConfigDict(extra="forbid")
    classe_ocsf: int = Field(ge=1, le=999_999)                     # ocsf.class_uid
    atividades: list[int] | None = Field(default=None, min_length=1, max_length=50)  # ocsf.activity_id
    status: Literal[1, 2] | None = None                            # ocsf.status_id: 1 sucesso, 2 falha
    formatos: list[str] | None = Field(default=None, min_length=1, max_length=20)    # fonte.formato
    campos: dict[str, list[StrictBool | str | int]] = Field(default_factory=dict, max_length=10)  # outros, no corpo OCSF

    @field_validator("campos")
    @classmethod
    def caminhos_seguros(cls, v: dict) -> dict:
        for caminho, valores in v.items():
            if not CAMPO_OCSF.match(caminho):
                raise ValueError(f"campo inválido: {caminho!r}")
            if not 1 <= len(valores) <= 100:
                raise ValueError(f"campo {caminho!r}: de 1 a 100 valores")
        return v

    def consulta(self) -> dict:
        q: dict = {"ocsf.class_uid": self.classe_ocsf}
        if self.atividades:
            q["ocsf.activity_id"] = {"$in": self.atividades}
        if self.status:
            q["ocsf.status_id"] = self.status
        if self.formatos:
            q["fonte.formato"] = {"$in": self.formatos}
        for caminho, valores in self.campos.items():
            q[f"ocsf.{caminho}"] = {"$in": valores}
        return q


class EventoUnico(BaseModel):
    """Um evento basta: GRANT, usuário novo, DROP TABLE... Cada evento vira um alerta, e os do mesmo IP contra
    o mesmo ativo caem no mesmo incidente enquanto ele estiver aberto."""
    tipo: Literal["evento_unico"]
    filtro: FiltroEventos
    ip_fora_de: list[IPvAnyNetwork] | None = None   # só vale de IP fora destas redes (vazio: de qualquer um)


class LimiarPorIp(BaseModel):
    """N eventos do mesmo IP contra o mesmo ativo dentro da janela (ex.: PINs errados sem nenhum acerto).
    Com limiar 1 e ip_fora_de, vira "conexão de um IP que não devia falar com este banco"."""
    tipo: Literal["limiar_por_ip"]
    filtro: FiltroEventos
    limiar: int = Field(ge=1, le=100_000)
    janela_min: int = Field(ge=1, le=24 * 60)
    ip_fora_de: list[IPvAnyNetwork] | None = None

    def origem(self, ip: str) -> str:
        """Com ip_fora_de, cada IPv6 conta sozinho: a lista pode liberar um IP e não o vizinho dele."""
        return ip if self.ip_fora_de else origem_de(ip)


Condicao = Annotated[Union[ForcaBrutaComSucesso, EventoUnico, LimiarPorIp], Field(discriminator="tipo")]
CONDICAO = TypeAdapter(Condicao)


@dataclass(frozen=True)
class Regra:
    id: int
    nome: str
    versao: int
    tecnica_mitre: str
    severidade: str
    condicao: ForcaBrutaComSucesso | EventoUnico | LimiarPorIp


@dataclass
class Achado:
    organizacao_id: int
    ativo_id: int | None
    origem: str | None         # o IP ou, no IPv6, a rede. None: o log não trouxe IP (conexão pelo socket)
    ips: list[str]             # os IPs dos eventos, para procurar na inteligência de ameaças
    momento: datetime          # hora (do evento) que ancora a janela: o login bem-sucedido
    eventos_ids: list
    resumo: dict
    chave: str | None = None   # deduplicação própria (evento_unico: o próprio evento); None = janela da regra


def _regras_ativas() -> list[Regra]:
    with mysql().connect() as c:
        rows = c.execute(text("""
            SELECT id, nome, versao, tecnica_mitre, severidade, condicao
              FROM regras_deteccao WHERE ativa""")).all()
    regras = []
    for r in rows:
        try:
            bruto = r.condicao if isinstance(r.condicao, dict) else json.loads(r.condicao)
            condicao = CONDICAO.validate_python(bruto)
        except (ValidationError, ValueError) as erro:
            log.error("regra %s ignorada: condição inválida (%s)", r.id, erro)
            continue
        regras.append(Regra(r.id, r.nome, r.versao, r.tecnica_mitre, r.severidade, condicao))
    return regras


def _checkpoint(regra_id: int) -> datetime:
    doc = mongo().motor_estado.find_one({"_id": f"regra:{regra_id}"})
    return doc["checkpoint"] if doc else EPOCA


def _avancar_checkpoint(regra_id: int, visto: datetime) -> None:
    mongo().motor_estado.update_one({"_id": f"regra:{regra_id}"},
                                    {"$max": {"checkpoint": visto}}, upsert=True)


# ---------------------------------------------------------------------------
# Detectores
# ---------------------------------------------------------------------------
def _toda_a_rede_de(ip: str) -> str | dict:
    """Valor para comparar com ocsf.src_endpoint.ip: o IP ou, no IPv6 da internet, qualquer um da rede dele."""
    padroes = padroes_da_origem(ip)
    # Regex do BSON, e não re.compile: a do Python leva a opção "u", e com ela o MongoDB não usa a faixa do índice
    return {"$in": [ip, *(Regex(p) for p in padroes)]} if padroes else ip


def _ips_dos(eventos: list[dict]) -> list[str]:
    return sorted({ip for e in eventos if (ip := _ip_do(e))})


def _forca_bruta_com_sucesso(regra: Regra) -> Iterator[Achado]:
    c = regra.condicao
    m = mongo()
    janela = timedelta(minutes=c.janela_min)
    ponto = _checkpoint(regra.id)
    visto = ponto
    sucessos = m.eventos.find({"ocsf.class_uid": c.classe_ocsf, "ocsf.status_id": 1,
                               "recebido_em": {"$gt": ponto - SOBREPOSICAO},
                               "ocsf.src_endpoint.ip": {"$ne": None}}).sort("recebido_em", 1)
    for s in sucessos:
        visto = max(visto, s["recebido_em"])
        try:
            achado = _avaliar_sucesso(c, s, janela)
        except Exception:  # um documento estranho não pode travar a regra para sempre
            log.exception("regra %s: evento %s ignorado", regra.id, s.get("_id"))
            continue
        if achado:
            yield achado
    _avancar_checkpoint(regra.id, visto)


def _avaliar_sucesso(c: ForcaBrutaComSucesso, sucesso: dict, janela: timedelta) -> Achado | None:
    m = mongo()
    ip = sucesso["ocsf"]["src_endpoint"]["ip"]
    # $lte, não $lt: muito log marca a hora em segundos (o PostgreSQL com %t, por exemplo), e num ataque
    # automatizado as últimas falhas caem no mesmo segundo do login que deu certo. O sucesso em si nunca
    # entra na conta: aqui só vale status_id 2 (falha).
    falhas_antes = {"organizacao_id": sucesso["organizacao_id"], "ativo_id": sucesso.get("ativo_id"),
                    "ocsf.src_endpoint.ip": _toda_a_rede_de(ip),
                    "ocsf.class_uid": c.classe_ocsf, "ocsf.status_id": 2,
                    "ocorrido_em": {"$gte": sucesso["ocorrido_em"] - janela, "$lte": sucesso["ocorrido_em"]}}
    # limit: para de contar no limiar, então o custo não cresce com o tamanho do ataque
    if m.eventos.count_documents(falhas_antes, limit=c.limiar_falhas) < c.limiar_falhas:
        return None
    falhas = m.eventos.count_documents(falhas_antes, limit=TETO_CONTAGEM)
    ultimas = list(m.eventos.find(falhas_antes, {"_id": 1, "ocorrido_em": 1, "ocsf.user.name": 1,
                                                 "ocsf.src_endpoint.ip": 1})
                   .sort("ocorrido_em", -1).limit(MAX_REFERENCIAS_ALERTA - 1))
    ultimas.reverse()
    origem = origem_de(ip)
    usuarios = sorted({u for d in ultimas + [sucesso]
                       if (u := ((d.get("ocsf") or {}).get("user") or {}).get("name"))})
    return Achado(
        organizacao_id=sucesso["organizacao_id"], ativo_id=sucesso.get("ativo_id"),
        origem=origem, ips=_ips_dos(ultimas + [sucesso]),
        momento=sucesso["ocorrido_em"], eventos_ids=[d["_id"] for d in ultimas] + [sucesso["_id"]],
        resumo={"ip_origem": origem, "usuarios_alvo": usuarios, "falhas": falhas,
                "falhas_truncado": falhas >= TETO_CONTAGEM, "sucessos": 1,
                "primeiro_evento": ultimas[0]["ocorrido_em"], "ultimo_evento": sucesso["ocorrido_em"],
                "janela_min": c.janela_min,
                "descricao": (f'{falhas}{"+" if falhas >= TETO_CONTAGEM else ""} falhas e depois 1 login certo '
                              f'de {origem} em até {c.janela_min} min'
                              f'{" (" + ", ".join(usuarios[:5]) + ")" if usuarios else ""}')})


def _ip_do(evento: dict) -> str | None:
    return ((evento.get("ocsf") or {}).get("src_endpoint") or {}).get("ip")


def _usuario_do(evento: dict) -> str | None:
    ocsf = evento.get("ocsf") or {}
    return ((ocsf.get("user") or {}).get("name")
            or ((ocsf.get("actor") or {}).get("user") or {}).get("name"))


def _dentro(ip: str, redes) -> bool:
    try:
        endereco = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(endereco.version == r.version and endereco in r for r in redes)


def _acao_do(evento: dict) -> str:
    """O que aconteceu, numa palavra para o histórico: o comando SQL, o evento do aplicativo..."""
    ocsf = evento.get("ocsf") or {}
    extra = ocsf.get("unmapped") or {}
    acao = (extra.get("comando") or extra.get("evento")
            or f'classe OCSF {ocsf.get("class_uid")}/{ocsf.get("activity_id")}')
    if extra.get("evento") and extra.get("motivo"):   # senha_confirmada (abrir_folha)
        acao = f'{acao} ({extra["motivo"]})'
    return str(acao)[:80]


def _evento_unico(regra: Regra) -> Iterator[Achado]:
    c = regra.condicao
    ponto = _checkpoint(regra.id)
    visto = ponto
    novos = mongo().eventos.find(c.filtro.consulta() | {"recebido_em": {"$gt": ponto - SOBREPOSICAO}}
                                 ).sort("recebido_em", 1)
    for e in novos:
        visto = max(visto, e["recebido_em"])
        try:
            ip = _ip_do(e)
            if c.ip_fora_de and (ip is None or _dentro(ip, c.ip_fora_de)):
                continue
            ocsf = e.get("ocsf") or {}
            autor = ((ocsf.get("actor") or {}).get("user") or {}).get("name")
            conta = (ocsf.get("user") or {}).get("name")
            autor, conta = (autor, conta) if autor else (conta, None)   # login: a conta é quem age
            acao = _acao_do(e)
            consulta = (ocsf.get("query_info") or {}).get("query_string")
            falhou = ocsf.get("status_id") == 2
            recusado = " (recusado pelo banco)" if "comando" in (ocsf.get("unmapped") or {}) else " (recusado)"
            descricao = (f'{acao}{recusado if falhou else ""}'
                         f'{f" (conta {conta})" if conta and conta != autor else ""}'
                         f'{f" por {autor}" if autor else ""} de {ip or "origem sem IP"}')
            yield Achado(
                organizacao_id=e["organizacao_id"], ativo_id=e.get("ativo_id"),
                origem=origem_de(ip) if ip else None, ips=[ip] if ip else [],
                momento=e["ocorrido_em"], eventos_ids=[e["_id"]], chave=str(e["_id"]),
                resumo={"ip_origem": ip, "usuarios": sorted({u for u in (autor, conta) if u}), "eventos": 1,
                        "acao": acao, "consulta": consulta[:500] if consulta else None, "falhou": falhou,
                        "primeiro_evento": e["ocorrido_em"], "ultimo_evento": e["ocorrido_em"],
                        "descricao": descricao})
        except Exception:  # um documento estranho não pode travar a regra para sempre
            log.exception("regra %s: evento %s ignorado", regra.id, e.get("_id"))
    _avancar_checkpoint(regra.id, visto)


def _limiar_por_ip(regra: Regra) -> Iterator[Achado]:
    """Conta, para cada IP (ou rede, no IPv6) e ativo com evento novo, os eventos dentro da janela.

    Um alerta por janela fixa (o "balde" da deduplicação), então basta uma contagem por IP e balde: ancorada
    no evento novo mais recente daquele balde, a janela olha para trás uma janela inteira e cobre o balde
    todo até ele. Log atrasado cai no balde da hora em que aconteceu.
    """
    c = regra.condicao
    m = mongo()
    janela = timedelta(minutes=c.janela_min)
    ponto = _checkpoint(regra.id)
    visto = ponto
    base = c.filtro.consulta()
    ancoras: dict[tuple, tuple[datetime, str]] = {}
    novos = m.eventos.find(base | {"recebido_em": {"$gt": ponto - SOBREPOSICAO}, "ocsf.src_endpoint.ip": {"$ne": None}},
                           {"organizacao_id": 1, "ativo_id": 1, "ocsf.src_endpoint.ip": 1, "ocorrido_em": 1,
                            "recebido_em": 1})
    for e in novos:
        visto = max(visto, e["recebido_em"])
        ip = _ip_do(e)
        if not ip or (c.ip_fora_de and _dentro(ip, c.ip_fora_de)):
            continue
        balde = int(e["ocorrido_em"].timestamp() // janela.total_seconds())
        chave = (e["organizacao_id"], e.get("ativo_id"), c.origem(ip), balde)
        ancora = (e["ocorrido_em"], ip)
        ancoras[chave] = max(ancoras.get(chave, ancora), ancora)
    for (org, ativo, _origem, _balde), (momento, ip) in sorted(ancoras.items(), key=lambda item: item[1]):
        try:
            achado = _avaliar_limiar(regra, base, org, ativo, ip, momento, janela)
        except Exception:
            log.exception("regra %s: contagem de %s ignorada", regra.id, ip)
            continue
        if achado:
            yield achado
    _avancar_checkpoint(regra.id, visto)


def _avaliar_limiar(regra: Regra, base: dict, org: int, ativo, ip: str, momento: datetime,
                    janela: timedelta) -> Achado | None:
    c = regra.condicao
    m = mongo()
    origem = c.origem(ip)
    na_janela = base | {"organizacao_id": org, "ativo_id": ativo,
                        "ocsf.src_endpoint.ip": ip if origem == ip else _toda_a_rede_de(ip),
                        "ocorrido_em": {"$gte": momento - janela, "$lte": momento}}
    if m.eventos.count_documents(na_janela, limit=c.limiar) < c.limiar:
        return None
    total = m.eventos.count_documents(na_janela, limit=TETO_CONTAGEM)
    ultimos = list(m.eventos.find(na_janela, {"_id": 1, "ocorrido_em": 1, "ocsf.user.name": 1,
                                              "ocsf.actor.user.name": 1, "ocsf.src_endpoint.ip": 1})
                   .sort("ocorrido_em", -1).limit(MAX_REFERENCIAS_ALERTA))
    ultimos.reverse()
    usuarios = sorted({u for d in ultimos if (u := _usuario_do(d))})
    truncado = total >= TETO_CONTAGEM
    alvos = f' (usuários: {", ".join(usuarios[:5])}{"..." if len(usuarios) > 5 else ""})' if usuarios else ""
    return Achado(
        organizacao_id=org, ativo_id=ativo, origem=origem, ips=_ips_dos(ultimos), momento=momento,
        eventos_ids=[d["_id"] for d in ultimos],
        resumo={"ip_origem": origem, "usuarios": usuarios, "eventos": total, "eventos_truncado": truncado,
                "primeiro_evento": ultimos[0]["ocorrido_em"], "ultimo_evento": momento,
                "janela_min": c.janela_min,
                "descricao": f'{total}{"+" if truncado else ""} eventos de {origem} em até {c.janela_min} min{alvos}'})


DETECTORES = {"forca_bruta_com_sucesso": _forca_bruta_com_sucesso, "evento_unico": _evento_unico,
              "limiar_por_ip": _limiar_por_ip}


# ---------------------------------------------------------------------------
# Correlação
# ---------------------------------------------------------------------------
def _sha256(*partes) -> str:
    return hashlib.sha256("|".join(str(p) for p in partes).encode()).hexdigest()


def _abrir_alerta(regra: Regra, achado: Achado) -> dict | None:
    """Cria o alerta, ou None se este mesmo ataque, nesta mesma janela, já tem um."""
    m = mongo()
    if achado.chave is not None:                    # evento_unico: um alerta por evento
        balde = f"evento:{achado.chave}"
    else:                                           # um alerta por ataque e janela
        balde = int(achado.momento.timestamp() // (regra.condicao.janela_min * 60))
    entidade = (regra.id, achado.organizacao_id, achado.origem, achado.ativo_id)
    ioc = m.indicadores_ameaca.find_one({"tipo": {"$in": ["ipv4", "ipv6"]}, "valor": {"$in": achado.ips}})
    alerta = {
        "chave_dedup": _sha256(*entidade, balde),
        "chave_entidade": _sha256(*entidade),
        "organizacao_id": achado.organizacao_id,
        # Referência estendida: copia o essencial da regra (o alerta não muda se a regra mudar)
        "regra": {"id": regra.id, "versao": regra.versao, "tecnica_mitre": regra.tecnica_mitre, "nome": regra.nome},
        "severidade": severidade_alerta(regra.severidade, ioc is not None),
        "criado_em": em_milissegundos(datetime.now(timezone.utc)),
        "ativo_id": achado.ativo_id,
        "resumo": achado.resumo,
        "eventos_ids": achado.eventos_ids[-MAX_REFERENCIAS_ALERTA:],
        "enriquecimento": ({"ioc_id": ioc["_id"], "ip": ioc["valor"], "tags": ioc.get("tags", []),
                            "confianca": (ioc.get("fontes") or [{}])[0].get("confianca")} if ioc else None),
        "status": "NOVO",
        "incidente_id": None,
    }
    try:
        alerta["_id"] = m.alertas.insert_one(alerta).inserted_id
    except DuplicateKeyError:
        return None  # outro motor, ou um ciclo anterior, já abriu este alerta
    log.info("alerta %s: regra %s, %s -> ativo %s", alerta["_id"], regra.id, achado.origem, achado.ativo_id)
    return alerta


def correlacionar() -> list[ObjectId]:
    """Roda todas as regras ativas; devolve os alertas novos (já com tentativa de promoção).

    Cada regra roda isolada: uma que falhe (ou um evento estranho) não derruba as outras.
    """
    novos = []
    for regra in _regras_ativas():
        try:
            for achado in DETECTORES[regra.condicao.tipo](regra):
                alerta = _abrir_alerta(regra, achado)
                if alerta is None:
                    continue
                novos.append(alerta["_id"])
                try:
                    promover(alerta)
                except Exception:  # a reconciliação tenta de novo
                    log.exception("falha ao promover %s", alerta["_id"])
        except Exception:
            log.exception("regra %s falhou neste ciclo; as outras seguem", regra.id)
    return novos


# ---------------------------------------------------------------------------
# Promoção: alerta (MongoDB) -> incidente (MySQL)
# ---------------------------------------------------------------------------
def _copiar_evidencias(alerta_oid, ids: list) -> dict:
    """Copia os eventos para evidencias e devolve {evento_id: hash} das cópias (as que valem como prova)."""
    m = mongo()
    agora = em_milissegundos(datetime.now(timezone.utc))
    copias = [{"evento_id": d["_id"], "primeiro_alerta_id": alerta_oid, "evento": d,
               "hash_evento": d["hash_evento"], "copiada_em": agora}
              for d in m.eventos.find({"_id": {"$in": ids}})]
    if copias:
        try:
            m.evidencias.insert_many(copias, ordered=False)
        except BulkWriteError as erro:  # 11000: já copiada por outra promoção ou por uma tentativa anterior
            if any(w["code"] != 11000 for w in erro.details["writeErrors"]):
                raise
    divergentes = [str(c["evento_id"]) for c in copias if hash_evento(c["evento"]) != c["hash_evento"]]
    if divergentes:  # mudou entre a ingestão e a promoção: o painel vai mostrar ADULTERADA
        log.warning("alerta %s: eventos divergentes do hash da ingestão: %s", alerta_oid, divergentes)
    return {d["evento_id"]: d["hash_evento"]
            for d in m.evidencias.find({"evento_id": {"$in": ids}}, {"evento_id": 1, "hash_evento": 1})}


def promover(alerta: dict) -> int:
    m = mongo()
    alerta_id = str(alerta["_id"])
    ids = alerta.get("eventos_ids", [])
    hashes = _copiar_evidencias(alerta["_id"], ids)
    try:
        incidente_id = _transacao_promocao(alerta, alerta_id, ids, hashes, settings().servico_usuario_id)
    except SemSLA:
        m.alertas.update_one({"_id": alerta["_id"]}, {"$set": {"status": "SEM_SLA"}})
        log.error("alerta %s: nem a organização %s nem o provedor têm SLA para %s",
                  alerta_id, alerta["organizacao_id"], alerta["severidade"])
        raise
    except IntegrityError:
        # Outro processo promoveu ao mesmo tempo: a chave primária barrou, usamos o incidente dele
        with mysql().connect() as c:
            incidente_id = c.execute(text("SELECT incidente_id FROM incidente_alerta WHERE alerta_id = :a"),
                                     {"a": alerta_id}).scalar_one()
    _pos_commit(alerta["_id"], incidente_id)
    return incidente_id


def _criar_incidente(c, alerta: dict, alerta_id: str) -> tuple[int, str]:
    """Insere o incidente com os prazos do contrato. Sem política do cliente, usa a do provedor."""
    alvo = None
    if alerta.get("ativo_id"):  # só ativo do próprio cliente entra no incidente
        alvo = c.execute(text("SELECT hostname FROM ativos WHERE id = :id AND organizacao_id = :org"),
                         {"id": alerta["ativo_id"], "org": alerta["organizacao_id"]}).scalar()
    p = {"regra": alerta["regra"]["id"], "alerta": alerta_id, "org": alerta["organizacao_id"],
         "sev": alerta["severidade"], "entidade": alerta["chave_entidade"],
         "titulo": f'{alerta["regra"]["nome"]} em {alvo or alerta["resumo"].get("ip_origem") or "origem sem IP"}'[:200]}
    colunas = """INSERT INTO incidentes (organizacao_id, regra_id, alerta_origem_id, titulo, severidade,
                                         aberto_em, prazo_resposta, prazo_resolucao, chave_entidade)
                 SELECT :org, :regra, :alerta, :titulo, p.severidade, UTC_TIMESTAMP(),
                        UTC_TIMESTAMP() + INTERVAL p.minutos_resposta  MINUTE,
                        UTC_TIMESTAMP() + INTERVAL p.minutos_resolucao MINUTE, :entidade"""
    r = c.execute(text(colunas + " FROM politicas_sla p WHERE p.organizacao_id = :org AND p.severidade = :sev"), p)
    nota = ""
    if r.rowcount == 0:  # um alerta crítico não pode morrer por falta de cadastro (achado M8)
        r = c.execute(text(colunas + """ FROM politicas_sla p JOIN organizacoes o ON o.id = p.organizacao_id
                                         WHERE o.tipo = 'PROVEDOR' AND p.severidade = :sev
                                         ORDER BY p.organizacao_id LIMIT 1"""), p)
        nota = f' (SLA padrão do provedor: o cliente não tem política para {alerta["severidade"]})'
    if r.rowcount == 0:
        raise SemSLA()
    incidente_id = r.lastrowid
    if alvo is not None:
        c.execute(text("INSERT INTO incidente_ativo VALUES (:i, :a, 'ALVO')"),
                  {"i": incidente_id, "a": alerta["ativo_id"]})
    return incidente_id, nota


def _transacao_promocao(alerta, alerta_id, ids, hashes, servico) -> int:
    with mysql().begin() as c:  # COMMIT ao sair do bloco; ROLLBACK se houver exceção
        existente = c.execute(text("SELECT incidente_id FROM incidente_alerta WHERE alerta_id = :a"),
                              {"a": alerta_id}).scalar()
        if existente:
            return existente
        resumo = alerta["resumo"]
        origem = (resumo.get("descricao")             # regras novas já trazem a frase pronta
                  or f'{resumo["falhas"]}{"+" if resumo.get("falhas_truncado") else ""} falhas e '
                     f'{resumo["sucessos"]} sucesso(s) de {resumo["ip_origem"]}')
        origem += " (IP em inteligência de ameaças)" if alerta.get("enriquecimento") else ""
        # O mesmo ataque continuando: alimenta o incidente aberto em vez de abrir outro (achado M5)
        aberto = c.execute(text("""
            SELECT id, status FROM incidentes
             WHERE chave_entidade = :e AND status <> 'ENCERRADO' ORDER BY id DESC LIMIT 1"""),
            {"e": alerta["chave_entidade"]}).first()
        if aberto:
            incidente_id, status_anterior, status_novo = aberto.id, aberto.status, aberto.status
            comentario = f"Novo alerta do mesmo ataque, agrupado pelo motor: {origem}"
        else:
            incidente_id, nota = _criar_incidente(c, alerta, alerta_id)
            status_anterior, status_novo = None, "ABERTO"
            comentario = f"Promovido pelo motor: {origem}{nota}"
        c.execute(text("INSERT INTO incidente_alerta (alerta_id, incidente_id) VALUES (:a, :i)"),
                  {"a": alerta_id, "i": incidente_id})
        evidencias = [{"i": incidente_id, "e": str(eid), "h": hashes[eid], "u": servico}
                      for eid in ids if eid in hashes]
        if evidencias:  # IGNORE: o evento já pode ser evidência deste incidente por um alerta anterior
            c.execute(text("""
                INSERT IGNORE INTO incidente_evidencia (incidente_id, evento_id, hash_sha256, anexada_por)
                VALUES (:i, :e, :h, :u)"""), evidencias)
        c.execute(text("""
            INSERT INTO incidente_historico (incidente_id, usuario_id, status_anterior, status_novo, comentario)
            VALUES (:i, :u, :ant, :novo, :c)"""),
            {"i": incidente_id, "u": servico, "ant": status_anterior, "novo": status_novo, "c": comentario})
        return incidente_id


def _pos_commit(alerta_oid, incidente_id: int) -> None:
    mongo().alertas.update_one({"_id": alerta_oid},
                               {"$set": {"status": "PROMOVIDO", "incidente_id": incidente_id}})


# ---------------------------------------------------------------------------
# Reconciliação (idempotente): conserta o que ficou pela metade
# ---------------------------------------------------------------------------
def reconciliar(agora: datetime | None = None) -> dict:
    """Alertas NOVO (ou SEM_SLA: a política pode ter sido cadastrada) há mais de 2 min: promove,
    ou só conclui o pós-commit, se o MySQL já tem."""
    agora = agora or datetime.now(timezone.utc)
    m = mongo()
    resultado = {"promovidos": 0, "alertas_corrigidos": 0}
    pendentes = m.alertas.find({"status": {"$in": ["NOVO", "SEM_SLA"]},
                                "criado_em": {"$lt": agora - timedelta(minutes=2)}})
    for alerta in pendentes:
        with mysql().connect() as c:
            ja = c.execute(text("SELECT incidente_id FROM incidente_alerta WHERE alerta_id = :a"),
                           {"a": str(alerta["_id"])}).scalar()
        try:
            promover(alerta)
            resultado["alertas_corrigidos" if ja else "promovidos"] += 1
        except SemSLA:
            pass  # já registrado; continua SEM_SLA até alguém cadastrar a política
        except Exception:
            log.exception("reconciliação: alerta %s continua pendente", alerta["_id"])
    return resultado
