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
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterator, Literal

from bson import ObjectId
from pydantic import BaseModel, Field, TypeAdapter, ValidationError
from pymongo.errors import BulkWriteError, DuplicateKeyError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from .config import settings
from .db import mongo, mysql
from .dominio import MAX_REFERENCIAS_ALERTA, em_milissegundos, hash_evento, severidade_alerta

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
    """N falhas de login e depois 1 sucesso, do mesmo IP contra o mesmo ativo, dentro da janela."""
    tipo: Literal["forca_bruta_com_sucesso"]
    classe_ocsf: Literal[3002] = 3002            # Authentication: Windows, PostgreSQL, ... (app.normalizacao)
    limiar_falhas: int = Field(ge=2, le=100_000)
    janela_min: int = Field(ge=1, le=24 * 60)


CONDICAO = TypeAdapter(ForcaBrutaComSucesso)    # vira uma união discriminada por "tipo" quando houver outras


@dataclass(frozen=True)
class Regra:
    id: int
    nome: str
    versao: int
    tecnica_mitre: str
    severidade: str
    condicao: ForcaBrutaComSucesso


@dataclass
class Achado:
    organizacao_id: int
    ativo_id: int | None
    ip: str
    momento: datetime          # hora (do evento) que ancora a janela: o login bem-sucedido
    eventos_ids: list
    resumo: dict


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
                    "ocsf.src_endpoint.ip": ip, "ocsf.class_uid": c.classe_ocsf, "ocsf.status_id": 2,
                    "ocorrido_em": {"$gte": sucesso["ocorrido_em"] - janela, "$lte": sucesso["ocorrido_em"]}}
    # limit: para de contar no limiar, então o custo não cresce com o tamanho do ataque
    if m.eventos.count_documents(falhas_antes, limit=c.limiar_falhas) < c.limiar_falhas:
        return None
    falhas = m.eventos.count_documents(falhas_antes, limit=TETO_CONTAGEM)
    ultimas = list(m.eventos.find(falhas_antes, {"_id": 1, "ocorrido_em": 1, "ocsf.user.name": 1})
                   .sort("ocorrido_em", -1).limit(MAX_REFERENCIAS_ALERTA - 1))
    ultimas.reverse()
    usuarios = sorted({u for d in ultimas + [sucesso]
                       if (u := ((d.get("ocsf") or {}).get("user") or {}).get("name"))})
    return Achado(
        organizacao_id=sucesso["organizacao_id"], ativo_id=sucesso.get("ativo_id"), ip=ip,
        momento=sucesso["ocorrido_em"], eventos_ids=[d["_id"] for d in ultimas] + [sucesso["_id"]],
        resumo={"ip_origem": ip, "usuarios_alvo": usuarios, "falhas": falhas,
                "falhas_truncado": falhas >= TETO_CONTAGEM, "sucessos": 1,
                "primeiro_evento": ultimas[0]["ocorrido_em"], "ultimo_evento": sucesso["ocorrido_em"],
                "janela_min": c.janela_min})


DETECTORES = {"forca_bruta_com_sucesso": _forca_bruta_com_sucesso}


# ---------------------------------------------------------------------------
# Correlação
# ---------------------------------------------------------------------------
def _sha256(*partes) -> str:
    return hashlib.sha256("|".join(str(p) for p in partes).encode()).hexdigest()


def _abrir_alerta(regra: Regra, achado: Achado) -> dict | None:
    """Cria o alerta, ou None se este mesmo ataque, nesta mesma janela, já tem um."""
    m = mongo()
    janela_s = regra.condicao.janela_min * 60
    balde = int(achado.momento.timestamp() // janela_s)
    entidade = (regra.id, achado.organizacao_id, achado.ip, achado.ativo_id)
    ioc = m.indicadores_ameaca.find_one({"tipo": "ipv6" if ":" in achado.ip else "ipv4", "valor": achado.ip})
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
        "enriquecimento": ({"ioc_id": ioc["_id"], "tags": ioc.get("tags", []),
                            "confianca": (ioc.get("fontes") or [{}])[0].get("confianca")} if ioc else None),
        "status": "NOVO",
        "incidente_id": None,
    }
    try:
        alerta["_id"] = m.alertas.insert_one(alerta).inserted_id
    except DuplicateKeyError:
        return None  # outro motor, ou um ciclo anterior, já abriu este alerta
    log.info("alerta %s: regra %s, %s -> ativo %s", alerta["_id"], regra.id, achado.ip, achado.ativo_id)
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
         "titulo": f'{alerta["regra"]["nome"]} em {alvo or alerta["resumo"]["ip_origem"]}'[:200]}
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
        origem = (f'{resumo["falhas"]}{"+" if resumo.get("falhas_truncado") else ""} falhas e '
                  f'{resumo["sucessos"]} sucesso(s) de {resumo["ip_origem"]}'
                  + (" (IP em inteligência de ameaças)" if alerta.get("enriquecimento") else ""))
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
