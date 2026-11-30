"""Motor: correlaciona eventos (MongoDB), cria alertas e promove a incidente (MySQL).

Ordem que garante consistência entre os dois bancos:
  1. copia os eventos do alerta para evidencias (MongoDB, só acréscimo, sem TTL)
  2. transação no MySQL (incidente + ativo + evidências + histórico) -> COMMIT
  3. só depois marca o alerta como PROMOVIDO
Se cair no meio, a reconciliação conserta: a cópia repetida esbarra no índice único (e é ignorada), e o
UNIQUE de incidentes.alerta_origem_id impede promover o mesmo alerta duas vezes.
"""
import json
import logging
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from pymongo.errors import BulkWriteError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from .config import settings
from .db import mongo, mysql
from .dominio import MAX_REFERENCIAS_ALERTA, em_milissegundos, hash_evento, severidade_alerta

log = logging.getLogger("iosephus.motor")


class SemSLA(Exception):
    """O cliente não tem política de SLA para a severidade: o incidente não pode nascer sem prazo."""


# ---------------------------------------------------------------------------
# Correlação
# ---------------------------------------------------------------------------
def _regras_ativas() -> list[dict]:
    with mysql().connect() as c:
        rows = c.execute(text("""
            SELECT id, nome, versao, tecnica_mitre, severidade, condicao
              FROM regras_deteccao WHERE ativa""")).all()
    regras = []
    for r in rows:
        cond = r.condicao if isinstance(r.condicao, dict) else json.loads(r.condicao)
        regras.append({"id": r.id, "nome": r.nome, "versao": r.versao,
                       "tecnica_mitre": r.tecnica_mitre, "severidade": r.severidade, "condicao": cond})
    return regras


def _forca_bruta_com_sucesso(regra: dict, agora: datetime) -> list[dict]:
    """N falhas de logon + ao menos 1 sucesso, do mesmo IP contra o mesmo ativo, dentro da janela."""
    c = regra["condicao"]
    inicio = agora - timedelta(minutes=c["janela_min"])
    pipeline = [
        {"$match": {
            "fonte.tipo": "autenticacao",
            "dados.evento_id": {"$in": [c["evento_falha"], c["evento_sucesso"]]},
            "ocorrido_em": {"$gte": inicio, "$lt": agora},
            "rede.ip_origem": {"$ne": None},
        }},
        {"$sort": {"ocorrido_em": 1}},
        {"$group": {
            "_id": {"org": "$organizacao_id", "ip": "$rede.ip_origem", "ativo": "$ativo_id"},
            "falhas":   {"$sum": {"$cond": [{"$eq": ["$dados.evento_id", c["evento_falha"]]}, 1, 0]}},
            "sucessos": {"$sum": {"$cond": [{"$eq": ["$dados.evento_id", c["evento_sucesso"]]}, 1, 0]}},
            "eventos":  {"$push": "$_id"},
            "usuarios": {"$addToSet": "$dados.usuario_alvo"},
            "primeiro": {"$min": "$ocorrido_em"},
            "ultimo":   {"$max": "$ocorrido_em"},
        }},
        {"$match": {"falhas": {"$gte": c["limiar_falhas"]}, "sucessos": {"$gte": 1}}},
    ]
    return list(mongo().eventos.aggregate(pipeline))


DETECTORES = {"forca_bruta_com_sucesso": _forca_bruta_com_sucesso}


def correlacionar(agora: datetime | None = None) -> list[ObjectId]:
    """Roda todas as regras ativas; devolve os alertas novos (já com tentativa de promoção)."""
    agora = agora or datetime.now(timezone.utc)
    m = mongo()
    novos = []
    for regra in _regras_ativas():
        detector = DETECTORES.get(regra["condicao"].get("tipo"))
        if detector is None:
            log.warning("regra %s: tipo de condição desconhecido, ignorada", regra["id"])
            continue
        janela = timedelta(minutes=regra["condicao"]["janela_min"])
        for g in detector(regra, agora):
            org, ip, ativo = g["_id"]["org"], g["_id"]["ip"], g["_id"].get("ativo")
            # Deduplicação: mesmo ataque, mesma regra, ainda dentro da janela -> não repete o alerta
            if m.alertas.find_one({"regra.id": regra["id"], "organizacao_id": org,
                                   "resumo.ip_origem": ip, "ativo_id": ativo,
                                   "criado_em": {"$gte": agora - janela}}):
                continue
            ioc = m.indicadores_ameaca.find_one({"tipo": "ipv4", "valor": ip})
            alerta = {
                "organizacao_id": org,
                # Referência estendida: copia o essencial da regra (o alerta não muda se a regra mudar)
                "regra": {k: regra[k] for k in ("id", "versao", "tecnica_mitre", "nome")},
                "severidade": severidade_alerta(regra["severidade"], ioc is not None),
                "criado_em": agora,
                "ativo_id": ativo,
                "resumo": {"ip_origem": ip, "usuarios_alvo": [u for u in g["usuarios"] if u],
                           "falhas": g["falhas"], "sucessos": g["sucessos"],
                           "primeiro_evento": g["primeiro"], "ultimo_evento": g["ultimo"],
                           "janela_min": regra["condicao"]["janela_min"]},
                "eventos_ids": g["eventos"][-MAX_REFERENCIAS_ALERTA:],
                "enriquecimento": ({"ioc_id": ioc["_id"], "tags": ioc.get("tags", []),
                                    "confianca": (ioc.get("fontes") or [{}])[0].get("confianca")}
                                   if ioc else None),
                "status": "NOVO",
                "incidente_id": None,
            }
            alerta["_id"] = m.alertas.insert_one(alerta).inserted_id
            novos.append(alerta["_id"])
            log.info("alerta %s: regra %s, %s -> ativo %s", alerta["_id"], regra["id"], ip, ativo)
            try:
                promover(alerta)
            except Exception:  # a reconciliação tenta de novo
                log.exception("falha ao promover %s", alerta["_id"])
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
    servico = settings().servico_usuario_id

    try:
        incidente_id = _transacao_promocao(alerta, alerta_id, ids, hashes, servico)
    except SemSLA:
        m.alertas.update_one({"_id": alerta["_id"]}, {"$set": {"status": "SEM_SLA"}})
        log.error("alerta %s: organização %s sem SLA para %s",
                  alerta_id, alerta["organizacao_id"], alerta["severidade"])
        raise
    except IntegrityError:
        # Outro processo promoveu ao mesmo tempo: o UNIQUE barrou, usamos o incidente dele
        with mysql().connect() as c:
            incidente_id = c.execute(text("SELECT id FROM incidentes WHERE alerta_origem_id = :a"),
                                     {"a": alerta_id}).scalar_one()

    _pos_commit(alerta["_id"], incidente_id, ids)
    return incidente_id


def _transacao_promocao(alerta, alerta_id, ids, hashes, servico) -> int:
    with mysql().begin() as c:  # COMMIT ao sair do bloco; ROLLBACK se houver exceção
        existente = c.execute(text("SELECT id FROM incidentes WHERE alerta_origem_id = :a"),
                              {"a": alerta_id}).scalar()
        if existente:
            return existente

        alvo = None
        if alerta.get("ativo_id"):  # só ativo do próprio cliente entra no incidente
            alvo = c.execute(text("SELECT hostname FROM ativos WHERE id = :id AND organizacao_id = :org"),
                             {"id": alerta["ativo_id"], "org": alerta["organizacao_id"]}).scalar()
        titulo = f'{alerta["regra"]["nome"]} em {alvo or alerta["resumo"]["ip_origem"]}'[:200]

        # Prazos vêm do contrato do cliente: sem política, nenhuma linha é inserida
        r = c.execute(text("""
            INSERT INTO incidentes (organizacao_id, regra_id, alerta_origem_id, titulo, severidade,
                                    aberto_em, prazo_resposta, prazo_resolucao)
            SELECT p.organizacao_id, :regra, :alerta, :titulo, p.severidade,
                   UTC_TIMESTAMP(),
                   UTC_TIMESTAMP() + INTERVAL p.minutos_resposta  MINUTE,
                   UTC_TIMESTAMP() + INTERVAL p.minutos_resolucao MINUTE
              FROM politicas_sla p
             WHERE p.organizacao_id = :org AND p.severidade = :sev"""),
            {"regra": alerta["regra"]["id"], "alerta": alerta_id, "titulo": titulo,
             "org": alerta["organizacao_id"], "sev": alerta["severidade"]})
        if r.rowcount == 0:
            raise SemSLA()
        incidente_id = r.lastrowid

        if alvo is not None:
            c.execute(text("INSERT INTO incidente_ativo VALUES (:i, :a, 'ALVO')"),
                      {"i": incidente_id, "a": alerta["ativo_id"]})
        evidencias = [{"i": incidente_id, "e": str(eid), "h": hashes[eid], "u": servico}
                      for eid in ids if eid in hashes]
        if evidencias:
            c.execute(text("""
                INSERT INTO incidente_evidencia (incidente_id, evento_id, hash_sha256, anexada_por)
                VALUES (:i, :e, :h, :u)"""), evidencias)
        resumo = alerta["resumo"]
        comentario = (f'Promovido pelo motor: {resumo["falhas"]} falhas e {resumo["sucessos"]} '
                      f'sucesso(s) de {resumo["ip_origem"]}'
                      + (" (IP em inteligência de ameaças)" if alerta.get("enriquecimento") else ""))
        c.execute(text("""
            INSERT INTO incidente_historico (incidente_id, usuario_id, status_novo, comentario)
            VALUES (:i, :u, 'ABERTO', :c)"""), {"i": incidente_id, "u": servico, "c": comentario})
        return incidente_id


def _pos_commit(alerta_oid, incidente_id: int, ids: list) -> None:
    mongo().alertas.update_one({"_id": alerta_oid},
                               {"$set": {"status": "PROMOVIDO", "incidente_id": incidente_id}})


# ---------------------------------------------------------------------------
# Reconciliação (idempotente): conserta o que ficou pela metade
# ---------------------------------------------------------------------------
def reconciliar(agora: datetime | None = None) -> dict:
    """Alertas NOVO há mais de 2 min: promove (ou só conclui o pós-commit, se o MySQL já tem)."""
    agora = agora or datetime.now(timezone.utc)
    m = mongo()
    resultado = {"promovidos": 0, "alertas_corrigidos": 0}
    for alerta in m.alertas.find({"status": "NOVO", "criado_em": {"$lt": agora - timedelta(minutes=2)}}):
        with mysql().connect() as c:
            ja = c.execute(text("SELECT id FROM incidentes WHERE alerta_origem_id = :a"),
                           {"a": str(alerta["_id"])}).scalar()
        try:
            promover(alerta)
            resultado["alertas_corrigidos" if ja else "promovidos"] += 1
        except Exception:
            log.exception("reconciliação: alerta %s continua pendente", alerta["_id"])
    return resultado
