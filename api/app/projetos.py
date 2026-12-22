"""Projetos conectados: quem manda eventos para cá, o que manda e quando deu o último sinal.

Projeto é toda organização com pelo menos um coletor. O último contato é o último uso da chave do coletor, e um
coletor vivo a usa a cada ciclo, com ou sem log novo (POST /api/sinal). Assim um projeto quieto de madrugada não
parece caído, e um coletor que parou não se esconde atrás de uma fila de incidentes vazia.
"""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import bindparam, text

from .auth import Usuario, exigir
from .coletores import situacao
from .db import mongo, mysql, utc

router = APIRouter(prefix="/api/projetos", tags=["projetos"])
JANELA = timedelta(days=7)   # até onde procurar o último evento de cada fonte
MELHOR_PRIMEIRO = ("ATIVO", "SEM_SINAL", "NUNCA_USADO", "VENCIDO", "REVOGADO")


def _fontes(eventos: list[dict], ativos: list) -> list[dict]:
    """O que o projeto mandou nos últimos dias, do mais recente para o mais antigo, e no fim os ativos do
    inventário que não mandaram nada."""
    nomes = {a.id: a.hostname for a in ativos}
    fontes = [{"ativo": nomes.get(e["_id"].get("ativo")), "tipo": e["_id"]["tipo"], "produto": e["_id"]["produto"],
               "ultimo_evento": utc(e["ultimo"]), "eventos_24h": e["em_24h"]}
              for e in sorted(eventos, key=lambda e: e["ultimo"], reverse=True)]
    com_evento = {e["_id"].get("ativo") for e in eventos}
    return fontes + [{"ativo": a.hostname, "tipo": None, "produto": None, "ultimo_evento": None, "eventos_24h": 0}
                     for a in ativos if a.desativado_em is None and a.id not in com_evento]


@router.get("")
def listar(usuario: Usuario = Depends(exigir("incidente.ler"))):
    agora = datetime.now(timezone.utc)
    with mysql().connect() as c:
        projetos = c.execute(text("""
            SELECT o.id, o.nome,
                   (SELECT COUNT(*) FROM incidentes i
                     WHERE i.organizacao_id = o.id AND i.status <> 'ENCERRADO') AS incidentes_abertos
              FROM organizacoes o
             WHERE (:todas OR o.id = :org)
               AND EXISTS (SELECT 1 FROM coletores k WHERE k.organizacao_id = o.id)
             ORDER BY o.nome"""), {"todas": usuario.provedor, "org": usuario.organizacao_id}).all()
        if not projetos:
            return []
        ids = [p.id for p in projetos]

        def do_projeto(sql: str) -> dict[int, list]:
            linhas = c.execute(text(sql).bindparams(bindparam("ids", expanding=True)), {"ids": ids}).all()
            return {i: [x for x in linhas if x.organizacao_id == i] for i in ids}
        # Sem o segredo_sha256: nem o hash da chave sai daqui
        chaves = do_projeto("""SELECT organizacao_id, nome, expira_em, revogado_em, ultimo_uso_em
                                 FROM coletores WHERE organizacao_id IN :ids ORDER BY id""")
        ativos = do_projeto("""SELECT id, organizacao_id, hostname, desativado_em
                                 FROM ativos WHERE organizacao_id IN :ids ORDER BY hostname""")

    eventos: dict[int, list[dict]] = {i: [] for i in ids}
    for grupo in mongo().eventos.aggregate([
            {"$match": {"organizacao_id": {"$in": ids}, "ocorrido_em": {"$gte": agora - JANELA}}},
            {"$group": {"_id": {"org": "$organizacao_id", "ativo": "$ativo_id", "tipo": "$fonte.tipo",
                                "produto": "$fonte.produto"},
                        "ultimo": {"$max": "$ocorrido_em"},
                        "em_24h": {"$sum": {"$cond": [{"$gte": ["$ocorrido_em", agora - timedelta(days=1)]},
                                                      1, 0]}}}}]):
        eventos[grupo["_id"]["org"]].append(grupo)

    saida = []
    for p in projetos:
        situacoes = [(k, situacao(k, agora)) for k in chaves[p.id]]
        usos = [k.ultimo_uso_em for k, _ in situacoes if k.ultimo_uso_em]
        em_uso = [(k, s) for k, s in situacoes if s != "REVOGADO"]   # chave trocada não interessa mais
        saida.append({
            "id": p.id, "nome": p.nome, "incidentes_abertos": p.incidentes_abertos,
            "situacao": min((s for _, s in situacoes), key=MELHOR_PRIMEIRO.index),
            "ultimo_contato": utc(max(usos)) if usos else None,
            "coletores": [{"nome": k.nome, "situacao": s, "ultimo_contato": utc(k.ultimo_uso_em),
                           "expira_em": utc(k.expira_em)} for k, s in em_uso],
            "fontes": _fontes(eventos[p.id], ativos[p.id]),
        })
    return saida
