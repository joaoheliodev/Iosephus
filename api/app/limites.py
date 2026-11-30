"""Limites contra abuso: tentativas (login, segundo fator, coletor) e tamanho do corpo das requisições."""
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from fastapi.responses import JSONResponse
from pymongo import ReturnDocument

from .config import settings
from .db import mongo


class LimitadorCompartilhado:
    """Janela fixa com o contador no MongoDB.

    Em memória, cada processo (e cada réplica) tinha o próprio contador, e reiniciar a API zerava tudo
    (achado S3). Aqui todos veem o mesmo número. A atualização é atômica num documento só: contar e abrir
    janela nova acontecem no mesmo passo, sem a corrida do "não existe, então cria". O TTL do MongoDB apaga o
    contador vencido (pode levar até um minuto, então o bloqueio pode durar um pouco além da janela).
    """

    def consumir(self, chave: str, maximo: int, janela_s: int) -> bool:
        """Reserva uma tentativa. False se a janela já está cheia."""
        agora = datetime.now(timezone.utc)
        vigente = {"$gt": ["$expira_em", agora]}  # documento novo (sem expira_em) cai no "não"
        doc = mongo().limites.find_one_and_update(
            {"_id": chave},
            [{"$set": {"n": {"$cond": [vigente, {"$add": ["$n", 1]}, 1]},
                       "expira_em": {"$cond": [vigente, "$expira_em", agora + timedelta(seconds=janela_s)]}}}],
            upsert=True, return_document=ReturnDocument.AFTER)
        return doc["n"] <= maximo

    def devolver(self, chave: str) -> None:
        """Desfaz a última reserva (a tentativa deu certo, ou o servidor recusou por estar ocupado)."""
        mongo().limites.update_one({"_id": chave, "n": {"$gt": 0}}, {"$inc": {"n": -1}})

    def esquecer(self, chave: str) -> None:
        mongo().limites.update_one({"_id": chave}, {"$set": {"n": 0}})


limitador = LimitadorCompartilhado()


class LimiteDeCorpo:
    """Recusa com 413 o corpo maior que o limite, antes de o JSON ser montado na memória.

    Sem isso, qualquer um (sem login) manda um corpo de centenas de MB para /api/auth/login.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        cfg = settings()
        limite = cfg.max_corpo_ingestao_bytes if scope["path"] == "/api/eventos" else cfg.max_corpo_bytes

        for nome, valor in scope["headers"]:
            if nome == b"content-length":
                try:
                    excede = int(valor) > limite
                except ValueError:
                    excede = True
                if excede:
                    await JSONResponse({"detail": "Corpo da requisição grande demais"}, 413)(
                        scope, receive, send)
                    return

        recebido = 0

        async def receber_com_limite():  # corpo em chunks, sem Content-Length
            nonlocal recebido
            mensagem = await receive()
            if mensagem["type"] == "http.request":
                recebido += len(mensagem.get("body", b""))
                if recebido > limite:
                    raise HTTPException(413, "Corpo da requisição grande demais")
            return mensagem

        await self.app(scope, receber_com_limite, send)
