"""Motor de correlação como processo próprio.

  python -m app.worker           # laço: correlação a cada 30 s, reconciliação a cada 5 min
  python -m app.worker --saude   # healthcheck do container: 0 se o laço está girando

Só um processo executa os ciclos de cada vez, não importa quantos estejam de pé. A liderança é uma trava
nomeada do MySQL (GET_LOCK), presa à sessão de uma conexão dedicada: se o processo morre ou perde a rede,
a sessão cai e a trava se solta sozinha, e o próximo da fila assume. Os outros esperam sem fazer nada.
"""
import logging
import os
import signal
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

from . import motor
from .config import settings
from .db import mongo, verificar_schema

log = logging.getLogger("iosephus.worker")
TRAVA = "iosephus_motor"
ARQUIVO_VIVO = Path(os.environ.get("MOTOR_ARQUIVO_VIVO", "/tmp/motor-vivo"))


class Lideranca:
    """Trava nomeada do MySQL, mantida numa conexão só dela.

    Fora do pool de propósito: com pool, close() devolve a conexão ao pool, a sessão continua viva no
    MySQL e a trava continua presa. AUTOCOMMIT para não deixar uma transação aberta por horas.
    """

    def __init__(self, url: str, nome: str = TRAVA):
        self._engine = create_engine(url, poolclass=NullPool, isolation_level="AUTOCOMMIT")
        self._nome = nome
        self._conexao = None

    def garantir(self) -> bool:
        """True se este processo é o líder agora; se não for, tenta assumir sem esperar."""
        try:
            if self._conexao is not None:
                minha = self._conexao.execute(text("SELECT IS_USED_LOCK(:n) = CONNECTION_ID()"),
                                              {"n": self._nome}).scalar()
                if minha:
                    return True
                self.soltar()
            self._conexao = self._engine.connect()
            if self._conexao.execute(text("SELECT GET_LOCK(:n, 0)"), {"n": self._nome}).scalar() == 1:
                return True
            self.soltar()
            return False
        except Exception:  # sessão derrubada, MySQL fora do ar: não é líder até provar de novo
            log.warning("liderança: sem conexão com o MySQL", exc_info=True)
            self.soltar()
            return False

    def soltar(self) -> None:
        if self._conexao is not None:
            try:
                self._conexao.close()  # fecha a sessão: o MySQL solta a trava
            except Exception:
                pass
            self._conexao = None


def registrar_batimento() -> None:
    """Hora do último ciclo completo do líder: a API mostra em /api/saude."""
    mongo().motor_estado.update_one(
        {"_id": "batimento"},
        {"$set": {"em": datetime.now(timezone.utc), "processo": f"{socket.gethostname()}:{os.getpid()}"}},
        upsert=True)


def executar(parar: threading.Event, lideranca: Lideranca | None = None) -> None:
    cfg = settings()
    verificar_schema()
    lideranca = lideranca or Lideranca(cfg.mysql_url)
    ultima_reconciliacao = 0.0
    era_lider = None
    try:
        while not parar.is_set():
            ARQUIVO_VIVO.touch()  # o laço gira, líder ou não
            lider = lideranca.garantir()
            if lider != era_lider:
                log.info("liderança %s", "assumida: este processo roda os ciclos" if lider
                         else "com outro processo: aguardando")
                era_lider = lider
            if lider:
                try:
                    motor.correlacionar()
                    if time.monotonic() - ultima_reconciliacao >= cfg.reconciliacao_intervalo_s:
                        r = motor.reconciliar()
                        ultima_reconciliacao = time.monotonic()
                        if any(r.values()):
                            log.info("reconciliação: %s", r)
                    registrar_batimento()
                except Exception:
                    log.exception("erro no ciclo do motor")
            parar.wait(cfg.correlacao_intervalo_s)
    finally:
        lideranca.soltar()


def saude() -> int:
    """0 se o laço girou há pouco. Um ciclo travado (ou o processo parado) deixa o container unhealthy."""
    try:
        idade = time.time() - ARQUIVO_VIVO.stat().st_mtime
    except FileNotFoundError:
        return 1
    return 0 if idade < 3 * settings().correlacao_intervalo_s + 30 else 1


def main(argv: list[str]) -> None:
    if argv[:1] == ["--saude"]:
        sys.exit(saude())
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    parar = threading.Event()
    for sinal in (signal.SIGTERM, signal.SIGINT):  # docker stop manda SIGTERM: termina o ciclo e sai
        signal.signal(sinal, lambda *_: parar.set())
    log.info("motor iniciado (pid %s)", os.getpid())
    executar(parar)
    log.info("motor encerrado")


if __name__ == "__main__":
    main(sys.argv[1:])
