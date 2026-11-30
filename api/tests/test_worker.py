"""Motor como processo próprio: só um líder por vez, e a trava se solta quando o líder morre."""
import os
import threading
import time
from datetime import datetime, timezone

import pytest
from sqlalchemy import text

pytestmark = pytest.mark.bancos


@pytest.fixture
def dois_motores():
    from app.worker import Lideranca

    a = Lideranca(os.environ["MYSQL_URL"], nome="iosephus_teste_lider")
    b = Lideranca(os.environ["MYSQL_URL"], nome="iosephus_teste_lider")
    yield a, b
    a.soltar()
    b.soltar()


def test_so_um_lider_por_vez(dois_motores):
    a, b = dois_motores
    assert a.garantir() and not b.garantir()
    assert a.garantir()            # continua líder nos ciclos seguintes
    a.soltar()                     # saída normal (docker stop)
    assert b.garantir() and not a.garantir()


def test_lider_que_morre_solta_a_trava(dois_motores, mysql_root):
    a, b = dois_motores
    assert a.garantir()
    sessao = a._conexao.execute(text("SELECT CONNECTION_ID()")).scalar()
    with mysql_root.connect() as c:  # o processo líder "morre": o servidor derruba a sessão dele
        c.execute(text(f"KILL CONNECTION {int(sessao)}"))
    for _ in range(20):
        if b.garantir():
            break
        time.sleep(0.1)
    assert b.garantir()
    assert not a.garantir()        # o antigo líder percebe que perdeu e não roda ciclo


def test_ciclo_do_lider_registra_batimento(mongo_root, tmp_path, monkeypatch, como_motor, cliente_api):
    from app import worker

    monkeypatch.setattr(worker, "ARQUIVO_VIVO", tmp_path / "vivo")
    antes = datetime.now(timezone.utc)
    parar = threading.Event()
    with como_motor():  # o laço roda com a conta do motor, como no container dele
        laco = threading.Thread(target=worker.executar, args=(parar,), daemon=True)
        laco.start()
        try:
            for _ in range(100):
                b = mongo_root.motor_estado.find_one({"_id": "batimento"})
                if b and b["em"] >= antes:
                    break
                time.sleep(0.1)
            assert b and b["em"] >= antes
            assert worker.saude() == 0
        finally:
            parar.set()
            laco.join(timeout=10)
    assert not laco.is_alive()
    estado = cliente_api.get("/api/saude").json()   # e a API, com a conta dela, enxerga o batimento
    assert estado["motor"]["atrasado"] is False and estado["mysql"] == estado["mongodb"] == "ok"


def test_saude_do_worker_sem_laco(tmp_path, monkeypatch):
    from app import worker

    monkeypatch.setattr(worker, "ARQUIVO_VIVO", tmp_path / "nunca-criado")
    assert worker.saude() == 1
