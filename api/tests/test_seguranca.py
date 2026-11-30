"""Proteções que não precisam de banco: configuração, chaves, limites e cabeçalhos."""
import pytest
from pydantic import ValidationError

BASE = {"mysql_url": "mysql+pymysql://x", "mongo_url": "mongodb://x", "jwt_secret": "j" * 32}


@pytest.fixture
def cliente():
    from fastapi.testclient import TestClient

    from app.main import app
    return TestClient(app)  # sem "with": não roda a subida (nem a checagem dos bancos)


# ------------------------------------------------------------------ configuração
def test_segredo_curto_nao_passa():
    from app.config import Settings

    with pytest.raises(ValidationError) as erro:
        Settings(_env_file=None, **(BASE | {"jwt_secret": "curto-demais"}))
    assert "curto-demais" not in str(erro.value)  # o segredo não vai para o log


def test_api_nao_sobe_sem_segredo():
    """Vazio é aceito na configuração (o motor e a CLI não recebem), mas a API recusa subir."""
    from app.config import Settings

    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        Settings(_env_file=None, **(BASE | {"jwt_secret": ""})).exigir_segredos_da_api()
    Settings(_env_file=None, **BASE).exigir_segredos_da_api()  # com o segredo, sobe


# ------------------------------------------------------------------ chave de coletor
def test_formato_da_chave_de_coletor():
    from app import coletores

    assert coletores.FORMATO.match("ios_12_" + "a" * 43)
    for ruim in ("", "ios_12_curta", "ios_0_" + "a" * 43, "ios_x_" + "a" * 43, "ios_12_" + "a" * 42 + "!",
                 "chave-antiga-do-provedor-com-mais-de-32-caracteres"):
        assert not coletores.FORMATO.match(ruim)


def test_chave_malformada_nem_chega_ao_banco(monkeypatch):
    from app import coletores

    monkeypatch.setattr(coletores, "_buscar", lambda i: pytest.fail("não devia consultar o banco"))
    assert coletores.autenticar("") is None
    assert coletores.autenticar("qualquer coisa") is None


# ------------------------------------------------------------------ limitador
def test_limitador_de_tentativas(monkeypatch):
    from app import limites

    agora = [1000.0]
    monkeypatch.setattr(limites.time, "monotonic", lambda: agora[0])
    lim = limites.LimitadorDeTentativas(max_chaves=3)
    assert all(lim.consumir("ip", 3, 60) for _ in range(3))
    assert not lim.consumir("ip", 3, 60)
    lim.devolver("ip")
    assert lim.consumir("ip", 3, 60)
    agora[0] += 61                                   # janela venceu
    assert lim.consumir("ip", 3, 60)
    for k in ("a", "b", "c", "d"):                   # memória limitada
        lim.consumir(k, 3, 60)
    assert len(lim._registros) <= 3


# ------------------------------------------------------------------ entrada
def test_ip_invalido_recusado():
    from app.ingestao import Rede

    assert Rede(ip_origem="203.0.113.45", ip_destino="2001:db8::1").ip_origem == "203.0.113.45"
    assert Rede(ip_origem="-", ip_destino="").ip_origem is None
    for ruim in ("10.0.0.1\nFALSO alerta", "evil.example", "999.1.1.1"):
        with pytest.raises(ValidationError):
            Rede(ip_origem=ruim)


def test_corpo_grande_recebe_413(cliente):
    r = cliente.post("/api/auth/login", content=b"x" * 100_000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    assert r.headers["X-Content-Type-Options"] == "nosniff"

    def em_pedacos():  # sem Content-Length
        for _ in range(100):
            yield b"x" * 1024
    r = cliente.post("/api/auth/login", content=em_pedacos(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_cabecalhos(cliente):
    r = cliente.get("/api/incidentes")
    assert r.status_code == 401 and r.headers["Cache-Control"] == "no-store"
    # Host forjado não tira a CSP do dashboard
    r = cliente.get("/", headers={"Host": "exemplo/api/docs?"})
    assert "default-src 'self'" in r.headers.get("Content-Security-Policy", "")


# ------------------------------------------------------------------ saúde
def test_vivo_nao_depende_dos_bancos(cliente):
    assert cliente.get("/api/vivo").json() == {"ok": True}


def test_pronto_responde_503_com_um_banco_fora(cliente, monkeypatch):
    from app import main

    monkeypatch.setattr(main, "_estado_dos_bancos", lambda: {"mysql": "ok", "mongodb": "erro"})
    r = cliente.get("/api/pronto")
    assert r.status_code == 503 and r.json()["mongodb"] == "erro"
    monkeypatch.setattr(main, "_estado_dos_bancos", lambda: {"mysql": "ok", "mongodb": "ok"})
    assert cliente.get("/api/pronto").status_code == 200
