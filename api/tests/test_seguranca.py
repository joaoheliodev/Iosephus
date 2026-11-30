"""Proteções que não precisam de banco: configuração, chaves, limites e cabeçalhos."""
import pytest
from pydantic import ValidationError

BASE = {"mysql_url": "mysql+pymysql://x", "mongo_url": "mongodb://x", "jwt_secret": "j" * 32,
        "mfa_chave": "dGVzdGUtZGEtY2hhdmUtZmVybmV0LTMyLWJ5dGVzISE="}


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


# ------------------------------------------------------------------ segundo fator e limites
def test_totp_bate_com_os_vetores_da_rfc_6238():
    from app import mfa

    segredo = b"12345678901234567890"  # Apêndice B da RFC 6238 (SHA-1); 8 dígitos lá, 6 aqui
    for instante, esperado in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"),
                               (2000000000, "279037")):
        assert mfa.codigo(segredo, instante // mfa.PASSO_S) == esperado


def test_totp_aceita_um_passo_de_folga_e_so_digitos(monkeypatch):
    from app import mfa

    segredo = mfa.novo_segredo()
    monkeypatch.setattr(mfa, "relogio", lambda: 1_900_000_000.0)
    atual = mfa.passo_atual()
    for desvio in (-1, 0, 1):
        assert mfa.conferir(segredo, mfa.codigo(segredo, atual + desvio)) == atual + desvio
    assert mfa.conferir(segredo, mfa.codigo(segredo, atual + 2)) is None
    for ruim in ("", "12345", "1234567", "12a456", "      "):
        assert mfa.conferir(segredo, ruim) is None


def test_segredo_totp_sai_cifrado_e_volta_igual():
    from app import mfa
    from app.config import settings

    segredo = mfa.novo_segredo()
    cifrado = mfa.cifrar(settings().mfa_chave, segredo)
    assert segredo not in cifrado and mfa.decifrar(settings().mfa_chave, cifrado) == segredo
    assert mfa.uri("ana@x.com", segredo).startswith("otpauth://totp/Iosephus:ana%40x.com?secret=")


def test_chave_mfa_invalida_nao_passa():
    from app.config import Settings

    with pytest.raises(ValidationError):
        Settings(_env_file=None, **(BASE | {"mfa_chave": "nao-e-fernet"}))
    with pytest.raises(RuntimeError, match="MFA_CHAVE"):
        Settings(_env_file=None, **(BASE | {"mfa_chave": ""})).exigir_segredos_da_api()


def test_limite_por_ip_so_para_ip_publico():
    """Achado S4: atrás do túnel SSM todo mundo chega com o IP do gateway do Docker."""
    from app.auth import _chave_por_ip

    for privado in ("172.18.0.1", "127.0.0.1", "10.0.0.5", "::1", "fd00::1", "testclient", "desconhecido"):
        assert _chave_por_ip(privado) is None
    assert _chave_por_ip("203.0.113.45") is None          # faixa de documentação também não é global
    assert _chave_por_ip("8.8.8.8") == "login:ip:8.8.8.8"
    assert _chave_por_ip("2001:4860:4860::8888") == _chave_por_ip("2001:4860:4860::1") == \
        "login:ip:2001:4860:4860::/64"                      # IPv6 agrupado por /64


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


def test_documentacao_da_api_desligada_por_padrao(cliente):
    """Achado S8: /api/docs descrevia cada rota sem login."""
    assert cliente.get("/api/docs").status_code == 404
    assert cliente.get("/api/openapi.json").status_code == 404
