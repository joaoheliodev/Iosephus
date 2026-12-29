"""Login: segundo fator, sessão revogável e limite de tentativas compartilhado (achados S1, S2 e S3)."""
import base64
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from sqlalchemy import text

pytestmark = pytest.mark.bancos

EMAIL = "analista3@iosephus.local"
SENHA = "senha-de-teste-do-login-123"


@pytest.fixture
def conta(mysql_root, limites_limpos):
    """analista3 com senha conhecida e sem MFA cadastrado; volta a esse estado no fim."""
    from app.auth import gerar_hash

    def zerar():
        with mysql_root.begin() as c:
            c.execute(text("""UPDATE usuarios SET senha_hash = :h, mfa_segredo = NULL, mfa_habilitado = FALSE,
                                                  mfa_ultimo_passo = NULL WHERE email = :e"""),
                      {"h": gerar_hash(SENHA), "e": EMAIL})
    zerar()
    yield EMAIL
    zerar()


@pytest.fixture
def mfa_obrigatorio(monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings(), "mfa_obrigatorio", True)


@pytest.fixture
def relogio(monkeypatch):
    """Relógio do TOTP sob controle: avancar() vai para o próximo passo de 30 s."""
    from app import mfa

    agora = {"t": 1_900_000_000.0}
    monkeypatch.setattr(mfa, "relogio", lambda: agora["t"])

    def avancar():
        agora["t"] += mfa.PASSO_S
    return avancar


@pytest.fixture
def segredo(conta, como_admin):
    """Cadastra o MFA da conta pela CLI de administração e devolve o segredo (bytes)."""
    from app import cli

    with como_admin():
        b32 = cli.mfa_ativar(conta)
    return base64.b32decode(b32 + "=" * (-len(b32) % 8))


def _senha(cliente, senha=SENHA):
    return cliente.post("/api/auth/login", json={"email": EMAIL, "senha": senha})


def _codigo_atual(segredo_bytes):
    from app import mfa

    return mfa.codigo(segredo_bytes, mfa.passo_atual())


def _h(token):
    return {"Authorization": f"Bearer {token}"}


def test_sem_mfa_obrigatorio_entra_so_com_senha(cliente_api, conta):
    r = _senha(cliente_api)
    assert r.status_code == 200 and "token" in r.json()
    assert cliente_api.get("/api/auth/eu", headers=_h(r.json()["token"])).status_code == 200


def test_mfa_obrigatorio_sem_cadastro_nao_entra(cliente_api, conta, mfa_obrigatorio):
    """Achado S2: mfa_habilitado existia no banco, mas o login nem lia a coluna."""
    r = _senha(cliente_api)
    assert r.status_code == 403 and "mfa-ativar" in r.json()["detail"]


def test_login_em_dois_passos(cliente_api, conta, mfa_obrigatorio, segredo, relogio):
    primeiro = _senha(cliente_api).json()
    assert primeiro["mfa_pendente"] is True and "token" not in primeiro
    # O desafio não abre o painel: é de outra audiência
    assert cliente_api.get("/api/auth/eu", headers=_h(primeiro["desafio"])).status_code == 401
    errado = cliente_api.post("/api/auth/mfa", json={"desafio": primeiro["desafio"], "codigo": "000000"})
    assert errado.status_code == 401
    codigo = _codigo_atual(segredo)
    r = cliente_api.post("/api/auth/mfa", json={"desafio": primeiro["desafio"], "codigo": codigo})
    assert r.status_code == 200
    assert cliente_api.get("/api/auth/eu", headers=_h(r.json()["token"])).status_code == 200
    # O mesmo código, de novo (interceptado, por exemplo), não vale: cada código entra uma vez
    outro = _senha(cliente_api).json()
    assert cliente_api.post("/api/auth/mfa", json={"desafio": outro["desafio"], "codigo": codigo}).status_code == 401
    relogio()  # 30 s depois, o código novo vale
    r = cliente_api.post("/api/auth/mfa", json={"desafio": outro["desafio"], "codigo": _codigo_atual(segredo)})
    assert r.status_code == 200


def test_token_de_sessao_nao_serve_de_desafio(cliente_api, conta, mfa_obrigatorio, segredo, relogio):
    desafio = _senha(cliente_api).json()["desafio"]
    sessao = cliente_api.post("/api/auth/mfa", json={"desafio": desafio, "codigo": _codigo_atual(segredo)}).json()
    relogio()
    r = cliente_api.post("/api/auth/mfa", json={"desafio": sessao["token"], "codigo": _codigo_atual(segredo)})
    assert r.status_code == 401


def test_codigos_errados_tem_limite(cliente_api, conta, mfa_obrigatorio, segredo, relogio):
    desafio = _senha(cliente_api).json()["desafio"]
    for _ in range(5):
        assert cliente_api.post("/api/auth/mfa", json={"desafio": desafio, "codigo": "000000"}).status_code == 401
    r = cliente_api.post("/api/auth/mfa", json={"desafio": desafio, "codigo": _codigo_atual(segredo)})
    assert r.status_code == 429


def test_sair_derruba_o_token(cliente_api, conta):
    """Achado S1: não existia logout; o botão Sair só apagava o token do navegador."""
    token = _senha(cliente_api).json()["token"]
    assert cliente_api.post("/api/auth/sair", headers=_h(token)).status_code == 200
    assert cliente_api.get("/api/auth/eu", headers=_h(token)).status_code == 401


def test_trocar_a_senha_derruba_todas_as_sessoes(cliente_api, conta, como_admin, monkeypatch):
    """Achado S1: o token emitido antes da troca de senha continuava valendo por 8 horas."""
    from app import cli

    tokens = [_senha(cliente_api).json()["token"] for _ in range(2)]
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "outra-senha-bem-longa-456")
    with como_admin():
        cli.definir_senha(conta)
    assert [cliente_api.get("/api/auth/eu", headers=_h(t)).status_code for t in tokens] == [401, 401]


def test_senha_gravada_por_versao_antiga_do_argon2_continua_entrando(cliente_api, conta, mysql_root):
    """Hash gerado com o argon2-cffi 23.1: atualizar a biblioteca não pode trancar quem já tem senha."""
    antigo = "$argon2id$v=19$m=65536,t=3,p=4$CPZld8+J/LTqQI6MOW294w$WCNCAV3r84ThdcpysGY/51UMFPWHKnI/AEASlaD3Fsg"
    with mysql_root.begin() as c:
        c.execute(text("UPDATE usuarios SET senha_hash = :h WHERE email = :e"), {"h": antigo, "e": conta})
    assert _senha(cliente_api, "senha-de-antes-da-atualizacao").status_code == 200
    assert _senha(cliente_api, "outra-senha").status_code == 401


def test_conferir_avisa_quando_a_chave_do_mfa_e_outra(conta, segredo, monkeypatch, capsys):
    """Dados de uma cópia com o .env de outra instalação: as provas valem, mas o autenticador não abre."""
    from cryptography.fernet import Fernet

    from app import cli
    from app.config import settings

    monkeypatch.setattr("app.incidentes.conferir_custodia", lambda: {
        "incidentes": 0, "historicos": 0, "evidencias": 0, "historico_quebrado": [], "evidencia_com_problema": []})
    cli.main(["conferir"])
    assert conta not in capsys.readouterr().err
    monkeypatch.setattr(settings(), "mfa_chave", Fernet.generate_key().decode())
    cli.main(["conferir"])
    assert conta in capsys.readouterr().err


def test_renovar_mantem_a_sessao_e_respeita_o_teto(cliente_api, conta, mysql_root):
    token = _senha(cliente_api).json()["token"]
    novo = cliente_api.post("/api/auth/renovar", headers=_h(token)).json()["token"]
    assert cliente_api.get("/api/auth/eu", headers=_h(novo)).status_code == 200
    jti = jwt.decode(novo, options={"verify_signature": False})["jti"]
    with mysql_root.begin() as c:  # a sessão chegou ao teto (8 h)
        c.execute(text("UPDATE sessoes SET expira_em = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE jti = :j"),
                  {"j": jti})
    assert cliente_api.get("/api/auth/eu", headers=_h(novo)).status_code == 401
    assert cliente_api.post("/api/auth/renovar", headers=_h(novo)).status_code == 401


def test_token_forjado_ou_sem_sessao(cliente_api, conta):
    from app.config import settings

    real = jwt.decode(_senha(cliente_api).json()["token"], options={"verify_signature": False})
    segredo = settings().jwt_secret
    sem_sessao = jwt.encode(real | {"jti": "f" * 32}, segredo, algorithm="HS256")
    sem_jti = jwt.encode({k: v for k, v in real.items() if k != "jti"}, segredo, algorithm="HS256")
    outra_audiencia = jwt.encode(real | {"aud": "outro-sistema"}, segredo, algorithm="HS256")
    sem_assinatura = jwt.encode(real, key=None, algorithm="none")
    for token in (sem_sessao, sem_jti, outra_audiencia, sem_assinatura):
        assert cliente_api.get("/api/auth/eu", headers=_h(token)).status_code == 401


def test_limite_de_tentativas_vale_entre_processos(limites_limpos):
    """Achado S3: cada processo tinha o próprio contador, e reiniciar a API zerava tudo."""
    largada = time.time() + 2
    codigo = ("import time\n"
              "from app.db import mongo\n"
              "from app.limites import limitador\n"
              "mongo().command('ping')\n"
              f"while time.time() < {largada}: pass\n"
              "print(sum(limitador.consumir('teste:entre-processos', 5, 60) for _ in range(40)))")
    processos = [subprocess.Popen([sys.executable, "-c", codigo], cwd=Path(__file__).resolve().parents[1],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=os.environ)
                 for _ in range(4)]
    saidas = [p.communicate(timeout=60) for p in processos]
    assert [p.returncode for p in processos] == [0, 0, 0, 0], [e for _, e in saidas]
    assert sum(int(o) for o, _ in saidas) == 5   # 160 tentativas em 4 processos, 5 passaram ao todo


def test_coletor_acima_do_limite_recebe_429(cliente_api, novo_coletor, monkeypatch, limites_limpos):
    from app.config import settings

    monkeypatch.setattr(settings(), "coletor_requisicoes_por_minuto", 2)
    chave = novo_coletor()
    ontem = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    evento = {"organizacao_id": 7, "fonte": {"tipo": "dns", "produto": "x"}, "ocorrido_em": ontem, "bruto": "q"}
    codigos = [cliente_api.post("/api/eventos", json={"eventos": [evento]}, headers={"X-API-Key": chave}).status_code
               for _ in range(3)]
    assert codigos == [201, 201, 429]
