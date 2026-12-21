"""Motor de correlação: os achados M1 a M8 da auditoria viram cenários, cada um com um IP próprio.

Os eventos entram pela API (coletor de verdade, normalização OCSF de verdade); o motor roda com a conta dele.
"""
import threading
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

pytestmark = pytest.mark.bancos


def _agora() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _login(ok: bool, quando: datetime, ip: str, usuario: str = "administrador", org: int = 7) -> dict:
    codigo = 4624 if ok else 4625
    return {"organizacao_id": org, "ocorrido_em": quando.isoformat(),
            "fonte": {"tipo": "autenticacao", "produto": "Windows Security", "formato": "windows-security"},
            "rede": {"ip_origem": ip, "ip_destino": "10.20.0.15"},
            "dados": {"evento_id": codigo, "usuario_alvo": usuario}, "bruto": f"<Event>{codigo}</Event>"}


def _ataque(ip: str, inicio: datetime, falhas: int = 20, passo_s: int = 10, org: int = 7) -> list[dict]:
    eventos = [_login(False, inicio + timedelta(seconds=passo_s * i), ip, org=org) for i in range(falhas)]
    return eventos + [_login(True, inicio + timedelta(seconds=passo_s * falhas + 5), ip, org=org)]


def _enviar(cliente, chave: str, eventos: list[dict], **lote) -> dict:
    for i in range(0, len(eventos), 1000):
        r = cliente.post("/api/eventos", json={"eventos": eventos[i:i + 1000]} | lote,
                         headers={"X-API-Key": chave})
        assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture(scope="module")
def chave(novo_coletor):
    return novo_coletor(7)


@pytest.fixture
def correlacionar(como_motor):
    from app import motor

    def rodar():
        with como_motor():
            return motor.correlacionar()
    return rodar


def _alertas(mongo_root, ip: str, regra: int | None = 15) -> list[dict]:
    """Alertas da regra 15 vindos do IP (regra=None: de todas as regras). As regras de banco de dados
    (04_regras_banco_de_dados.sql) também olham o login do PostgreSQL."""
    filtro = {"resumo.ip_origem": ip} | ({"regra.id": regra} if regra else {})
    return list(mongo_root.alertas.find(filtro).sort("criado_em", 1))


def test_ataque_que_chega_atrasado_ainda_vira_alerta(cliente_api, chave, correlacionar, mongo_root):
    """M1: a janela era presa ao relógio do servidor; 15 minutos de atraso e o ataque sumia."""
    ip = "198.51.100.11"
    _enviar(cliente_api, chave, _ataque(ip, _agora() - timedelta(minutes=40)))
    correlacionar()
    assert len(_alertas(mongo_root, ip)) == 1


def test_sucesso_antes_das_falhas_nao_e_forca_bruta(cliente_api, chave, correlacionar, mongo_root):
    """M2: um login legítimo seguido de 20 erros de outra conta virava alerta crítico."""
    ip = "198.51.100.12"
    inicio = _agora() - timedelta(minutes=9)
    eventos = [_login(True, inicio, ip, "maria.souza")]
    eventos += [_login(False, inicio + timedelta(seconds=20 + 10 * i), ip, "svc-backup") for i in range(20)]
    _enviar(cliente_api, chave, eventos)
    correlacionar()
    assert _alertas(mongo_root, ip) == []


def test_reenvio_nao_infla_a_contagem(cliente_api, chave, correlacionar, mongo_root):
    """M3: 10 falhas reenviadas viravam 20 e passavam do limiar."""
    ip = "198.51.100.13"
    eventos = _ataque(ip, _agora() - timedelta(minutes=5), falhas=10)
    _enviar(cliente_api, chave, eventos, lote_id="reenvio-m3")
    _enviar(cliente_api, chave, eventos, lote_id="reenvio-m3")
    correlacionar()
    assert _alertas(mongo_root, ip) == []


def test_dois_motores_ao_mesmo_tempo_abrem_um_alerta(cliente_api, chave, como_motor, mongo_root, mysql_root):
    """M4: com dois processos, os dois passavam na checagem e cada um abria o seu incidente."""
    from app import motor

    ip = "198.51.100.14"
    _enviar(cliente_api, chave, _ataque(ip, _agora() - timedelta(minutes=5)))
    largada = threading.Barrier(2)
    erros = []

    def um_motor():
        try:
            largada.wait()
            motor.correlacionar()
        except Exception as erro:  # pragma: no cover - aparece no assert
            erros.append(erro)

    with como_motor():
        motores = [threading.Thread(target=um_motor) for _ in range(2)]
        for t in motores:
            t.start()
        for t in motores:
            t.join(timeout=30)
    assert erros == []
    alertas = _alertas(mongo_root, ip)
    assert len(alertas) == 1
    with mysql_root.connect() as c:
        n = c.execute(text("SELECT COUNT(*) FROM incidentes WHERE chave_entidade = :e"),
                      {"e": alertas[0]["chave_entidade"]}).scalar()
    assert n == 1


def test_ataque_continuo_alimenta_um_incidente_so(cliente_api, chave, correlacionar, mongo_root, mysql_root):
    """M5: passada a janela, o mesmo ataque abria outro incidente."""
    ip = "198.51.100.15"
    inicio = _agora() - timedelta(minutes=32)
    eventos = [_login(False, inicio + timedelta(seconds=15 * i), ip) for i in range(120)]   # 30 minutos
    eventos += [_login(True, _agora() - timedelta(minutes=22), ip), _login(True, _agora() - timedelta(minutes=2), ip)]
    _enviar(cliente_api, chave, eventos)
    correlacionar()
    alertas = _alertas(mongo_root, ip)
    assert len(alertas) == 2                                   # duas janelas, dois alertas...
    assert {a["status"] for a in alertas} == {"PROMOVIDO"}
    assert len({a["incidente_id"] for a in alertas}) == 1      # ...e um incidente só
    with mysql_root.connect() as c:
        historico = c.execute(text("SELECT status_novo, comentario FROM incidente_historico "
                                   "WHERE incidente_id = :i ORDER BY id"), {"i": alertas[0]["incidente_id"]}).all()
        vinculos = c.execute(text("SELECT COUNT(*) FROM incidente_alerta WHERE incidente_id = :i"),
                             {"i": alertas[0]["incidente_id"]}).scalar()
    assert [h.status_novo for h in historico] == ["ABERTO", "ABERTO"]
    assert "agrupado" in historico[1].comentario and vinculos == 2


def test_ataque_barulhento_guarda_100_evidencias(cliente_api, chave, correlacionar, mongo_root, mysql_root):
    """M6 em escala menor: com 900 mil falhas o $push estourava 16 MB e o ciclo inteiro caía."""
    ip = "198.51.100.16"
    _enviar(cliente_api, chave, _ataque(ip, _agora() - timedelta(minutes=9), falhas=1500, passo_s=0))
    correlacionar()
    [alerta] = _alertas(mongo_root, ip)
    assert alerta["resumo"]["falhas"] == 1500 and len(alerta["eventos_ids"]) == 100
    with mysql_root.connect() as c:
        n = c.execute(text("SELECT COUNT(*) FROM incidente_evidencia WHERE incidente_id = :i"),
                      {"i": alerta["incidente_id"]}).scalar()
    assert n == 100


def test_regra_malformada_nao_derruba_as_outras(cliente_api, chave, correlacionar, mongo_root, mysql_root):
    """M7: uma regra sem janela_min derrubava o ciclo de todas."""
    with mysql_root.begin() as c:
        c.execute(text("""INSERT INTO regras_deteccao (id, nome, tecnica_mitre, severidade, condicao, criada_por)
                          VALUES (99, 'Regra quebrada', 'T0000', 'ALTA', '{"tipo": "forca_bruta_com_sucesso"}', 5)"""))
    try:
        ip = "198.51.100.17"
        _enviar(cliente_api, chave, _ataque(ip, _agora() - timedelta(minutes=5)))
        correlacionar()
        assert [a["regra"]["id"] for a in _alertas(mongo_root, ip, regra=None)] == [15]
    finally:
        with mysql_root.begin() as c:
            c.execute(text("DELETE FROM regras_deteccao WHERE id = 99"))


@pytest.fixture
def cliente_sem_sla(mysql_root):
    with mysql_root.begin() as c:
        c.execute(text("INSERT INTO organizacoes (id, nome, cnpj) VALUES (8, 'Câmara de Teste', '00000000000191')"))
    return 8


def test_cliente_sem_sla_usa_o_sla_do_provedor(cliente_api, novo_coletor, cliente_sem_sla, correlacionar,
                                               mongo_root, mysql_root):
    """M8: o alerta crítico de um cliente sem política de SLA morria numa linha de log."""
    ip = "198.51.100.18"
    _enviar(cliente_api, novo_coletor(cliente_sem_sla), _ataque(ip, _agora() - timedelta(minutes=5), org=8))
    correlacionar()
    [alerta] = _alertas(mongo_root, ip)
    assert alerta["status"] == "PROMOVIDO"
    with mysql_root.connect() as c:
        inc = c.execute(text("SELECT * FROM incidentes WHERE id = :i"), {"i": alerta["incidente_id"]}).first()
        comentario = c.execute(text("SELECT comentario FROM incidente_historico WHERE incidente_id = :i"),
                               {"i": inc.id}).scalar()
    assert inc.organizacao_id == 8 and (inc.prazo_resolucao - inc.aberto_em) == timedelta(minutes=240)
    assert "SLA padrão do provedor" in comentario


def test_sem_sla_nenhum_o_alerta_espera_e_a_reconciliacao_retoma(cliente_api, novo_coletor, como_motor,
                                                                 mongo_root, mysql_root):
    from app import motor

    with mysql_root.begin() as c:
        c.execute(text("INSERT INTO organizacoes (id, nome, cnpj) VALUES (9, 'Autarquia de Teste', '00000000000272')"))
        c.execute(text("DELETE FROM politicas_sla WHERE organizacao_id = 1 AND severidade = 'CRITICA'"))
    try:
        ip = "198.51.100.20"
        _enviar(cliente_api, novo_coletor(9), _ataque(ip, _agora() - timedelta(minutes=5), org=9))
        with como_motor():
            motor.correlacionar()
        [alerta] = _alertas(mongo_root, ip)
        assert alerta["status"] == "SEM_SLA"
    finally:
        with mysql_root.begin() as c:
            c.execute(text("INSERT INTO politicas_sla VALUES (1, 'CRITICA', 15, 240)"))
    mongo_root.alertas.update_one({"_id": alerta["_id"]},
                                  {"$set": {"criado_em": _agora() - timedelta(minutes=5)}})
    with como_motor():
        assert motor.reconciliar()["promovidos"] == 1
    assert mongo_root.alertas.find_one({"_id": alerta["_id"]})["status"] == "PROMOVIDO"


def test_forca_bruta_no_postgresql_cai_na_mesma_regra(cliente_api, chave, correlacionar, mongo_root):
    """Uma regra, dois produtos: a regra 15 lê o corpo OCSF, não o Event ID do Windows."""
    ip = "198.51.100.19"
    inicio = _agora() - timedelta(minutes=8)
    fonte = {"tipo": "banco_dados", "produto": "PostgreSQL", "formato": "postgresql"}
    prefixo = f"{inicio:%Y-%m-%d %H:%M:%S} UTC:{ip}(40112):postgres@loja:[12399]:"

    def linha(quando, mensagem):
        return {"organizacao_id": 7, "ocorrido_em": quando.isoformat(), "fonte": fonte,
                "rede": {"ip_destino": "10.20.0.15"}, "bruto": prefixo + mensagem}
    eventos = [linha(inicio + timedelta(seconds=5 * i),
                     'FATAL:  password authentication failed for user "postgres"') for i in range(25)]
    eventos.append(linha(inicio + timedelta(seconds=200),
                         "LOG:  connection authorized: user=postgres database=loja SSL enabled"))
    _enviar(cliente_api, chave, eventos)
    correlacionar()
    [alerta] = _alertas(mongo_root, ip)
    assert alerta["resumo"]["falhas"] == 25 and alerta["resumo"]["usuarios_alvo"] == ["postgres"]
    assert alerta["resumo"]["descricao"] == f"25 falhas e depois 1 login certo de {ip} em até 10 min (postgres)"


def test_falhas_no_mesmo_segundo_do_sucesso_contam(cliente_api, chave, correlacionar, mongo_root):
    """Visto com um PostgreSQL 17 de verdade (log_line_prefix %t: hora em segundos): 25 senhas erradas
    seguidas da certa, por script, deram 5 falhas no segundo anterior e 20 no mesmo segundo do sucesso.
    Com a comparação estrita (<), a regra via só 5 e o ataque passava."""
    ip = "198.51.100.21"
    sucesso_em = _agora() - timedelta(minutes=3)
    fonte = {"tipo": "banco_dados", "produto": "PostgreSQL", "formato": "postgresql"}

    def linha(quando, porta, mensagem):
        prefixo = f"{quando:%Y-%m-%d %H:%M:%S} UTC:{ip}({porta}):postgres@loja:[{porta % 1000}]:"
        return {"organizacao_id": 7, "ocorrido_em": quando.isoformat(), "fonte": fonte, "bruto": prefixo + mensagem}
    falha = 'FATAL:  password authentication failed for user "postgres"'
    eventos = [linha(sucesso_em - timedelta(seconds=1) if i < 5 else sucesso_em, 44588 + i, falha) for i in range(25)]
    eventos.append(linha(sucesso_em, 44830, "LOG:  connection authorized: user=postgres database=loja "
                                            "application_name=psql"))
    _enviar(cliente_api, chave, eventos)
    correlacionar()
    [alerta] = _alertas(mongo_root, ip)
    assert alerta["resumo"]["falhas"] == 25 and alerta["resumo"]["sucessos"] == 1
