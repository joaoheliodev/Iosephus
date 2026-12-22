"""Coletor do CloudWatch Logs: leitura com sobreposição, entrega idempotente e o que fazer quando a API recusa.

Roda sem banco, com um CloudWatch de mentira e uma API de mentira. O teste de ponta a ponta (CloudWatch ->
coletor -> API de verdade -> motor -> incidente) fica em test_regras_banco.py, junto com os que usam o banco.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app import coletor_cloudwatch as cc

AGORA = datetime(2026, 12, 19, 22, 0, 0, tzinfo=timezone.utc)
FONTE = {"grupo": "/aws/rds/instance/agrogestor/audit", "regiao": "sa-east-1", "formato": "mysql-audit",
         "tipo": "banco_dados", "produto": "MySQL 8.0 (RDS)", "organizacao_id": 7, "ativo_id": 42,
         "ignorar_se_contem": [",rdsadmin,localhost,"]}


def _ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def _cw(quando: datetime, mensagem: str, n: int) -> dict:
    return {"timestamp": _ms(quando), "message": mensagem + "\n", "eventId": f"{37000000 + n:056d}",
            "logStreamName": "agrogestor", "ingestionTime": _ms(quando) + 2000}


def _linha(quando: datetime, usuario: str, host: str, operacao: str, objeto: str = "", retorno: int = 0) -> str:
    consulta = "'" + objeto.replace("'", "\\'") + "'" if objeto else ""
    return f"{quando:%Y%m%d %H:%M:%S},ip-10-0-1-5,{usuario},{host},31,7,{operacao},agrogestor,{consulta},{retorno},TCP/IP"


class CloudWatchFalso:
    """Responde filter_log_events em páginas de 2, como o paginador do boto3."""

    def __init__(self, eventos: list[dict]):
        self.eventos = eventos
        self.chamadas = []

    def get_paginator(self, nome):
        assert nome == "filter_log_events"
        return self

    def paginate(self, **parametros):
        self.chamadas.append(parametros)
        escolhidos = [e for e in self.eventos if parametros["startTime"] <= e["timestamp"] <= parametros["endTime"]]
        for i in range(0, len(escolhidos), 2):
            yield {"events": escolhidos[i:i + 2]}


class ApiFalsa:
    def __init__(self, respostas=None):
        self.lotes = []
        self.respostas = list(respostas or [])
        self.ids = set()

    def __call__(self, lote):
        self.lotes.append(lote)
        if self.respostas:
            return self.respostas.pop(0)
        novos = [e for e in lote["eventos"] if e["id_origem"] not in self.ids]
        self.ids |= {e["id_origem"] for e in novos}
        return 201, {"recebidos": len(novos), "duplicados": len(lote["eventos"]) - len(novos)}, {}


@pytest.fixture
def estado(tmp_path):
    return tmp_path / "estado" / "cloudwatch.json"


def _fontes(**extra):
    return cc.FONTES.validate_python([FONTE | extra])


def test_primeiro_ciclo_le_as_ultimas_24h_e_entrega_com_id_de_origem(estado):
    t = AGORA - timedelta(hours=2)
    cw = CloudWatchFalso([
        _cw(t, _linha(t, "app", "10.0.1.25", "CONNECT"), 1),
        _cw(t, _linha(t, "rdsadmin", "localhost", "CONNECT"), 2),      # ruído do próprio RDS
        _cw(t + timedelta(seconds=1), _linha(t, "app", "10.0.1.25", "QUERY", "GRANT ALL ON *.* TO 'x'@'%'"), 3),
        _cw(AGORA - timedelta(days=2), _linha(t, "app", "10.0.1.25", "CONNECT"), 4),   # antes da janela
    ])
    api = ApiFalsa()
    [r] = cc.ciclo(_fontes(), lambda regiao: cw, api, estado, agora=AGORA).values()
    assert (r.lidos, r.enviados, r.ignorados) == (3, 2, 1)
    assert cw.chamadas == [{"logGroupName": FONTE["grupo"], "startTime": _ms(AGORA - timedelta(hours=24)),
                            "endTime": _ms(AGORA)}]
    [lote] = api.lotes
    primeiro = lote["eventos"][0]
    assert primeiro["id_origem"].endswith(":" + f"{37000001:056d}") and primeiro["ativo_id"] == 42
    assert primeiro["fonte"] == {"tipo": "banco_dados", "produto": "MySQL 8.0 (RDS)", "formato": "mysql-audit",
                                 "coletor": "cloudwatch"}
    assert primeiro["bruto"] == _linha(t, "app", "10.0.1.25", "CONNECT")       # sem o \n do fim
    assert datetime.fromisoformat(primeiro["ocorrido_em"]) == t                  # a hora da própria linha
    salvo = json.loads(estado.read_text())[f'sa-east-1|{FONTE["grupo"]}']
    # O último evento é de 2 h atrás: o ponto anda até agora menos a sobreposição (15 min)
    assert salvo["ate_ms"] == _ms(AGORA - timedelta(minutes=15))


def test_ciclo_seguinte_rele_a_sobreposicao_e_nada_entra_duas_vezes(estado):
    t = AGORA - timedelta(minutes=5)
    eventos = [_cw(t + timedelta(seconds=i), _linha(t, "app", "10.0.1.25", "FAILED_CONNECT", retorno=1045), i)
               for i in range(3)]
    cw, api = CloudWatchFalso(eventos), ApiFalsa()
    cc.ciclo(_fontes(), lambda regiao: cw, api, estado, agora=AGORA)
    # Chega atrasada uma linha com hora anterior ao ponto (o RDS publica em lotes)
    eventos.append(_cw(t - timedelta(minutes=3), _linha(t, "app", "10.0.1.25", "FAILED_CONNECT", retorno=1045), 9))
    [r] = cc.ciclo(_fontes(), lambda regiao: cw, api, estado, agora=AGORA + timedelta(minutes=1)).values()
    assert cw.chamadas[1]["startTime"] == _ms(t + timedelta(seconds=2) - timedelta(minutes=15))
    assert (r.lidos, r.enviados, r.duplicados) == (4, 1, 3)


def test_grupo_parado_nao_rele_dias_de_log(estado):
    cw, api = CloudWatchFalso([]), ApiFalsa()
    cc.ciclo(_fontes(), lambda regiao: cw, api, estado, agora=AGORA)
    cc.ciclo(_fontes(), lambda regiao: cw, api, estado, agora=AGORA + timedelta(hours=3))
    assert cw.chamadas[1]["startTime"] == _ms(AGORA - timedelta(minutes=30))
    assert api.lotes == []


def test_api_fora_do_ar_nao_avanca_o_ponto(estado):
    t = AGORA - timedelta(minutes=5)
    cw = CloudWatchFalso([_cw(t, _linha(t, "app", "10.0.1.25", "CONNECT"), 1)])
    resultados = cc.ciclo(_fontes(), lambda regiao: cw, ApiFalsa([(503, {}, {})]), estado, agora=AGORA)
    assert resultados == {} and json.loads(estado.read_text()) == {}
    # API caída de vez (nem responde): o mesmo
    def caida(_lote):
        raise cc.ErroDeEntrega("conexão recusada")
    assert cc.ciclo(_fontes(), lambda regiao: cw, caida, estado, agora=AGORA) == {}
    # Voltou: entrega a partir do mesmo ponto
    [r] = cc.ciclo(_fontes(), lambda regiao: cw, ApiFalsa(), estado, agora=AGORA).values()
    assert r.enviados == 1


def test_sinal_so_quando_leu_todas_as_fontes(estado):
    """Sem log novo, o sinal é o que diz ao painel que o coletor está vivo. Com uma fonte falhando, ele não sai."""
    sinais = []

    def sinalizar(corpo):
        sinais.append(corpo)
        return 200, {"ok": True}, {}
    cw, api = CloudWatchFalso([]), ApiFalsa()
    duas = _fontes() + _fontes(grupo="/systemagro/campo/seguranca", regiao="us-east-2")
    cc.ciclo(duas, lambda regiao: cw, api, estado, agora=AGORA, sinalizar=sinalizar)
    assert sinais == [{}] and api.lotes == []

    def so_uma_regiao(regiao):
        if regiao == "us-east-2":
            raise RuntimeError("AccessDeniedException")
        return cw
    assert len(cc.ciclo(duas, so_uma_regiao, api, estado, agora=AGORA, sinalizar=sinalizar)) == 1
    assert len(sinais) == 1

    # A API cair bem na hora do sinal não derruba o ciclo, que já entregou tudo
    def caida(_corpo):
        raise cc.ErroDeEntrega("conexão recusada")
    assert len(cc.ciclo(duas, lambda regiao: cw, api, estado, agora=AGORA, sinalizar=caida)) == 2


def test_limite_de_requisicoes_espera_e_tenta_de_novo():
    dormiu = []
    api = ApiFalsa([(429, {}, {"Retry-After": "7"})])
    r = cc.Resultado()
    cc._entregar(api, "cw-x", [{"id_origem": "a:1"}], r, dormir=dormiu.append)
    assert dormiu == [7.0] and r.enviados == 1 and len(api.lotes) == 2


def test_evento_recusado_sai_e_o_resto_entra():
    r = cc.Resultado()
    eventos = [{"id_origem": f"a:{i}"} for i in range(4)]
    relogio = (422, {"detail": {"erro": "ocorrido_em fora do intervalo", "eventos": [1]}}, {})
    validacao = (422, {"detail": [{"loc": ["body", "eventos", 2, "bruto"], "msg": "muito longo"}]}, {})
    api = ApiFalsa([relogio, validacao])
    cc._entregar(api, "cw-x", eventos, r)
    # O índice de cada recusa vale para o lote daquela tentativa: a 2ª tentativa já foi sem o "a:1"
    assert [e["id_origem"] for e in api.lotes[-1]["eventos"]] == ["a:0", "a:2"]
    assert (r.recusados, r.enviados) == (2, 2)
    # Recusa sem dizer qual: o lote sai inteiro (tentar de novo travaria o coletor para sempre)
    r2 = cc.Resultado()
    cc._entregar(ApiFalsa([(422, {"detail": "Ativo inexistente na organização do evento: [42]"}, {})]),
                 "cw-y", eventos, r2)
    assert r2.recusados == 4


def test_lote_grande_vai_em_partes(estado, monkeypatch):
    monkeypatch.setattr(cc, "LOTE_MAX", 3)
    t = AGORA - timedelta(minutes=5)
    cw = CloudWatchFalso([_cw(t, _linha(t, "app", "10.0.1.25", "CONNECT"), i) for i in range(7)])
    api = ApiFalsa()
    cc.ciclo(_fontes(), lambda regiao: cw, api, estado, agora=AGORA)
    assert [len(l["eventos"]) for l in api.lotes] == [3, 3, 1]
    assert len({l["lote_id"] for l in api.lotes}) == 3


def test_configuracao_errada_e_recusada():
    with pytest.raises(ValidationError, match="formato"):
        cc.FONTES.validate_python([FONTE | {"formato": "syslog"}])
    with pytest.raises(ValidationError):
        cc.FONTES.validate_python([FONTE | {"regiao": "Sao Paulo"}])
    with pytest.raises(ValidationError):
        cc.FONTES.validate_python([{k: v for k, v in FONTE.items() if k != "organizacao_id"}])


def test_parametros_que_o_boto3_manda_de_verdade(monkeypatch, estado):
    """Com o cliente real do boto3 (Stubber): nomes dos parâmetros e a paginação por nextToken."""
    import boto3
    from botocore.stub import Stubber

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "teste")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "teste")
    cliente = boto3.client("logs", region_name="sa-east-1")
    t = AGORA - timedelta(minutes=5)
    base = {"logGroupName": FONTE["grupo"], "startTime": _ms(AGORA - timedelta(hours=24)), "endTime": _ms(AGORA)}
    with Stubber(cliente) as stub:
        stub.add_response("filter_log_events", {"events": [_cw(t, _linha(t, "app", "10.0.1.25", "CONNECT"), 1)],
                                                "nextToken": "pagina-2"}, base)
        stub.add_response("filter_log_events", {"events": [_cw(t, _linha(t, "app", "10.0.1.25", "CONNECT"), 2)]},
                          base | {"nextToken": "pagina-2"})
        api = ApiFalsa()
        [r] = cc.ciclo(_fontes(), lambda regiao: cliente, api, estado, agora=AGORA).values()
        stub.assert_no_pending_responses()
    assert r.enviados == 2
