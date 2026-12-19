"""Condições das regras (sem banco): o que a tabela regras_deteccao pode e não pode pedir ao motor."""
import pytest
from pydantic import ValidationError

from app.motor import CONDICAO, FiltroEventos


def test_filtro_vira_consulta_so_com_igualdades():
    f = FiltroEventos(classe_ocsf=6005, atividades=[7], status=1, formatos=["mysql-audit"],
                      campos={"unmapped.comando": ["DROP TABLE"]})
    assert f.consulta() == {"ocsf.class_uid": 6005, "ocsf.activity_id": {"$in": [7]}, "ocsf.status_id": 1,
                            "fonte.formato": {"$in": ["mysql-audit"]}, "ocsf.unmapped.comando": {"$in": ["DROP TABLE"]}}


@pytest.mark.parametrize("campos", [{"$where": ["1"]}, {"a.$ne": ["x"]}, {"Maiuscula": ["x"]}, {"a..b": ["x"]},
                                    {"unmapped.comando": []}, {"unmapped.comando": [{"$ne": 1}]}])
def test_campo_ou_valor_que_viraria_operador_e_recusado(campos):
    with pytest.raises(ValidationError):
        FiltroEventos(classe_ocsf=3005, campos=campos)


def test_campo_desconhecido_no_filtro_e_recusado():
    with pytest.raises(ValidationError):
        FiltroEventos(classe_ocsf=3005, consulta_livre={"$where": "1"})


def test_tipos_novos_e_o_antigo():
    assert CONDICAO.validate_python({"tipo": "forca_bruta_com_sucesso", "limiar_falhas": 20, "janela_min": 10})
    unico = CONDICAO.validate_python({"tipo": "evento_unico", "filtro": {"classe_ocsf": 3005},
                                      "ip_fora_de": ["10.0.0.0/8", "2001:db8::/32"]})
    assert len(unico.ip_fora_de) == 2
    with pytest.raises(ValidationError):
        CONDICAO.validate_python({"tipo": "limiar_por_ip", "filtro": {"classe_ocsf": 3002}})  # sem limiar
    with pytest.raises(ValidationError):
        CONDICAO.validate_python({"tipo": "evento_unico", "filtro": {"classe_ocsf": 3005}, "ip_fora_de": ["x"]})
    with pytest.raises(ValidationError):
        CONDICAO.validate_python({"tipo": "inventado"})
