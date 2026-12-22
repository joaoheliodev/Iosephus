import ipaddress
import random
import re
from collections import namedtuple
from datetime import datetime, timedelta, timezone

from app.dominio import (ZERO, em_milissegundos, hash_evento, hash_linha_historico, historico_integro,
                         integridade, origem_de, padroes_da_origem, severidade_alerta, sha256, transicao_valida)

QUANDO = datetime(2026, 11, 29, 3, 22, 2, 123000, tzinfo=timezone.utc)
EVENTO = {"organizacao_id": 7, "ativo_id": 42, "fonte": {"tipo": "autenticacao", "produto": "Windows Security"},
          "ocorrido_em": QUANDO, "recebido_em": QUANDO, "severidade": 8,
          "rede": {"ip_origem": "203.0.113.45", "ip_destino": "10.20.0.15"},
          "dados": {"evento_id": 4624, "usuario_alvo": "administrador"}, "bruto": "<Event>4624</Event>"}


def test_sha256_conhecido():
    assert sha256("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hash_do_evento_cobre_tudo_e_nao_depende_da_ordem():
    h = hash_evento(EVENTO)
    assert hash_evento(dict(reversed(list(EVENTO.items())))) == h
    # Achado C2: o hash só do log bruto deixava trocar IP, usuário e horário sem quebrar o selo
    assert hash_evento(EVENTO | {"rede": {"ip_origem": "198.51.100.77", "ip_destino": "10.20.0.15"}}) != h
    assert hash_evento(EVENTO | {"dados": {"evento_id": 4624, "usuario_alvo": "joana.silva"}}) != h
    assert hash_evento(EVENTO | {"ocorrido_em": QUANDO - timedelta(days=2)}) != h
    assert hash_evento(EVENTO | {"bruto": "<Event>4625</Event>"}) != h
    # Fora do hash: o identificador do banco e o próprio hash
    assert hash_evento(EVENTO | {"_id": "qualquer", "hash_evento": "x"}) == h


def test_datas_em_milissegundos_como_o_bson():
    assert em_milissegundos(QUANDO.replace(microsecond=123456)).microsecond == 123000
    assert em_milissegundos(datetime(2026, 1, 1, 12, 0)).tzinfo == timezone.utc
    assert hash_evento(EVENTO | {"ocorrido_em": QUANDO.replace(microsecond=123999)}) == hash_evento(EVENTO)


def test_transicoes():
    assert transicao_valida("ABERTO", "EM_ANALISE")
    assert transicao_valida("EM_ANALISE", "ENCERRADO")          # falso positivo
    assert not transicao_valida("CONTIDO", "ABERTO")            # nunca volta
    assert not transicao_valida("ENCERRADO", "ENCERRADO")
    assert not transicao_valida("ABERTO", "INVENTADO")


def test_severidade_com_ioc():
    assert severidade_alerta("ALTA", True) == "CRITICA"
    assert severidade_alerta("ALTA", False) == "ALTA"


def test_origem_no_ipv4_e_o_ip_e_no_ipv6_da_internet_e_a_rede():
    assert origem_de("203.0.113.45") == "203.0.113.45"
    assert origem_de("2001:db8:1:2::1") == origem_de("2001:DB8:1:2:ffff::9") == "2001:db8:1:2::/64"
    assert origem_de("2001:db8:1:3::1") == "2001:db8:1:3::/64"          # a rede vizinha é outra pessoa
    # Rede local, próprio aparelho, IPv4 escrito como IPv6 e IP com interface: cada um conta sozinho
    for sozinho in ("fe80::1", "fd00::1", "::1", "::ffff:203.0.113.45", "2001:db8::1%eth0"):
        assert origem_de(sozinho) == sozinho and padroes_da_origem(sozinho) == []
    assert padroes_da_origem("203.0.113.45") == []


def test_padroes_da_origem_pegam_a_rede_inteira_e_so_ela():
    """O texto do IPv6 muda com os zeros (2001:db8:1::1 e 2001:db8:1:0:a:b:c:d são vizinhos). Sorteia IPs
    cheios de zeros, vizinhos e quase vizinhos, e compara com a conta do ipaddress."""
    sorteio = random.Random(64)

    def ip(rede: list[int]) -> str:
        grupos = rede + [sorteio.choice((0, 0, 1, 0xabcd)) for _ in range(4)]
        return str(ipaddress.IPv6Address(":".join(f"{g:x}" for g in grupos)))

    vizinhos = 0
    for _ in range(20_000):
        rede = [sorteio.choice((0x2001, 0x2804))] + [sorteio.choice((0, 0, 1, 0xabcd)) for _ in range(3)]
        outra = rede if sorteio.random() < 0.5 else rede[:1] + [sorteio.choice((0, 0, 1)) for _ in range(3)]
        a, b = ip(rede), ip(outra)
        casou = any(re.search(p, b) for p in padroes_da_origem(a))
        assert casou == (origem_de(a) == origem_de(b)), (a, b, padroes_da_origem(a))
        vizinhos += casou
    assert 10_000 < vizinhos < 20_000                                   # sorteou dos dois tipos


def test_integridade():
    h = hash_evento(EVENTO)
    assert integridade(h, EVENTO) == "INTEGRA"
    assert integridade(h, EVENTO | {"bruto": "log alterado"}) == "ADULTERADA"
    assert integridade(h, None) == "AUSENTE"


Linha = namedtuple("Linha", "incidente_id usuario_id status_anterior status_novo comentario registrado_em "
                            "hash_anterior hash_linha")


def _cadeia(*passos):
    linhas, anterior = [], ZERO
    for i, (antes, depois, comentario) in enumerate(passos):
        quando = datetime(2026, 11, 29, 10, i)
        h = hash_linha_historico(anterior, 1, 5, antes, depois, comentario, quando)
        linhas.append(Linha(1, 5, antes, depois, comentario, quando, anterior, h))
        anterior = h
    return linhas


def test_historico_integro_e_adulterado():
    linhas = _cadeia((None, "ABERTO", "Promovido pelo motor"), ("ABERTO", "EM_ANALISE", None),
                     ("EM_ANALISE", "ENCERRADO", "Senha trocada, acentuação e 'aspas'"))
    assert historico_integro(linhas)
    assert not historico_integro([linhas[0], linhas[2]])                     # uma linha apagada
    assert not historico_integro([linhas[0], linhas[1]._replace(comentario="x"), linhas[2]])
    assert not historico_integro([linhas[1], linhas[0], linhas[2]])          # ordem trocada
