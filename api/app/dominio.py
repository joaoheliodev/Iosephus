"""Regras de negócio puras, sem banco: fáceis de testar."""
import hashlib
import ipaddress
import json
from datetime import datetime, timezone

# Ciclo de vida do incidente (NIST SP 800-61): só anda para frente
STATUS = ["ABERTO", "EM_ANALISE", "CONTIDO", "ERRADICADO", "RECUPERADO", "ENCERRADO"]
SEVERIDADES = ["BAIXA", "MEDIA", "ALTA", "CRITICA"]

MAX_REFERENCIAS_ALERTA = 100  # teto de eventos_ids por alerta (limite de 16 MB do documento)

# Tudo o que o servidor recebeu ou atribuiu ao evento. O que for derivado depois (por um parser) fica de
# fora: muda quando o parser melhora, e o verificador refaz a derivação a partir do bruto.
CAMPOS_DO_HASH = ("organizacao_id", "coletor_id", "lote_id", "evento_uid", "ativo_id", "fonte",
                  "ocorrido_em", "recebido_em", "severidade", "rede", "dados", "bruto")


def sha256(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def em_milissegundos(dt: datetime) -> datetime:
    """O BSON guarda datas com milissegundos: cortar antes evita que o hash mude na volta do banco."""
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return dt.replace(microsecond=dt.microsecond // 1000 * 1000)


def canonico(obj) -> bytes:
    """Mesmo conteúdo, mesmos bytes: chaves ordenadas, sem espaços, datas em UTC com milissegundos."""
    def padrao(valor):
        if isinstance(valor, datetime):
            return em_milissegundos(valor).isoformat(timespec="milliseconds")
        raise TypeError(f"tipo sem forma canônica: {type(valor).__name__}")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=padrao).encode("utf-8")


def hash_evento(evento: dict) -> str:
    """SHA-256 do evento inteiro, não só do log bruto: IP, horário e usuário também ficam selados.

    O prefixo 0x00 marca "folha" (um evento), para nunca coincidir com um nó de árvore de hashes.
    """
    return hashlib.sha256(b"\x00" + canonico({k: evento.get(k) for k in CAMPOS_DO_HASH})).hexdigest()


def transicao_valida(atual: str, novo: str) -> bool:
    """Avança no ciclo (pode pular etapas, ex.: falso positivo vai direto a ENCERRADO)."""
    if atual not in STATUS or novo not in STATUS:
        return False
    return STATUS.index(novo) > STATUS.index(atual)


def severidade_alerta(severidade_regra: str, ip_em_ioc: bool) -> str:
    """Logon bem-sucedido vindo de IP já conhecido como malicioso é sempre crítico."""
    return "CRITICA" if ip_em_ioc else severidade_regra


# IPv6 da internet. Fora daqui (fe80::, fd00::), todos os aparelhos do lugar têm a mesma rede
IPV6_INTERNET = ipaddress.IPv6Network("2000::/3")
GRUPO = "[0-9a-f]{1,4}"


def _rede_64(ip: str) -> ipaddress.IPv6Network | None:
    try:
        endereco = ipaddress.IPv6Address(ip)
    except ValueError:                             # IPv4
        return None
    if endereco.scope_id or endereco not in IPV6_INTERNET:
        return None
    return ipaddress.IPv6Network((int(endereco), 64), strict=False)


def origem_de(ip: str) -> str:
    """Quem conta como "o mesmo atacante": no IPv4, o IP; no IPv6 da internet, a rede /64.

    Cada casa ou celular recebe uma /64 inteira, e trocar de IP dentro dela a cada tentativa é de graça. É a
    mesma conta que o SystemAgro faz no limite de PINs errados.
    """
    rede = _rede_64(ip)
    return ip if rede is None else str(rede)


def padroes_da_origem(ip: str) -> list[str]:
    """Expressões que casam com todo IP da mesma rede /64, e só com eles. Vazio: o IP conta sozinho.

    O evento guarda o IP em texto, na forma curta (RFC 5952): o "::" fica no lugar da maior sequência de
    zeros. Então a mesma rede aparece escrita de mais de um jeito: 2001:db8:1::1 e 2001:db8:1:0:a:b:c:d são
    vizinhos. Todas começam por texto fixo, para a busca usar o índice.
    """
    rede = _rede_64(ip)
    if rede is None:
        return []
    grupos = [f"{int(g, 16):x}" for g in rede.network_address.exploded.split(":")[:4]]
    padroes = [f"^{':'.join(grupos)}:"]            # os quatro grupos da rede por extenso
    antes_dos_zeros = 4
    while grupos[antes_dos_zeros - 1] == "0":      # sempre para: em 2000::/3 o primeiro não é zero
        antes_dos_zeros -= 1
    if antes_dos_zeros < 4:                        # o "::" começa dentro da rede: sobram até 4 grupos depois
        padroes.append(f"^{':'.join(grupos[:antes_dos_zeros])}::({GRUPO}(:{GRUPO}){{0,3}})?$")
    elif grupos[1:3] == ["0", "0"]:                # o "::" cabe inteiro na rede: 2001::5:a:b:c:d
        padroes.append(f"^{grupos[0]}::{grupos[3]}(:{GRUPO}){{4}}$")
    return padroes


def integridade(hash_mysql: str, evento: dict | None) -> str:
    """Compara o hash guardado no MySQL com a cópia da evidência que está no MongoDB agora."""
    if evento is None:
        return "AUSENTE"
    if hash_evento(evento) != hash_mysql:
        return "ADULTERADA"
    return "INTEGRA"


ZERO = "0" * 64


def hash_linha_historico(anterior: str, incidente_id: int, usuario_id: int, status_anterior: str | None,
                         status_novo: str, comentario: str | None, registrado_em: datetime) -> str:
    """O mesmo cálculo do gatilho historico_encadeia (db/mysql/01_schema.sql), feito fora do banco."""
    texto = "|".join([anterior, str(incidente_id), str(usuario_id), status_anterior or "", status_novo,
                      (comentario or "").encode("utf-8").hex().upper(),
                      registrado_em.strftime("%Y-%m-%dT%H:%M:%S")])
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def historico_integro(linhas) -> bool:
    """Confere a cadeia de um incidente (linhas em ordem de id): cada uma aponta para a anterior."""
    anterior = ZERO
    for l in linhas:
        esperado = hash_linha_historico(anterior, l.incidente_id, l.usuario_id, l.status_anterior,
                                        l.status_novo, l.comentario, l.registrado_em)
        if l.hash_anterior != anterior or l.hash_linha != esperado:
            return False
        anterior = l.hash_linha
    return True
