"""Regras de negócio puras, sem banco: fáceis de testar."""
import hashlib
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
