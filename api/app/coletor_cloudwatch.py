"""Coletor do CloudWatch Logs: lê grupos de log da AWS e manda as linhas para POST /api/eventos.

Serve para o que a AWS já entrega no CloudWatch: o log de auditoria do RDS (grupo
/aws/rds/instance/<banco>/audit) e arquivos que o agente do CloudWatch leva de uma EC2 (o log de segurança
do SystemAgro, por exemplo). Cada grupo vira uma "fonte" no arquivo de configuração:

  [{"grupo": "/aws/rds/instance/systemagro-db/audit", "regiao": "sa-east-1", "formato": "mysql-audit",
    "tipo": "banco_dados", "produto": "MySQL 8.0 (RDS)", "organizacao_id": 10, "ativo_id": 100,
    "ignorar_se_contem": [",rdsadmin,localhost,"]}]

Roda como processo próprio (docker compose --profile coletor), com a chave de um coletor criada pela CLI
(coletor-criar) e sem nenhuma senha de banco. Sem porta aberta: ele busca no CloudWatch e entrega na API.

Não perde log atrasado e não duplica: a cada ciclo relê uma sobreposição (15 min por padrão) antes do
ponto onde parou, e cada evento vai com o eventId do CloudWatch como id_origem, então o que já entrou é
contado como duplicado pela API. O ponto só avança depois que a API confirmou o lote.

  python -m app.coletor_cloudwatch            # laço: um ciclo a cada COLETOR_INTERVALO_S
  python -m app.coletor_cloudwatch --uma-vez  # um ciclo e sai (para cron, timer do systemd, teste)

Variáveis: COLETOR_CHAVE (obrigatória), IOSEPHUS_URL, COLETOR_FONTES, COLETOR_ESTADO, COLETOR_INTERVALO_S,
COLETOR_SOBREPOSICAO_MIN. As credenciais da AWS vêm do caminho padrão do boto3: o papel da EC2 (IMDSv2), ou
AWS_PROFILE e as variáveis de sempre fora da AWS.
"""
import argparse
import hashlib
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Literal

from pydantic import BaseModel, Field, TypeAdapter, field_validator

from .normalizacao import PARSERS, normalizar

log = logging.getLogger("iosephus.coletor")
LOTE_MAX = 500                      # eventos por POST (a API aceita até 1.000)
TENTATIVAS_429 = 5


class Fonte(BaseModel):
    grupo: str = Field(min_length=1, max_length=512)
    regiao: str = Field(pattern=r"^[a-z]{2}(-[a-z]+)+-\d$")
    formato: str
    tipo: Literal["autenticacao", "firewall", "ids", "edr", "dns", "banco_dados"]
    produto: str = Field(max_length=80)
    organizacao_id: int = Field(gt=0)
    ativo_id: int | None = Field(default=None, gt=0)
    inicio_horas: int = Field(default=24, ge=1, le=24 * 30)   # no primeiro ciclo, quanto voltar
    ignorar_se_contem: list[str] = Field(default_factory=list, max_length=50)  # ruído conhecido

    @field_validator("formato")
    @classmethod
    def formato_conhecido(cls, v: str) -> str:
        if v not in PARSERS:
            raise ValueError(f"formato {v!r} desconhecido; use um de {sorted(PARSERS)}")
        return v

    @property
    def chave(self) -> str:
        return f"{self.regiao}|{self.grupo}"

    @property
    def prefixo(self) -> str:
        """Entra no id_origem: o eventId do CloudWatch só é único dentro do grupo."""
        return hashlib.sha256(self.chave.encode()).hexdigest()[:10]


FONTES = TypeAdapter(list[Fonte])


@dataclass
class Resultado:
    lidos: int = 0
    enviados: int = 0
    duplicados: int = 0
    ignorados: int = 0
    recusados: int = 0


class ErroDeEntrega(Exception):
    """A API não confirmou o lote (fora do ar, 5xx, chave revogada): o ponto não avança."""


# ---------------------------------------------------------------------------
# Estado: até onde cada fonte já foi entregue (arquivo JSON, gravado de forma atômica)
# ---------------------------------------------------------------------------
def ler_estado(caminho: Path) -> dict:
    try:
        return json.loads(caminho.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def gravar_estado(caminho: Path, estado: dict) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    temporario = caminho.with_suffix(".tmp")
    temporario.write_text(json.dumps(estado, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(temporario, caminho)                    # nunca fica meio escrito


# ---------------------------------------------------------------------------
# Entrega na API
# ---------------------------------------------------------------------------
def entregador_http(url_base: str, chave: str, timeout: float = 30,
                    caminho: str = "/api/eventos") -> Callable[[dict], tuple[int, dict, dict]]:
    """POST no caminho com a chave do coletor. Devolve (status, corpo, cabeçalhos)."""
    destino = url_base.rstrip("/") + caminho

    def enviar(lote: dict) -> tuple[int, dict, dict]:
        pedido = urllib.request.Request(destino, data=json.dumps(lote).encode(), method="POST",
                                        headers={"Content-Type": "application/json", "X-API-Key": chave})
        try:
            with urllib.request.urlopen(pedido, timeout=timeout) as r:
                return r.status, json.loads(r.read() or b"{}"), dict(r.headers)
        except urllib.error.HTTPError as erro:
            try:
                corpo = json.loads(erro.read() or b"{}")
            except ValueError:
                corpo = {}
            return erro.code, corpo, dict(erro.headers or {})
        except (urllib.error.URLError, TimeoutError, ConnectionError) as erro:
            raise ErroDeEntrega(f"API inalcançável em {destino}: {erro}") from erro
    return enviar


def _indices_recusados(detalhe) -> set[int]:
    """Quais eventos do lote a API recusou: a lista do relógio, ou o loc dos erros de validação."""
    if isinstance(detalhe, dict):
        return {i for i in detalhe.get("eventos") or [] if isinstance(i, int)}
    if isinstance(detalhe, list):
        return {e["loc"][2] for e in detalhe if isinstance(e, dict) and len(e.get("loc") or []) > 2
                and list(e["loc"][:2]) == ["body", "eventos"] and isinstance(e["loc"][2], int)}
    return set()


def _entregar(enviar, lote_id: str, eventos: list[dict], resultado: Resultado,
              dormir: Callable[[float], None] = time.sleep) -> None:
    for _tentativa in range(TENTATIVAS_429):
        status, corpo, cabecalhos = enviar({"lote_id": lote_id, "eventos": eventos})
        if status == 201:
            resultado.enviados += corpo.get("recebidos", 0)
            resultado.duplicados += corpo.get("duplicados", 0)
            return
        if status == 429:                              # limite de requisições do coletor
            dormir(min(float(cabecalhos.get("Retry-After") or 5), 60))
            continue
        if status == 422:
            # Evento que a API não aceita (data fora da retenção, campo inválido): sai só ele. Um 422 sem dizer
            # qual é defeito do lote, não da rede: tentar de novo pararia o coletor para sempre.
            indices = _indices_recusados(corpo.get("detail"))
            log.warning("lote %s: a API recusou %s evento(s): %s", lote_id, len(indices) or len(eventos),
                        str(corpo.get("detail"))[:300])
            if not indices:
                resultado.recusados += len(eventos)
                return
            resultado.recusados += len(indices)
            eventos = [e for i, e in enumerate(eventos) if i not in indices]
            if not eventos:
                return
            continue
        raise ErroDeEntrega(f"lote {lote_id}: a API respondeu {status}: {str(corpo)[:300]}")
    raise ErroDeEntrega(f"lote {lote_id}: limite de requisições ainda estourado depois de {TENTATIVAS_429} tentativas")


# ---------------------------------------------------------------------------
# Leitura do CloudWatch
# ---------------------------------------------------------------------------
def _ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def _evento(fonte: Fonte, cw: dict) -> dict:
    """Uma linha do CloudWatch no formato do POST /api/eventos."""
    pelo_cloudwatch = datetime.fromtimestamp(cw["timestamp"] / 1000, tz=timezone.utc)
    bruto = cw["message"].rstrip("\r\n")[:65536]
    # A hora de quando aconteceu vem da própria linha, quando o parser sabe lê-la (o plugin de auditoria e o
    # SystemAgro gravam a hora): o motor mede as janelas por ela. Senão, a hora que o CloudWatch registrou.
    corpo = normalizar({"fonte": {"formato": fonte.formato}, "ocorrido_em": pelo_cloudwatch, "bruto": bruto})
    quando = corpo["time"] if corpo and isinstance(corpo.get("time"), datetime) else pelo_cloudwatch
    evento = {"organizacao_id": fonte.organizacao_id, "ocorrido_em": quando.isoformat(),
              "fonte": {"tipo": fonte.tipo, "produto": fonte.produto, "formato": fonte.formato,
                        "coletor": "cloudwatch"},
              "dados": {"grupo": fonte.grupo, "stream": cw.get("logStreamName")},
              "bruto": bruto, "id_origem": f'{fonte.prefixo}:{cw["eventId"]}'}
    if fonte.ativo_id:
        evento["ativo_id"] = fonte.ativo_id
    return evento


def coletar_fonte(fonte: Fonte, cloudwatch, enviar, estado: dict, agora: datetime,
                  sobreposicao: timedelta, retencao: timedelta = timedelta(days=179)) -> Resultado:
    """Lê a fonte desde o último ponto (menos a sobreposição) até agora e entrega tudo."""
    resultado = Resultado()
    ponto_ms = (estado.get(fonte.chave) or {}).get("ate_ms")
    if ponto_ms is None:
        inicio = agora - timedelta(hours=fonte.inicio_horas)
    else:
        inicio = datetime.fromtimestamp(ponto_ms / 1000, tz=timezone.utc) - sobreposicao
    inicio = max(inicio, agora - retencao)             # a API recusa o que passou da retenção
    paginas = cloudwatch.get_paginator("filter_log_events").paginate(
        logGroupName=fonte.grupo, startTime=_ms(inicio), endTime=_ms(agora))
    pendentes: list[dict] = []
    visto_ms = ponto_ms or 0

    def descarregar():
        if pendentes:
            lote_id = "cw-" + hashlib.sha256(pendentes[0]["id_origem"].encode()).hexdigest()[:40]
            _entregar(enviar, lote_id, list(pendentes), resultado)
            pendentes.clear()

    for pagina in paginas:
        for cw in pagina.get("events", []):
            resultado.lidos += 1
            visto_ms = max(visto_ms, cw["timestamp"])
            if any(trecho in cw["message"] for trecho in fonte.ignorar_se_contem):
                resultado.ignorados += 1
                continue
            pendentes.append(_evento(fonte, cw))
            if len(pendentes) >= LOTE_MAX:
                descarregar()
    descarregar()
    # Só depois de tudo entregue. O ponto é a hora do último evento lido, não "agora": o CloudWatch pode
    # ainda receber linhas com hora anterior (o RDS publica em lotes), e a sobreposição cobre esse atraso.
    # Sem nada novo, o ponto anda até "agora menos a sobreposição": a próxima leitura ainda cobre um atraso
    # desse tamanho, e um grupo parado não faz cada ciclo reler dias de log vazio.
    estado[fonte.chave] = {"ate_ms": max(visto_ms, _ms(agora - sobreposicao)), "ultimo_ciclo": agora.isoformat(),
                           "ultimo_resultado": resultado.__dict__}
    return resultado


def dar_sinal(sinalizar) -> None:
    """Diz à API que o coletor está vivo. Sem isto, uma noite sem log pareceria um coletor caído no painel."""
    try:
        status, _, _ = sinalizar({})
    except ErroDeEntrega as erro:
        log.warning("sinal não entregue: %s", erro)
        return
    if status != 200:
        log.warning("sinal recusado: a API respondeu %s", status)


def ciclo(fontes: list[Fonte], clientes: Callable[[str], object], enviar, caminho_estado: Path,
          agora: datetime | None = None, sobreposicao: timedelta = timedelta(minutes=15),
          sinalizar=None) -> dict[str, Resultado]:
    """Um ciclo por todas as fontes. Uma fonte com erro não impede as outras; o estado é gravado no fim.
    O sinal (sinalizar) só sai se todas foram lidas: com a AWS fora, o painel tem de mostrar a falta dele."""
    agora = agora or datetime.now(timezone.utc)
    estado = ler_estado(caminho_estado)
    resultados = {}
    falhou = False
    for fonte in fontes:
        try:
            resultados[fonte.chave] = r = coletar_fonte(fonte, clientes(fonte.regiao), enviar, estado, agora,
                                                        sobreposicao)
            log.info("%s: %s lidos, %s novos, %s já tinham entrado, %s ignorados, %s recusados",
                     fonte.grupo, r.lidos, r.enviados, r.duplicados, r.ignorados, r.recusados)
        except Exception:
            falhou = True
            log.exception("%s: ciclo falhou; tenta de novo no próximo, do mesmo ponto", fonte.grupo)
        gravar_estado(caminho_estado, estado)
    if sinalizar and not falhou:
        dar_sinal(sinalizar)
    return resultados


def _clientes_boto3() -> Callable[[str], object]:
    import boto3

    cache: dict[str, object] = {}

    def cliente(regiao: str):
        if regiao not in cache:
            cache[regiao] = boto3.client("logs", region_name=regiao)
        return cache[regiao]
    return cliente


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--uma-vez", action="store_true", help="roda um ciclo e sai")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    chave = os.environ.get("COLETOR_CHAVE", "")
    if not chave.startswith("ios_"):
        print("defina COLETOR_CHAVE com a chave criada por: docker compose run --rm -T admin coletor-criar ORG NOME",
              file=sys.stderr)
        return 2
    fontes = FONTES.validate_json(Path(os.environ.get("COLETOR_FONTES", "/config/fontes.json")).read_bytes())
    caminho_estado = Path(os.environ.get("COLETOR_ESTADO", "/estado/cloudwatch.json"))
    url = os.environ.get("IOSEPHUS_URL", "http://127.0.0.1:8000")
    enviar = entregador_http(url, chave)
    sinalizar = entregador_http(url, chave, caminho="/api/sinal")
    intervalo = int(os.environ.get("COLETOR_INTERVALO_S", "60"))
    sobreposicao = timedelta(minutes=int(os.environ.get("COLETOR_SOBREPOSICAO_MIN", "15")))
    clientes = _clientes_boto3()
    log.info("coletor do CloudWatch: %s fonte(s), um ciclo a cada %s s", len(fontes), intervalo)
    while True:
        ciclo(fontes, clientes, enviar, caminho_estado, sobreposicao=sobreposicao, sinalizar=sinalizar)
        if args.uma_vez:
            return 0
        time.sleep(intervalo)


if __name__ == "__main__":
    sys.exit(main())
