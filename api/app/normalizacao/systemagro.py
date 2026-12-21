"""SystemAgro: o log de segurança do servidor do celular (logs/seguranca.log), uma linha JSON por evento.

O banco do SystemAgro não vê o PIN do celular (o servidor entra no MySQL com uma conta só), então quem
chuta PIN só aparece neste log. Os campos são os que o SystemAgro grava (lib/logs/registro_seguranca.dart):

  {"quando": "2026-12-19T21:30:01.123Z", "origem": "systemagro-campo", "evento": "login_falhou",
   "motivo": "pin_errado", "usuario_id": 7, "usuario": "Maria", "papel": "trabalhador", "ip": "189.1.2.3"}
  {"quando": "...", "evento": "pin_trocado", "usuario_id": 7, "usuario": "Maria", "papel": "trabalhador",
   "por_id": 1, "por": "joao", "ip": "10.0.0.5"}
  {"quando": "2026-12-20T13:05:00.000Z", "origem": "systemagro-campo", "evento": "senha_confirmada",
   "motivo": "abrir_folha", "usuario_id": 1, "usuario": "Dono Exemplo", "papel": "administrador",
   "ip": "203.0.113.10"}
  {"quando": "2026-12-20T13:07:00.000Z", "origem": "systemagro-campo", "evento": "conta_desativada",
   "usuario_id": 4, "usuario": "Trabalhador Exemplo", "papel": "trabalhador", "por_id": 1,
   "por": "Dono Exemplo", "ip": "203.0.113.10"}
  {"quando": "2026-12-20T13:10:00.000Z", "origem": "systemagro-campo", "evento": "folha_importada",
   "motivo": "linhas:12", "usuario_id": 1, "usuario": "Dono Exemplo", "papel": "administrador",
   "ip": "203.0.113.10"}
  {"quando": "2026-12-20T13:12:00.000Z", "origem": "systemagro-campo", "evento": "sessoes_encerradas",
   "motivo": "celular_perdido", "usuario_id": 4, "usuario": "Trabalhador Exemplo", "papel": "trabalhador",
   "por_id": 1, "por": "Dono Exemplo", "ip": "203.0.113.10"}

  {"quando": "2026-12-21T13:00:00.000Z", "origem": "systemagro-campo", "evento": "login_ok",
   "usuario_id": 1, "usuario": "Dono Exemplo", "papel": "administrador", "ip": "203.0.113.10",
   "aparelho_conhecido": false}
  {"quando": "2026-12-21T13:01:00.000Z", "origem": "systemagro-campo", "evento": "login_falhou",
   "motivo": "formato_invalido", "usuario_id": 4, "usuario": "Trabalhador Exemplo",
   "papel": "trabalhador", "ip": "198.51.100.50"}

Também reconhece `conta_reativada` (mesmos campos de `conta_desativada`).
`aparelho_conhecido` (bool) só entra em `unmapped` quando vier como booleano real (`true` ou `false`),
evitando falso positivo em eventos antigos que não tinham esse campo.
`formato_invalido` marca tentativa com usuário não numérico ou PIN de trabalhador com caracteres além
de dígitos, sem nunca trazer o texto digitado.
`folha_importada` traz apenas a contagem de linhas em `motivo` (`linhas:<N>`): nunca espere, leia ou exija
valores/salários ou nomes da planilha.
`sessoes_encerradas` usa `class_uid: 3001` (`activity_id: 99`), não `3002`, para não contar como login
bem-sucedido na regra 15 (`forca_bruta_com_sucesso`).
O formato antigo `agrogestor-campo` continua aceito como apelido deste mesmo leitor.
Nunca vem PIN, senha nem salário. Evento desconhecido entra só com o bruto.
"""
import ipaddress
import json
from datetime import datetime, timezone

VERSAO = 1
LOGIN = {                                                          # Authentication 3002: status_id
    "login_ok": 1,
    "login_falhou": 2,
    "senha_confirmada": 1,
}
CONTA = {                                                          # Account Change 3001: activity_id
    "conta_criada": 1,
    "conta_reativada": 2,
    "pin_trocado": 3,
    "conta_desativada": 5,
    "usuario_bloqueado": 9,
    "sessoes_encerradas": 99,
}
DADOS = {                                                          # Datastore Activity 6005: activity_id
    "folha_importada": 5,
}
TEXTO_MAX = 120


def _texto(valor) -> str | None:
    if valor is None or isinstance(valor, (dict, list)):
        return None
    return str(valor)[:TEXTO_MAX]


def _ip(valor) -> str | None:
    try:
        return str(ipaddress.ip_address(str(valor)))
    except ValueError:
        return None


def _hora(valor, reserva):
    try:
        quando = datetime.fromisoformat(str(valor).replace("Z", "+00:00"))
    except ValueError:
        return reserva
    return quando.replace(tzinfo=timezone.utc) if quando.tzinfo is None else quando.astimezone(timezone.utc)


def normalizar(evento: dict) -> dict | None:
    try:
        d = json.loads(evento.get("bruto") or "")
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    tipo = d.get("evento")
    unmapped = {"evento": _texto(tipo), "motivo": _texto(d.get("motivo")), "papel": _texto(d.get("papel"))}
    if isinstance(d.get("aparelho_conhecido"), bool):
        unmapped["aparelho_conhecido"] = d["aparelho_conhecido"]
    base = {"time": _hora(d.get("quando"), evento.get("ocorrido_em")),
            "src_endpoint": {"ip": _ip(d.get("ip"))},
            "unmapped": unmapped}
    alvo = {"name": _texto(d.get("usuario")), "uid": _texto(d.get("usuario_id"))}
    if tipo in LOGIN:
        return base | {"class_uid": 3002, "activity_id": 1, "status_id": LOGIN[tipo], "user": alvo}
    if tipo in CONTA:
        corpo = base | {"class_uid": 3001, "activity_id": CONTA[tipo], "status_id": 1, "user": alvo}
        if d.get("por") is not None or d.get("por_id") is not None:
            corpo["actor"] = {"user": {"name": _texto(d.get("por")), "uid": _texto(d.get("por_id"))}}
        return corpo
    if tipo in DADOS:
        return base | {"class_uid": 6005, "activity_id": DADOS[tipo], "status_id": 1, "user": alvo}
    return None
