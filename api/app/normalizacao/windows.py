"""Windows Security: logon bem-sucedido (4624) e com falha (4625) viram Authentication (3002)."""
VERSAO = 1
STATUS = {4624: 1, 4625: 2}  # OCSF status_id: 1 = sucesso, 2 = falha


def normalizar(evento: dict) -> dict | None:
    dados = evento.get("dados") or {}
    rede = evento.get("rede") or {}
    status = STATUS.get(dados.get("evento_id"))
    if status is None:
        return None
    return {"class_uid": 3002, "activity_id": 1, "status_id": status, "time": evento["ocorrido_em"],
            "user": {"name": dados.get("usuario_alvo")},
            "src_endpoint": {"ip": rede.get("ip_origem")},
            "dst_endpoint": {"ip": rede.get("ip_destino")}}
