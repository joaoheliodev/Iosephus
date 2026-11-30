"""Comandos de administração. Cada um roda no container com a conta certa para ele:

  docker compose run --rm admin definir-senha analista2@iosephus.local
  docker compose run --rm admin coletor-criar 7 agente-srv-arquivos [dias]   # imprime a chave uma vez
  docker compose run --rm admin coletor-revogar 3
  docker compose run --rm admin coletor-listar [organizacao_id]
  docker compose exec motor python -m app.cli correlacionar                  # roda um ciclo do motor agora
  docker compose exec motor python -m app.cli reconciliar
"""
import getpass
import sys

from sqlalchemy import text

from . import coletores
from .auth import gerar_hash
from .db import mysql, verificar_schema


def definir_senha(email: str) -> None:
    verificar_schema(mongo_tambem=False)
    senha = getpass.getpass("Nova senha: ")
    if len(senha) < 12:
        sys.exit("Use pelo menos 12 caracteres.")
    if senha != getpass.getpass("Repita: "):
        sys.exit("As senhas não conferem.")
    with mysql().begin() as c:
        r = c.execute(text("UPDATE usuarios SET senha_hash = :h WHERE email = :e"),
                      {"h": gerar_hash(senha), "e": email.strip().lower()})
    if r.rowcount == 0:
        sys.exit(f"Usuário {email} não encontrado.")
    print(f"Senha de {email} definida.")


def coletor_criar(organizacao_id: str, nome: str, dias: str | None = None) -> None:
    verificar_schema(mongo_tambem=False)
    chave = coletores.criar(int(organizacao_id), nome, int(dias) if dias else None)
    print(chave)  # sozinha na saída padrão: dá para capturar com $(...)
    print("Guarde a chave agora: o banco guarda só o hash dela, e ela não aparece de novo.", file=sys.stderr)


def coletor_revogar(coletor_id: str) -> None:
    verificar_schema(mongo_tambem=False)
    if not coletores.revogar(int(coletor_id)):
        sys.exit(f"Coletor {coletor_id} não encontrado ou já revogado.")
    print(f"Coletor {coletor_id} revogado: a API recusa a chave dele em até {coletores.CACHE_S} s.")


def coletor_listar(organizacao_id: str | None = None) -> None:
    verificar_schema(mongo_tambem=False)
    for c in coletores.listar(int(organizacao_id) if organizacao_id else None):
        situacao = "revogado" if c.revogado_em else (f"vence {c.expira_em:%Y-%m-%d}" if c.expira_em else "ativo")
        uso = f"último uso {c.ultimo_uso_em:%Y-%m-%d %H:%M}" if c.ultimo_uso_em else "nunca usado"
        print(f"{c.id:>5}  {c.cliente}  ·  {c.nome}  ·  {situacao}  ·  {uso}")


COMANDOS = {"definir-senha": (definir_senha, 1, 1), "coletor-criar": (coletor_criar, 2, 3),
            "coletor-revogar": (coletor_revogar, 1, 1), "coletor-listar": (coletor_listar, 0, 1)}


def main(argv: list[str]) -> None:
    if argv[:1] == ["correlacionar"]:
        from .motor import correlacionar
        verificar_schema()
        print(f"alertas novos: {len(correlacionar())}")
    elif argv[:1] == ["reconciliar"]:
        from .motor import reconciliar
        verificar_schema()
        print(reconciliar())
    elif argv and argv[0] in COMANDOS and COMANDOS[argv[0]][1] <= len(argv) - 1 <= COMANDOS[argv[0]][2]:
        COMANDOS[argv[0]][0](*argv[1:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
