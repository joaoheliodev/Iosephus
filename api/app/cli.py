"""Comandos de administração. Cada um roda no container com a conta certa para ele:

  docker compose run --rm admin definir-senha analista2@iosephus.local      # também encerra as sessões
  docker compose run --rm admin mfa-ativar analista2@iosephus.local         # mostra o segredo uma vez
  docker compose run --rm admin mfa-desativar analista2@iosephus.local
  docker compose run --rm admin sessoes-encerrar analista2@iosephus.local
  docker compose run --rm admin coletor-criar 7 agente-srv-arquivos [dias]   # imprime a chave uma vez
  docker compose run --rm admin coletor-revogar 3
  docker compose run --rm admin coletor-listar [organizacao_id]
  docker compose exec motor python -m app.cli correlacionar                  # roda um ciclo do motor agora
  docker compose exec motor python -m app.cli reconciliar
  docker compose exec api python -m app.cli conferir                         # refaz a conta de todas as provas
"""
import getpass
import sys

from cryptography.fernet import InvalidToken
from sqlalchemy import text

from . import coletores, mfa
from .auth import gerar_hash
from .config import settings
from .db import mysql, verificar_schema


def definir_senha(email: str) -> None:
    verificar_schema(mongo_tambem=False)
    senha = getpass.getpass("Nova senha: ")
    if len(senha) < 12:
        sys.exit("Use pelo menos 12 caracteres.")
    if senha != getpass.getpass("Repita: "):
        sys.exit("As senhas não conferem.")
    with mysql().begin() as c:  # token_versao + 1: os tokens emitidos com a senha antiga deixam de valer
        r = c.execute(text("UPDATE usuarios SET senha_hash = :h, token_versao = token_versao + 1 "
                           "WHERE email = :e"), {"h": gerar_hash(senha), "e": email.strip().lower()})
    if r.rowcount == 0:
        sys.exit(f"Usuário {email} não encontrado.")
    print(f"Senha de {email} definida. As sessões abertas foram encerradas.")


def mfa_ativar(email: str) -> str:
    """Cadastra o segundo fator e devolve o segredo em base32 (o mesmo que o QR code leva)."""
    verificar_schema(mongo_tambem=False)
    chave = settings().mfa_chave or sys.exit("MFA_CHAVE não definida para a CLI.")
    segredo = mfa.novo_segredo()
    with mysql().begin() as c:
        r = c.execute(text("""UPDATE usuarios
                                 SET mfa_segredo = :s, mfa_habilitado = TRUE, mfa_ultimo_passo = NULL,
                                     token_versao = token_versao + 1
                               WHERE email = :e"""),
                      {"s": mfa.cifrar(chave, segredo), "e": email.strip().lower()})
    if r.rowcount == 0:
        sys.exit(f"Usuário {email} não encontrado.")
    print(mfa.uri(email, segredo))
    print(f"Segredo para digitar no aplicativo: {mfa.base32(segredo)}", file=sys.stderr)
    print("A linha otpauth:// vira QR code em qualquer gerador. O segredo não aparece de novo: o banco guarda "
          "só a versão cifrada.", file=sys.stderr)
    return mfa.base32(segredo)


def mfa_desativar(email: str) -> None:
    verificar_schema(mongo_tambem=False)
    with mysql().begin() as c:
        r = c.execute(text("""UPDATE usuarios SET mfa_segredo = NULL, mfa_habilitado = FALSE,
                                     mfa_ultimo_passo = NULL, token_versao = token_versao + 1
                               WHERE email = :e"""), {"e": email.strip().lower()})
    if r.rowcount == 0:
        sys.exit(f"Usuário {email} não encontrado.")
    print(f"MFA de {email} removido. Com MFA_OBRIGATORIO, a conta só entra depois de cadastrar de novo.")


def sessoes_encerrar(email: str) -> None:
    verificar_schema(mongo_tambem=False)
    with mysql().begin() as c:
        r = c.execute(text("UPDATE usuarios SET token_versao = token_versao + 1 WHERE email = :e"),
                      {"e": email.strip().lower()})
    if r.rowcount == 0:
        sys.exit(f"Usuário {email} não encontrado.")
    print(f"Todas as sessões de {email} foram encerradas.")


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


def conferir() -> None:
    """Todas as provas, de uma vez: o voltar_dados.sh roda isto depois de devolver uma cópia."""
    from .incidentes import conferir_custodia

    verificar_schema()
    r = conferir_custodia()
    print(f"{r['incidentes']} incidentes, {r['historicos']} linhas de histórico e {r['evidencias']} evidências "
          "conferidos")
    with mysql().connect() as c:
        segredos = c.execute(text("SELECT email, mfa_segredo FROM usuarios WHERE mfa_segredo IS NOT NULL")).all()
    for u in segredos:
        try:
            mfa.decifrar(settings().mfa_chave, u.mfa_segredo)
        except InvalidToken:   # .env de outra instalação: a prova está boa, mas a pessoa não entra
            print(f"{u.email}: a MFA_CHAVE deste .env não abre o segundo fator desta conta. Cadastre de novo com "
                  "mfa-ativar.", file=sys.stderr)
    problemas = [f"{nome} nos incidentes {', '.join(map(str, ids))}"
                 for nome, ids in (("histórico alterado", r["historico_quebrado"]),
                                   ("evidência alterada ou ausente", r["evidencia_com_problema"])) if ids]
    if problemas:
        sys.exit("; ".join(problemas))
    print("cadeia de provas íntegra")


COMANDOS = {"definir-senha": (definir_senha, 1, 1), "mfa-ativar": (mfa_ativar, 1, 1),
            "mfa-desativar": (mfa_desativar, 1, 1), "sessoes-encerrar": (sessoes_encerrar, 1, 1),
            "coletor-criar": (coletor_criar, 2, 3),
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
    elif argv == ["conferir"]:
        conferir()
    elif argv and argv[0] in COMANDOS and COMANDOS[argv[0]][1] <= len(argv) - 1 <= COMANDOS[argv[0]][2]:
        COMANDOS[argv[0]][0](*argv[1:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
