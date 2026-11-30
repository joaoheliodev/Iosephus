"""Login do dashboard e chave dos coletores.

Login em até dois passos:
  1. POST /api/auth/login   e-mail e senha (Argon2id). Sem MFA: abre a sessão. Com MFA: devolve um desafio
  2. POST /api/auth/mfa     desafio + código TOTP de 6 dígitos (app.mfa): abre a sessão

A sessão é revogável: o token (JWT, 30 min, renovado pelo painel) só vale enquanto a linha dele em sessoes
estiver viva e a token_versao do usuário for a mesma. Logout revoga a sessão; trocar a senha soma 1 na
versão e derruba todas as sessões daquele usuário (achado S1).
"""
import hashlib
import ipaddress
import logging
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import text

from . import coletores, mfa
from .coletores import Coletor
from .config import settings
from .db import mysql, utc
from .limites import limitador

log = logging.getLogger("iosephus.auth")
router = APIRouter(prefix="/api/auth", tags=["auth"])
_hasher = PasswordHasher()  # Argon2id
_bearer = HTTPBearer(auto_error=False)
# Hash qualquer, para o tempo de resposta não revelar se o e-mail existe
_HASH_FALSO = _hasher.hash(secrets.token_hex(16))
_trava_vagas = threading.Lock()
_vagas: threading.BoundedSemaphore | None = None

EMISSOR = "iosephus"
PAINEL = "iosephus-painel"       # audiência do token de sessão
SEGUNDO_FATOR = "iosephus-mfa"   # audiência do desafio entre a senha e o código: não abre o painel


@dataclass
class Usuario:
    id: int
    nome: str
    email: str
    organizacao_id: int
    provedor: bool          # usuário do SOC vê todos os clientes; gestor vê só a própria organização
    perfil: str
    permissoes: set[str]
    versao: int             # token_versao: um token de versão antiga não vale mais
    sessao: str             # jti da sessão: logout revoga só esta

    def pode(self, permissao: str) -> bool:
        return permissao in self.permissoes

    def ve_organizacao(self, organizacao_id: int) -> bool:
        return self.provedor or self.organizacao_id == organizacao_id


def gerar_hash(senha: str) -> str:
    return _hasher.hash(senha)


def _agora() -> datetime:
    return datetime.now(timezone.utc)


def _carregar(usuario_id: int, versao: int, jti: str) -> Usuario | None:
    with mysql().connect() as c:
        u = c.execute(text("""
            SELECT u.id, u.nome, u.email, u.organizacao_id, u.perfil_id, u.ativo, u.token_versao,
                   o.tipo AS org_tipo, p.nome AS perfil, s.expira_em, s.revogada_em
              FROM usuarios u
              JOIN organizacoes o ON o.id = u.organizacao_id
              JOIN perfis p       ON p.id = u.perfil_id
              JOIN sessoes s      ON s.jti = :jti AND s.usuario_id = u.id
             WHERE u.id = :id"""), {"id": usuario_id, "jti": jti}).first()
        if (u is None or not u.ativo or u.token_versao != versao or u.revogada_em is not None
                or utc(u.expira_em) <= _agora()):
            return None
        perms = c.execute(text("""
            SELECT pe.codigo FROM perfil_permissao pp
              JOIN permissoes pe ON pe.id = pp.permissao_id
             WHERE pp.perfil_id = :p"""), {"p": u.perfil_id}).scalars().all()
    return Usuario(u.id, u.nome, u.email, u.organizacao_id, u.org_tipo == "PROVEDOR", u.perfil, set(perms),
                   u.token_versao, jti)


def usuario_atual(cred: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> Usuario:
    negado = HTTPException(status.HTTP_401_UNAUTHORIZED, "Sessão inválida ou expirada",
                           headers={"WWW-Authenticate": "Bearer"})
    if cred is None:
        raise negado
    try:
        dados = jwt.decode(cred.credentials, settings().jwt_secret, algorithms=["HS256"], audience=PAINEL,
                           issuer=EMISSOR, options={"require": ["exp", "iat", "sub", "jti", "ver"]})
        usuario = _carregar(int(dados["sub"]), int(dados["ver"]), str(dados["jti"]))
    except (jwt.PyJWTError, KeyError, ValueError, TypeError):
        raise negado
    if usuario is None:
        raise negado
    return usuario


def exigir(permissao: str):
    def dependencia(usuario: Usuario = Depends(usuario_atual)) -> Usuario:
        if not usuario.pode(permissao):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Sem a permissão {permissao}")
        return usuario
    return dependencia


def chave_coletor(x_api_key: str = Header(default="")) -> Coletor:
    """Valida a X-API-Key (uma chave por coletor, ver app.coletores) e devolve o coletor dono dela."""
    coletor = coletores.autenticar(x_api_key)
    if coletor is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Chave de coletor inválida")
    if not limitador.consumir(f"coletor:{coletor.id}", settings().coletor_requisicoes_por_minuto, 60):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Coletor acima do limite de requisições",
                            headers={"Retry-After": "60"})
    return coletor


# ---------------------------------------------------------------- IP do cliente e limites
def _ip_do_cliente(request: Request) -> str:
    """O endereço que o uvicorn entregou. Atrás de proxy, ele só usa o X-Forwarded-For se a conexão vier de
    um endereço listado em FORWARDED_ALLOW_IPS (nunca "*": aí o cabeçalho viraria forjável)."""
    return request.client.host if request.client else "desconhecido"


def _chave_por_ip(ip: str) -> str | None:
    """Limite por IP só para IP público. Um IP privado aqui é o gateway do Docker, o túnel do SSM ou um
    proxy não declarado: todo mundo chega com ele, e 20 erros de qualquer um bloqueariam o login de todos
    (achado S4). Nesses casos vale só o limite por conta. IPv6 é agrupado por /64, que é o bloco de um
    assinante."""
    try:
        endereco = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not endereco.is_global:
        return None
    if endereco.version == 6:
        return f"login:ip:{ipaddress.ip_network(f'{ip}/64', strict=False)}"
    return f"login:ip:{ip}"


def _chave_por_conta(ip: str, email: str) -> str:
    return "login:conta:" + hashlib.sha256(f"{ip}|{email}".encode()).hexdigest()  # sem e-mail em claro


class Login(BaseModel):
    email: str = Field(max_length=254)
    senha: str = Field(max_length=200)


class CodigoMfa(BaseModel):
    desafio: str = Field(max_length=2000)
    codigo: str = Field(min_length=6, max_length=6)


def _vagas_argon2() -> threading.BoundedSemaphore:
    global _vagas
    with _trava_vagas:
        if _vagas is None:
            _vagas = threading.BoundedSemaphore(settings().argon2_simultaneos)
        return _vagas


def _verificar_senha(hash_alvo: str, senha: str) -> bool:
    """Argon2id com teto de verificações simultâneas: 40 logins em paralelo pediriam 2,5 GB de RAM."""
    vagas = _vagas_argon2()
    if not vagas.acquire(timeout=5):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Servidor ocupado, tente de novo",
                            headers={"Retry-After": "5"})
    try:
        return _hasher.verify(hash_alvo, senha)
    except (VerificationError, InvalidHashError):
        return False
    finally:
        vagas.release()


def _muitas_tentativas(janela_s: int) -> HTTPException:
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                         "Muitas tentativas de login. Aguarde alguns minutos.",
                         headers={"Retry-After": str(janela_s)})


# ---------------------------------------------------------------- sessão
def _emitir(usuario_id: int, versao: int, jti: str, fim_da_sessao: datetime) -> dict:
    cfg = settings()
    agora = _agora()
    expira = min(agora + timedelta(minutes=cfg.jwt_minutos), fim_da_sessao)
    token = jwt.encode({"sub": str(usuario_id), "ver": versao, "jti": jti, "iat": agora, "exp": expira,
                        "aud": PAINEL, "iss": EMISSOR}, cfg.jwt_secret, algorithm="HS256")
    return {"token": token, "expira_em": expira}


def _abrir_sessao(usuario_id: int, versao: int, ip: str) -> dict:
    agora = _agora()
    fim = agora + timedelta(hours=settings().sessao_horas)
    jti = secrets.token_hex(16)
    with mysql().begin() as c:
        c.execute(text("""INSERT INTO sessoes (jti, usuario_id, criada_em, expira_em, ip)
                          VALUES (:j, :u, :c, :e, :ip)"""),
                  {"j": jti, "u": usuario_id, "c": agora.replace(tzinfo=None), "e": fim.replace(tzinfo=None),
                   "ip": ip[:45]})
    log.info("sessão aberta: usuário %s, ip %s", usuario_id, ip)
    return _emitir(usuario_id, versao, jti, fim)


@router.post("/login")
def login(dados: Login, request: Request):
    cfg = settings()
    email = dados.email.strip().lower()
    ip = _ip_do_cliente(request)
    conta = _chave_por_conta(ip, email)
    por_ip = _chave_por_ip(ip)
    # A tentativa é reservada antes do Argon2 e devolvida se o login der certo
    if por_ip and not limitador.consumir(por_ip, cfg.login_falhas_por_ip, cfg.login_janela_s):
        raise _muitas_tentativas(cfg.login_janela_s)
    if not limitador.consumir(conta, cfg.login_falhas_por_conta, cfg.login_janela_s):
        if por_ip:
            limitador.devolver(por_ip)
        raise _muitas_tentativas(cfg.login_janela_s)

    with mysql().connect() as c:
        u = c.execute(text("""
            SELECT u.id, u.senha_hash, u.ativo, u.token_versao, u.mfa_habilitado, u.mfa_segredo,
                   p.nome AS perfil
              FROM usuarios u JOIN perfis p ON p.id = u.perfil_id
             WHERE u.email = :e"""), {"e": email}).first()
    # Conta sem senha definida ("!" do seed) também gasta um Argon2: senão responde na hora
    # e o tempo de resposta entrega quais e-mails existem
    tem_hash = u is not None and u.senha_hash.startswith("$argon2")
    try:
        senha_ok = _verificar_senha(u.senha_hash if tem_hash else _HASH_FALSO, dados.senha) and tem_hash
    except HTTPException:  # servidor ocupado: não conta como tentativa errada
        limitador.devolver(conta)
        if por_ip:
            limitador.devolver(por_ip)
        raise
    # Conta de serviço não entra no dashboard
    if not senha_ok or not u.ativo or u.perfil == "SERVICO":
        log.warning("login recusado: ip %s", ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "E-mail ou senha incorretos")
    limitador.esquecer(conta)
    if por_ip:
        limitador.devolver(por_ip)

    if cfg.mfa_obrigatorio or u.mfa_habilitado:
        if u.mfa_segredo is None:  # falha fechada: sem segundo fator cadastrado, não entra
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                "MFA obrigatório e ainda não cadastrado para esta conta. Peça ao administrador: "
                                "docker compose run --rm admin mfa-ativar EMAIL")
        desafio = jwt.encode({"sub": str(u.id), "aud": SEGUNDO_FATOR, "iss": EMISSOR, "jti": secrets.token_hex(8),
                              "exp": _agora() + timedelta(seconds=cfg.mfa_desafio_s)},
                             cfg.jwt_secret, algorithm="HS256")
        return {"mfa_pendente": True, "desafio": desafio}
    return _abrir_sessao(u.id, u.token_versao, ip)


@router.post("/mfa")
def segundo_fator(dados: CodigoMfa, request: Request):
    cfg = settings()
    negado = HTTPException(status.HTTP_401_UNAUTHORIZED, "Código inválido ou expirado")
    try:
        d = jwt.decode(dados.desafio, cfg.jwt_secret, algorithms=["HS256"], audience=SEGUNDO_FATOR,
                       issuer=EMISSOR, options={"require": ["exp", "sub"]})
        usuario_id = int(d["sub"])
    except (jwt.PyJWTError, KeyError, ValueError, TypeError):
        raise negado
    chave = f"mfa:{usuario_id}"
    if not limitador.consumir(chave, cfg.mfa_tentativas, cfg.login_janela_s):
        raise _muitas_tentativas(cfg.login_janela_s)
    with mysql().connect() as c:
        u = c.execute(text("SELECT id, ativo, token_versao, mfa_segredo FROM usuarios WHERE id = :i"),
                      {"i": usuario_id}).first()
    if u is None or not u.ativo or u.mfa_segredo is None:
        raise negado
    try:
        segredo = mfa.decifrar(cfg.mfa_chave, u.mfa_segredo)
    except InvalidToken:  # MFA_CHAVE trocada sem recadastrar: ninguém entra, e o log diz por quê
        log.error("usuário %s: segredo TOTP não decifra com a MFA_CHAVE atual", usuario_id)
        raise negado
    passo = mfa.conferir(segredo, dados.codigo)
    if passo is None:
        raise negado
    with mysql().begin() as c:  # cada código vale uma vez: o passo aceito só pode crescer
        r = c.execute(text("""UPDATE usuarios SET mfa_ultimo_passo = :p
                               WHERE id = :i AND (mfa_ultimo_passo IS NULL OR mfa_ultimo_passo < :p)"""),
                      {"p": passo, "i": usuario_id})
    if r.rowcount != 1:
        raise negado
    limitador.esquecer(chave)
    return _abrir_sessao(usuario_id, u.token_versao, _ip_do_cliente(request))


@router.post("/renovar")
def renovar(usuario: Usuario = Depends(usuario_atual)):
    """Token novo para a mesma sessão, até o teto dela. O painel chama sozinho enquanto está aberto."""
    with mysql().connect() as c:
        fim = c.execute(text("SELECT expira_em FROM sessoes WHERE jti = :j"), {"j": usuario.sessao}).scalar()
    return _emitir(usuario.id, usuario.versao, usuario.sessao, utc(fim))


@router.post("/sair")
def sair(usuario: Usuario = Depends(usuario_atual)):
    with mysql().begin() as c:
        c.execute(text("UPDATE sessoes SET revogada_em = UTC_TIMESTAMP() WHERE jti = :j AND revogada_em IS NULL"),
                  {"j": usuario.sessao})
    return {"ok": True}


@router.get("/eu")
def eu(usuario: Usuario = Depends(usuario_atual)):
    return {"id": usuario.id, "nome": usuario.nome, "perfil": usuario.perfil,
            "provedor": usuario.provedor, "permissoes": sorted(usuario.permissoes)}
