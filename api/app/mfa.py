"""Segundo fator: TOTP (RFC 6238), o código de 6 dígitos dos aplicativos autenticadores.

O servidor e o aplicativo guardam o mesmo segredo e, com o relógio, calculam o mesmo código a cada 30 s.
- O segredo fica cifrado no banco (Fernet, com a chave MFA_CHAVE fora do banco): quem lê a tabela usuarios
  não consegue clonar o autenticador de ninguém.
- Cada código vale uma vez só: o banco guarda o passo do último código aceito (mfa_ultimo_passo), e um
  código interceptado não serve para entrar de novo.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

from cryptography.fernet import Fernet

PASSO_S = 30
DIGITOS = 6
relogio = time.time  # os testes trocam por um relógio controlado


def novo_segredo() -> bytes:
    return secrets.token_bytes(20)  # 160 bits, o tamanho que a RFC 4226 recomenda para HMAC-SHA1


def base32(segredo: bytes) -> str:
    """O segredo como os aplicativos autenticadores esperam (digitação manual)."""
    return base64.b32encode(segredo).decode().rstrip("=")


def uri(email: str, segredo: bytes) -> str:
    """otpauth://: vira QR code em qualquer gerador, e o aplicativo cadastra lendo."""
    return (f"otpauth://totp/Iosephus:{quote(email)}?secret={base32(segredo)}&issuer=Iosephus"
            f"&algorithm=SHA1&digits={DIGITOS}&period={PASSO_S}")


def codigo(segredo: bytes, passo: int) -> str:
    """HOTP (RFC 4226) do passo: HMAC-SHA1, truncamento dinâmico, 6 dígitos."""
    h = hmac.new(segredo, struct.pack(">Q", passo), hashlib.sha1).digest()
    deslocamento = h[-1] & 0x0F
    numero = (struct.unpack(">I", h[deslocamento:deslocamento + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITOS
    return f"{numero:0{DIGITOS}d}"


def passo_atual() -> int:
    return int(relogio() // PASSO_S)


def conferir(segredo: bytes, recebido: str, tolerancia: int = 1) -> int | None:
    """Passo a que o código pertence, se ele valer agora. Um passo de folga para cada lado: relógios
    de celular e servidor nunca estão exatamente iguais."""
    if not (len(recebido) == DIGITOS and recebido.isdigit()):
        return None
    atual = passo_atual()
    achado = None
    for passo in range(atual - tolerancia, atual + tolerancia + 1):  # compara todos: tempo constante
        if hmac.compare_digest(codigo(segredo, passo), recebido):
            achado = passo
    return achado


def cifrar(chave: str, segredo: bytes) -> bytes:
    return Fernet(chave.encode()).encrypt(segredo)


def decifrar(chave: str, cifrado: bytes) -> bytes:
    return Fernet(chave.encode()).decrypt(bytes(cifrado))
