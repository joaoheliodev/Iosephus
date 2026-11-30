from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_SEGREDO = 32  # gerar_env.sh e a EC2 geram 64 caracteres hex


class Settings(BaseSettings):
    """Configuração lida de variáveis de ambiente (ou de um arquivo .env)."""

    # hide_input_in_errors: um erro de validação não pode imprimir segredo no log
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    mysql_url: str
    mongo_url: str = ""          # a CLI de administração não usa o MongoDB
    mongo_db: str = "iosephus"

    # Segredo da API. O motor e a CLI não o recebem, então aqui pode vir vazio; a API não sobe sem ele
    # (exigir_segredos_da_api): JWT_SECRET vazio deixaria qualquer um forjar o token de login.
    # Os coletores não usam segredo de ambiente: cada um tem a sua chave, na tabela coletores.
    jwt_secret: str = ""         # assina o token de login do dashboard
    jwt_horas: int = Field(default=8, ge=1, le=24)

    servico_usuario_id: int = 2  # usuário SERVICO que assina promoções e evidências
    correlacao_intervalo_s: int = 30
    reconciliacao_intervalo_s: int = 300

    # Ingestão: data do evento aceita entre (agora - retenção) e (agora + tolerância)
    relogio_tolerancia_s: int = Field(default=300, ge=0)
    retencao_dias: int = Field(default=180, ge=1)

    # Login: força bruta e exaustão de memória (cada Argon2 usa ~64 MB de RAM)
    login_janela_s: int = 900
    login_falhas_por_conta: int = 5    # mesmo IP + mesmo e-mail
    login_falhas_por_ip: int = 20      # mesmo IP, qualquer e-mail
    argon2_simultaneos: int = Field(default=4, ge=1)

    # Tamanho máximo do corpo das requisições
    max_corpo_bytes: int = 64 * 1024
    max_corpo_ingestao_bytes: int = 10 * 1024 * 1024

    @field_validator("jwt_secret")
    @classmethod
    def _tamanho_minimo(cls, v: str) -> str:
        if v and len(v) < MIN_SEGREDO:
            raise ValueError(f"segredo com menos de {MIN_SEGREDO} caracteres")
        return v

    def exigir_segredos_da_api(self) -> None:
        """Falha fechada: a API recusa subir sem o segredo que protege o login."""
        if not self.jwt_secret:
            raise RuntimeError("a API não sobe sem JWT_SECRET")


@lru_cache
def settings() -> Settings:
    return Settings()
