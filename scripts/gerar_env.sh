#!/usr/bin/env bash
# Gera os segredos do .env (hex aleatório: seguro dentro de URLs de conexão).
#
#   ./scripts/gerar_env.sh > .env && chmod 600 .env    # .env novo, impresso na saída
#   ./scripts/gerar_env.sh --completar .env            # acrescenta só as variáveis que faltam
#
# O --completar é o que a EC2 roda a cada atualização: um segredo novo, de uma versão nova,
# nasce sozinho, e os que já existem nunca mudam.
set -euo pipefail

aleatorio() { openssl rand -hex "$1"; }
chave_fernet() { openssl rand -base64 32 | tr '+/' '-_'; }   # 32 bytes em base64 "urlsafe"
segredos() {
  cat <<FIM
MYSQL_ROOT_PASSWORD $(aleatorio 24)
MYSQL_API_PASSWORD $(aleatorio 24)
MYSQL_MOTOR_PASSWORD $(aleatorio 24)
MYSQL_ADMIN_PASSWORD $(aleatorio 24)
MONGO_ROOT_PASSWORD $(aleatorio 24)
MONGO_API_PASSWORD $(aleatorio 24)
MONGO_MOTOR_PASSWORD $(aleatorio 24)
JWT_SECRET $(aleatorio 32)
MFA_CHAVE $(chave_fernet)
FIM
}

if [ "${1:-}" = "--completar" ]; then
  arquivo=${2:?uso: gerar_env.sh --completar ARQUIVO}
  umask 077
  touch "$arquivo"
  chmod 600 "$arquivo"   # guarda segredos: ninguém além do dono lê, mesmo se o arquivo já existia
  # sem quebra de linha no fim, a primeira variável nova grudaria na última linha
  if [ -s "$arquivo" ] && [ -n "$(tail -c1 "$arquivo")" ]; then echo >> "$arquivo"; fi
  segredos | while read -r nome valor; do
    grep -q "^${nome}=" "$arquivo" || echo "${nome}=${valor}" >> "$arquivo"
  done
else
  segredos | while read -r nome valor; do echo "${nome}=${valor}"; done
fi
