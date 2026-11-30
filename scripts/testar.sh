#!/usr/bin/env bash
# Roda a suíte contra MySQL e MongoDB reais, com as mesmas imagens e scripts de inicialização do
# docker-compose.yml (schema, GRANTs, roles, $jsonSchema e TTL de verdade).
#
#   ./scripts/testar.sh                 # sobe os bancos, testa e apaga tudo no fim
#   ./scripts/testar.sh -k custodia     # argumentos vão para o pytest
#   MANTER_BANCOS=1 ./scripts/testar.sh # deixa os bancos de pé (o próximo uso reaproveita)
#
# Precisa de Docker com o plugin Compose e das dependências de api/requirements-dev.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
RAIZ=$(pwd)   # caminhos absolutos: a limpeza do fim roda de qualquer diretório

export COMPOSE_PROJECT_NAME=iosephus-teste   # separado da pilha de desenvolvimento
ENV_TESTE="$RAIZ/.env.teste"
PYTHON=${PYTHON:-python3}
P_MYSQL=${TESTE_MYSQL_PORTA:-13306}
P_MONGO=${TESTE_MONGO_PORTA:-27117}

if [ ! -f "$ENV_TESTE" ]; then
  (umask 077 && ./scripts/gerar_env.sh > "$ENV_TESTE")
fi
compose() {
  docker compose --project-directory "$RAIZ" --env-file "$ENV_TESTE" \
    -f "$RAIZ/docker-compose.yml" -f "$RAIZ/docker-compose.ci.yml" "$@"
}
if [ "${MANTER_BANCOS:-}" != 1 ]; then
  trap 'compose down -v --remove-orphans >/dev/null 2>&1; rm -f "$ENV_TESTE"' EXIT
fi

compose up -d --wait mysql mongo

set -a
# shellcheck disable=SC1090
. "$ENV_TESTE"
set +a
export IOSEPHUS_TESTE_BANCOS=1
# Uma URL por conta: o código da API roda com a conta da API, o do motor com a do motor (conftest.py)
mysql_url() { echo "mysql+pymysql://$1:$2@127.0.0.1:${P_MYSQL}/iosephus?charset=utf8mb4"; }
mongo_url() { echo "mongodb://$1:$2@127.0.0.1:${P_MONGO}/iosephus?authSource=iosephus"; }
export MYSQL_URL; MYSQL_URL=$(mysql_url ios_api "$MYSQL_API_PASSWORD")
export MYSQL_MOTOR_URL; MYSQL_MOTOR_URL=$(mysql_url ios_motor "$MYSQL_MOTOR_PASSWORD")
export MYSQL_ADMIN_URL; MYSQL_ADMIN_URL=$(mysql_url ios_admin "$MYSQL_ADMIN_PASSWORD")
export MYSQL_ROOT_URL; MYSQL_ROOT_URL=$(mysql_url root "$MYSQL_ROOT_PASSWORD")
export MONGO_URL; MONGO_URL=$(mongo_url ios_api "$MONGO_API_PASSWORD")
export MONGO_MOTOR_URL; MONGO_MOTOR_URL=$(mongo_url ios_motor "$MONGO_MOTOR_PASSWORD")
export MONGO_ROOT_URL="mongodb://root:${MONGO_ROOT_PASSWORD}@127.0.0.1:${P_MONGO}/?authSource=admin"

cd "$RAIZ/api"
"$PYTHON" -m pytest -q "$@"
