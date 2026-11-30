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
export MYSQL_URL="mysql+pymysql://app_soc:${MYSQL_APP_PASSWORD}@127.0.0.1:${P_MYSQL}/iosephus?charset=utf8mb4"
export MYSQL_ROOT_URL="mysql+pymysql://root:${MYSQL_ROOT_PASSWORD}@127.0.0.1:${P_MYSQL}/iosephus?charset=utf8mb4"
export MONGO_URL="mongodb://app_soc:${MONGO_APP_PASSWORD}@127.0.0.1:${P_MONGO}/iosephus?authSource=iosephus"
export MONGO_ROOT_URL="mongodb://root:${MONGO_ROOT_PASSWORD}@127.0.0.1:${P_MONGO}/?authSource=admin"

cd "$RAIZ/api"
"$PYTHON" -m pytest -q "$@"
