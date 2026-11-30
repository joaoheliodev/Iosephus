#!/usr/bin/env bash
# Teste de fumaça: constrói a imagem, sobe a pilha inteira do docker-compose.yml e confere que o
# ataque simulado de Vale Verde vira incidente. Usado no CI; roda igual na sua máquina.
#
#   ./scripts/fumaca.sh
set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_PROJECT_NAME=iosephus-fumaca
ENV_FUMACA=.env.fumaca
PYTHON=${PYTHON:-python3}
PORTA=${FUMACA_PORTA:-18000}

(umask 077 && ./scripts/gerar_env.sh > "$ENV_FUMACA" && echo "API_PORT=$PORTA" >> "$ENV_FUMACA")
compose() { docker compose --env-file "$ENV_FUMACA" "$@"; }
falhou() { echo "fumaça: $1" >&2; compose logs --tail 50 >&2 || true; exit 1; }
trap 'compose down -v --remove-orphans >/dev/null 2>&1; rm -f "$ENV_FUMACA"' EXIT

compose up -d --build --wait || falhou "a pilha não ficou saudável"
curl -fsS "http://127.0.0.1:$PORTA/api/saude" || falhou "a API não respondeu"
echo

incidentes() {
  compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot -N iosephus -e "SELECT COUNT(*) FROM incidentes"'
}
INGEST_API_KEY=$(grep '^INGEST_API_KEY=' "$ENV_FUMACA" | cut -d= -f2) \
  "$PYTHON" scripts/simular_ataque.py "http://127.0.0.1:$PORTA" || falhou "o simulador falhou"

for _ in $(seq 1 45); do
  [ "$(incidentes)" = "1" ] && { echo "fumaça: o ataque simulado virou incidente"; exit 0; }
  sleep 2
done
falhou "nenhum incidente em 90 s"
