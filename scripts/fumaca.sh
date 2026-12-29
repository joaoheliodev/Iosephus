#!/usr/bin/env bash
# Teste de fumaça: constrói a imagem, sobe a pilha inteira do docker-compose.yml e confere que o
# ataque simulado de Vale Verde vira incidente. Depois copia os dados e prova que a cópia volta inteira.
# Usado no CI; roda igual na sua máquina.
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
COPIAS=$(mktemp -d)
trap 'compose down -v --remove-orphans >/dev/null 2>&1; rm -rf "$ENV_FUMACA" "$COPIAS"' EXIT

compose up -d --build --wait || falhou "a pilha não ficou saudável"
curl -fsS "http://127.0.0.1:$PORTA/api/saude" || falhou "a API não respondeu"
echo

incidentes() {
  compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot -N iosephus -e "SELECT COUNT(*) FROM incidentes"'
}
# O coletor do simulador ganha uma chave própria, criada pela CLI com a conta de administração.
# A imagem do admin é construída antes: senão o log do build sairia junto com a chave.
compose --profile admin build -q admin || falhou "não construiu a imagem do admin"
CHAVE=$(compose run --rm -T admin coletor-criar 7 fumaca 2>/dev/null | grep -E '^ios_[0-9]+_' | tail -1)
[ -n "$CHAVE" ] || falhou "não criou o coletor"
COLETOR_CHAVE="$CHAVE" "$PYTHON" scripts/simular_ataque.py "http://127.0.0.1:$PORTA" || falhou "o simulador falhou"

for _ in $(seq 1 45); do
  [ "$(incidentes)" = "1" ] && break
  sleep 2
done
[ "$(incidentes)" = "1" ] || falhou "nenhum incidente em 90 s"
echo "fumaça: o ataque simulado virou incidente"

export COMPOSE_ENV_FILES=$ENV_FUMACA   # os dois scripts leem o .env da pasta; aqui, o da fumaça
./scripts/copiar_dados.sh "$COPIAS" || falhou "a cópia dos dados falhou"
./scripts/voltar_dados.sh --ensaio "$COPIAS"/iosephus-*.tar || falhou "a cópia não voltou inteira"
