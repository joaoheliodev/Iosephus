#!/usr/bin/env bash
# Guarda os dados do painel num arquivo só, com o painel ligado: MySQL (incidentes, histórico, contas),
# MongoDB (eventos, alertas, evidências) e o ponto onde o coletor do CloudWatch parou de ler.
#
#   ./scripts/copiar_dados.sh                     # em ~/iosephus-copias
#   ./scripts/copiar_dados.sh /run/media/eu/PEN   # noutra pasta, que já precisa existir
#   GUARDAR=30 ./scripts/copiar_dados.sh          # quantas cópias ficam na pasta (padrão: 14)
#
# O motor fica pausado enquanto os bancos são lidos (segundos). Ele grava nos dois, e sem a pausa a cópia
# poderia levar um alerta já promovido sem o incidente dele. A API continua recebendo eventos.
#
# O arquivo NÃO leva o .env: guarde o seu à parte. Para devolver ou testar uma cópia: voltar_dados.sh.
set -euo pipefail
umask 077   # a cópia tem IPs, e-mails e os hashes das senhas: só o dono lê

falhou() { echo "copiar_dados: $1" >&2; exit 1; }
PASTA=${1:-}
if [ -z "$PASTA" ]; then
  PASTA="$HOME/iosephus-copias"
  mkdir -p "$PASTA"
fi
# Uma pasta escolhida não é criada: com o pendrive desmontado, a cópia iria para o próprio disco
[ -d "$PASTA" ] || falhou "a pasta $PASTA não existe (o pendrive está montado?)"
PASTA=$(cd "$PASTA" && pwd)
NOME=${COPIA_NOME:-iosephus}   # o voltar_dados.sh usa outro nome, que a limpeza do fim nunca apaga
GUARDAR=${GUARDAR:-14}
[[ $GUARDAR =~ ^[1-9][0-9]*$ ]] || falhou "GUARDAR precisa ser um número de 1 para cima"

cd "$(dirname "$0")/.."   # o docker compose lê daqui o .env e o docker-compose.override.yml
exec 9<docker-compose.yml
flock -n 9 || falhou "já existe uma cópia ou uma volta em andamento"

servicos() { docker compose --profile coletor ps --services --status "$1"; }
rodando=$(servicos running)
for banco in mysql mongo; do
  grep -qx "$banco" <<<"$rodando" || falhou "o $banco deste painel não está rodando (docker compose up -d)"
done

TMP=$(mktemp -d "$PASTA/.iosephus-copiando.XXXXXX")
PAUSADO=
limpar() {
  if [ -n "$PAUSADO" ]; then
    docker compose unpause motor >/dev/null 2>&1 ||
      echo "copiar_dados: o motor ficou PAUSADO. Rode: docker compose unpause motor" >&2
  fi
  rm -rf "$TMP"
}
trap limpar EXIT
trap 'exit 130' INT TERM

if grep -qx motor <<<"$rodando"; then
  PAUSADO=1   # antes de pausar: um Ctrl+C no meio também desfaz
  docker compose pause motor >/dev/null 2>&1 || { PAUSADO=; falhou "não consegui pausar o motor"; }
elif grep -qx motor <<<"$(servicos paused)"; then
  PAUSADO=1   # sobrou de uma cópia interrompida à força: volta a rodar no fim desta
fi

# O ponto do coletor vai primeiro: se chegar evento durante a cópia, ele relê, e a API descarta o repetido
projeto=$(docker compose config --format json | sed -n 's/^  "name": "\(.*\)",$/\1/p')
if docker volume inspect "${projeto}_coletor-estado" >/dev/null 2>&1; then
  docker compose --profile coletor run --rm --no-deps -T coletor-cloudwatch \
    sh -c 'cat /estado/cloudwatch.json 2>/dev/null || true' </dev/null 2>/dev/null >"$TMP/coletor.json" || true
fi
partes=(mysql.sql.gz mongo.archive.gz)
if [ -s "$TMP/coletor.json" ]; then partes+=(coletor.json); else rm -f "$TMP/coletor.json"; fi

# As senhas de root já estão dentro dos containers: nada passa pela linha de comando, que o ps mostra.
# Uma linha por INSERT (--skip-extended-insert): dá para contar o que foi mesmo para o arquivo.
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump -uroot --single-transaction \
    --skip-extended-insert --hex-blob --routines --events --no-tablespaces --set-gtid-purged=OFF iosephus' \
  </dev/null | gzip >"$TMP/mysql.sql.gz" || falhou "o mysqldump falhou"
[[ $(gzip -dc "$TMP/mysql.sql.gz" | tail -n 1) == "-- Dump completed"* ]] || falhou "a cópia do MySQL saiu cortada"

# limites fica de fora: são contadores de tentativas de login, que vencem em minutos
docker compose exec -T mongo bash -c 'exec mongodump --username=root --authenticationDatabase=admin \
    --config=<(printf "password: \"%s\"\n" "$MONGO_INITDB_ROOT_PASSWORD") \
    --db=iosephus --excludeCollection=limites --gzip --archive' \
  </dev/null >"$TMP/mongo.archive.gz" 2>"$TMP/mongodump.log" ||
  { cat "$TMP/mongodump.log" >&2; falhou "o mongodump falhou"; }

if [ -n "$PAUSADO" ]; then   # os bancos já foram lidos: o motor volta antes de compactar e conferir
  docker compose unpause motor >/dev/null 2>&1 && PAUSADO=
fi

{
  echo "formato 1"
  echo "criada_em $(date -u +%FT%TZ)"
  gzip -dc "$TMP/mysql.sql.gz" | sed -n 's/^INSERT INTO `schema_versao` VALUES (\([0-9]*\),.*/schema \1/p' | tail -n 1
  gzip -dc "$TMP/mysql.sql.gz" | awk -F'`' '
    /^CREATE TABLE `/ { linhas[$2] += 0 }
    /^INSERT INTO `/  { linhas[$2]++ }
    END { for (t in linhas) print "mysql", t, linhas[t] }' | sort
  sed -n 's/.*done dumping `*iosephus\.\([^` ]*\)`* (\([0-9]*\) document.*/mongo \1 \2/p' "$TMP/mongodump.log" | sort
  (cd "$TMP" && sha256sum -- "${partes[@]}") | sed 's/^/sha256 /'
} >"$TMP/manifesto.txt"
conta() { awk -v b="$1" -v n="$2" '$1 == b && $2 == n { print $3 }' "$TMP/manifesto.txt"; }
for item in "mysql incidentes" "mongo eventos" "mongo evidencias"; do
  # shellcheck disable=SC2086
  [ -n "$(conta $item)" ] || falhou "a cópia saiu sem $item"
done
grep -q '^schema [0-9]' "$TMP/manifesto.txt" || falhou "a cópia saiu sem a versão do schema"

destino="$PASTA/$NOME-$(date +%F_%H%M%S).tar"
tar -C "$TMP" -cf "$TMP/copia.tar" manifesto.txt "${partes[@]}"
sync "$TMP/copia.tar"
mv "$TMP/copia.tar" "$destino"   # só aparece com o nome final depois de pronta
echo "cópia pronta: $destino"
echo "  $(conta mysql incidentes) incidentes, $(conta mongo eventos) eventos, $(conta mongo evidencias) evidências," \
     "$(du -h "$destino" | cut -f1)"

if [ "$NOME" = iosephus ]; then   # só agora, com a nova no lugar, saem as mais velhas
  find "$PASTA" -maxdepth 1 -type f -name 'iosephus-20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]_[0-9][0-9][0-9][0-9][0-9][0-9].tar' |
    sort -r | tail -n +$((GUARDAR + 1)) | while IFS= read -r velha; do
      rm -f -- "$velha"
      echo "  apagada a mais velha: $(basename "$velha")"
    done
fi
