#!/usr/bin/env bash
# Devolve uma cópia feita pelo copiar_dados.sh, ou só prova que ela presta.
#
#   ./scripts/voltar_dados.sh --ensaio ARQUIVO   # num projeto Docker à parte, apagado no fim. Não toca no painel
#   ./scripts/voltar_dados.sh ARQUIVO            # TROCA os dados do painel pelos da cópia (pergunta antes)
#   ./scripts/voltar_dados.sh --sim ARQUIVO      # o mesmo, sem perguntar
#
# Nos dois casos confere três coisas: o arquivo está inteiro, voltou o mesmo número de linhas e documentos,
# e a cadeia de provas fecha (o hash do histórico e o de cada evidência, recalculados).
#
# Na volta de verdade, os dados que estavam no painel são guardados antes, na pasta da cópia, com o nome
# iosephus-antes-de-voltar-DATA.tar. Se os bancos estiverem estragados demais para isso: --sem-guardar.
set -euo pipefail
umask 077

falhou() { echo "voltar_dados: $1" >&2; exit 1; }
ENSAIO='' SIM='' SEM_GUARDAR='' ARQUIVO=''
for a in "$@"; do
  case "$a" in
    --ensaio) ENSAIO=1 ;;
    --sim) SIM=1 ;;
    --sem-guardar) SEM_GUARDAR=1 ;;
    -*) falhou "opção desconhecida: $a" ;;
    *) [ -z "$ARQUIVO" ] || falhou "passe um arquivo só"; ARQUIVO=$a ;;
  esac
done
[ -n "$ARQUIVO" ] || falhou "uso: voltar_dados.sh [--ensaio] ARQUIVO"
[ -f "$ARQUIVO" ] || falhou "não achei o arquivo $ARQUIVO"
ARQUIVO=$(cd "$(dirname "$ARQUIVO")" && pwd)/$(basename "$ARQUIVO")

cd "$(dirname "$0")/.."
TMP=$(mktemp -d)
PARADOS='' MEXEU='' GUARDADA=''
limpar() {
  codigo=$?
  if [ -n "$ENSAIO" ]; then
    [ -z "$MEXEU" ] || dc down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
  elif [ "$codigo" != 0 ] && [ -n "$MEXEU" ]; then
    mongo_js 'db.adminCommand({ setParameter: 1, ttlMonitorEnabled: true })' >/dev/null 2>&1 || true
    echo "voltar_dados: a volta NÃO terminou, e o painel ficou parado de propósito. Rode de novo com esta" \
         "cópia${GUARDADA:+ ou com a de antes: $GUARDADA}" >&2
  elif [ -n "$PARADOS" ]; then
    # shellcheck disable=SC2086
    dc start $PARADOS >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap limpar EXIT
trap 'exit 130' INT TERM

# 1. O arquivo está inteiro, e é de um banco que este código entende?
tar -tf "$ARQUIVO" >"$TMP/lista" 2>/dev/null || falhou "$ARQUIVO não é uma cópia do Iosephus, ou está cortado"
mapfile -t partes < <(grep -xE 'manifesto\.txt|mysql\.sql\.gz|mongo\.archive\.gz|coletor\.json' "$TMP/lista")
[ "${#partes[@]}" -ge 3 ] || falhou "$ARQUIVO não é uma cópia do Iosephus"
tar -xf "$ARQUIVO" -C "$TMP" "${partes[@]}"
grep -qsx 'formato 1' "$TMP/manifesto.txt" || falhou "$ARQUIVO não é uma cópia do Iosephus"
sed -n 's/^sha256 //p' "$TMP/manifesto.txt" >"$TMP/somas"
[ "$(grep -cE '  (mysql\.sql|mongo\.archive)\.gz$' "$TMP/somas")" = 2 ] || falhou "o manifesto da cópia está incompleto"
(cd "$TMP" && sha256sum --quiet -c somas) >&2 || falhou "o arquivo está estragado: não bate com o que foi gravado"
do_manifesto() { awk -v c="$1" -v n="${2:-}" '$1 == c && (n == "" || $2 == n) { print $NF }' "$TMP/manifesto.txt"; }
schema=$(do_manifesto schema)
esperado=$(sed -n 's/^SCHEMA_VERSAO = \([0-9]*\).*/\1/p' api/app/db.py)
[ "$schema" = "$esperado" ] ||
  falhou "a cópia é do schema $schema e este código usa o $esperado: volte com a versão do código da época"
resumo_copia="$(do_manifesto mysql incidentes) incidentes e $(do_manifesto mongo eventos) eventos, de $(do_manifesto criada_em)"
echo "cópia inteira: $resumo_copia"

if [ -n "$ENSAIO" ]; then
  # Só o docker-compose.yml, sem o override da pasta: os volumes ficam sempre com o nome deste projeto
  dc() { docker compose -p iosephus-ensaio -f docker-compose.yml "$@"; }
else
  dc() { docker compose --profile coletor "$@"; }
fi
sql() { dc exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot --default-character-set=utf8mb4 -N iosephus'; }
MONGO_ROOT='var raiz = new Mongo("mongodb://root:" + encodeURIComponent(process.env.MONGO_INITDB_ROOT_PASSWORD)
                                + "@127.0.0.1/?authSource=admin"); db = raiz.getDB("iosephus"); '
mongo_js() {   # a senha é lida do ambiente, dentro do container
  dc exec -T mongo mongosh --quiet --nodb --eval "$MONGO_ROOT$1" </dev/null 2>"$TMP/mongosh.log" ||
    { tail -n 5 "$TMP/mongosh.log" | cut -c1-300 >&2; return 1; }
}

# 2. Os bancos que vão receber
if [ -n "$ENSAIO" ]; then
  echo "ensaio no projeto iosephus-ensaio: o painel não é tocado"
  MEXEU=1
  dc down -v --remove-orphans >/dev/null 2>&1 || true
fi
dc up -d --wait mysql mongo >"$TMP/subida.log" 2>&1 || { cat "$TMP/subida.log" >&2; falhou "os bancos não subiram"; }

# A conferência do fim usa o código desta pasta. Sem imagem (sem internet, por exemplo) a volta segue sem ela
IMAGEM=1
dc build -q api >"$TMP/imagem.log" 2>&1 || IMAGEM=

if [ -z "$ENSAIO" ]; then
  agora_sql=$(sql <<<'SELECT COUNT(*) FROM incidentes' || echo '?')
  agora_mongo=$(mongo_js 'print(db.eventos.countDocuments({}))' || echo '?')
  echo "no painel agora: $agora_sql incidentes e $agora_mongo eventos. Eles serão TROCADOS pelos da cópia."
  if [ -z "$SIM" ]; then
    read -r -p "Escreva VOLTAR para continuar: " resposta || true
    [ "${resposta:-}" = VOLTAR ] || { echo "nada foi mudado"; exit 0; }
  fi
  if [ -z "$SEM_GUARDAR" ]; then
    COPIA_NOME=iosephus-antes-de-voltar ./scripts/copiar_dados.sh "$(dirname "$ARQUIVO")" | tee "$TMP/guardada" ||
      falhou "não consegui guardar os dados de agora, então nada foi mudado (--sem-guardar pula este passo)"
    GUARDADA=$(sed -n 's/^cópia pronta: //p' "$TMP/guardada")
  fi
  exec 9<docker-compose.yml
  flock -n 9 || falhou "já existe uma cópia ou uma volta em andamento"
  PARADOS=$(dc ps --services --status running | grep -vxE 'mysql|mongo' | tr '\n' ' ') || true
  # shellcheck disable=SC2086
  [ -z "$PARADOS" ] || dc stop $PARADOS >/dev/null 2>&1
  MEXEU=1
fi

# 3. Devolve. As contas dos bancos (ios_api, ios_motor...) não vêm na cópia: valem as do .env desta pasta.
#    O TTL fica desligado até a contagem, senão ele já apagaria os eventos vencidos e a conta não bateria.
mongo_js 'db.adminCommand({ setParameter: 1, ttlMonitorEnabled: false })' >/dev/null
gzip -dc "$TMP/mysql.sql.gz" | sql || falhou "o MySQL recusou a cópia"
dc exec -T mongo bash -c 'exec mongorestore --username=root --authenticationDatabase=admin \
    --config=<(printf "password: \"%s\"\n" "$MONGO_INITDB_ROOT_PASSWORD") \
    --nsInclude="iosephus.*" --drop --stopOnError --gzip --archive' \
  <"$TMP/mongo.archive.gz" 2>"$TMP/mongorestore.log" ||
  { tail -n 20 "$TMP/mongorestore.log" >&2; falhou "o MongoDB recusou a cópia"; }

# 4. Voltou tudo?
awk '$1 == "mysql" { printf "SELECT \"mysql\", \"%s\", COUNT(*) FROM `%s`;\n", $2, $2 }' "$TMP/manifesto.txt" |
  sql | tr '\t' ' ' >"$TMP/voltou"
colecoes=$(awk '$1 == "mongo" { print $2 }' "$TMP/manifesto.txt" | paste -sd ' ')
mongo_js "'$colecoes'.split(' ').forEach(n => print('mongo', n, db.getCollection(n).countDocuments({})))" >>"$TMP/voltou"
grep -E '^(mysql|mongo) ' "$TMP/manifesto.txt" | sort >"$TMP/a"
sort "$TMP/voltou" >"$TMP/b"
diff "$TMP/a" "$TMP/b" >&2 || falhou "as contagens não batem (< na cópia, > no banco)"
echo "contagens iguais: $(wc -l <"$TMP/a") tabelas e coleções"
mongo_js 'db.adminCommand({ setParameter: 1, ttlMonitorEnabled: true })' >/dev/null

if [ -z "$ENSAIO" ]; then
  # Uma sessão encerrada depois da cópia voltaria aberta: todo mundo entra de novo
  sql <<<'UPDATE sessoes SET revogada_em = UTC_TIMESTAMP() WHERE revogada_em IS NULL'
  if [ -f "$TMP/coletor.json" ]; then   # o coletor relê do ponto da cópia em diante, sem duplicar
    dc run --rm --no-deps -T coletor-cloudwatch sh -c 'cat > /estado/cloudwatch.json' \
      <"$TMP/coletor.json" >/dev/null 2>&1 || echo "aviso: não devolvi o ponto de leitura do coletor" >&2
  fi
fi

# 5. As provas continuam valendo? Os dados já voltaram iguais, então aqui um problema veio de antes da cópia
CONFERENCIA=0
if [ -n "$IMAGEM" ]; then
  dc run --rm --no-deps -T api python -m app.cli conferir </dev/null 2>"$TMP/conferir.log" || CONFERENCIA=1
  grep -vE '^ *(Container|Network|Volume) |^$' "$TMP/conferir.log" >&2 || true
else
  tail -n 5 "$TMP/imagem.log" >&2
  echo "aviso: não construí a imagem da API, então a cadeia de provas NÃO foi conferida" >&2
  [ -z "$ENSAIO" ] || CONFERENCIA=1
fi

if [ -n "$ENSAIO" ]; then
  [ "$CONFERENCIA" = 0 ] || falhou "a cópia voltou, mas a cadeia de provas não fecha"
  echo "ensaio certo: esta cópia pode ser usada"
  exit 0
fi
MEXEU=
if [ -n "$PARADOS" ]; then
  # shellcheck disable=SC2086
  dc up -d --wait --no-recreate --no-build $PARADOS >"$TMP/subida.log" 2>&1 ||
    { tail -n 5 "$TMP/subida.log" >&2; falhou "os dados voltaram, mas o painel não subiu: docker compose up -d"; }
  PARADOS=
  echo "pronto: o painel está de volta com os dados da cópia. Entre de novo com a senha daquela data."
else
  echo "pronto: dados devolvidos. Ligue o painel com: docker compose up -d"
fi
[ "$CONFERENCIA" = 0 ] || falhou "atenção: a cadeia de provas não fecha (veja acima). Os dados são os da cópia"
