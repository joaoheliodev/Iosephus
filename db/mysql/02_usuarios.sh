#!/bin/bash
# Uma conta por processo, cada uma com o mínimo de privilégio. Roda uma vez, na primeira subida do
# container (docker-entrypoint-initdb.d).
#
#   ios_api    a API: lê o que o painel mostra; só avança o status do incidente, acrescenta histórico
#              e abre ou encerra sessões
#   ios_motor  o motor: lê regras e prazos; só insere incidente, ativo do incidente, evidência e histórico
#   ios_admin  a CLI (docker compose run --rm admin ...): troca senhas, cadastra MFA, encerra sessões,
#              cria e revoga coletores.
#              Nenhum processo fixo tem esta senha
#
# Ninguém tem DELETE. Evidência e histórico só aceitam INSERT, e os gatilhos do 01_schema.sql valem para
# todas as contas: o histórico é encadeado, e o incidente não volta de status nem muda de cliente.
set -euo pipefail

for variavel in MYSQL_API_PASSWORD MYSQL_MOTOR_PASSWORD MYSQL_ADMIN_PASSWORD; do
  if [[ -z "${!variavel:-}" ]]; then
    echo "$variavel não definido" >&2
    exit 1
  fi
done

# O entrypoint do MySQL EXECUTA (em vez de carregar) o .sh com permissão de execução, e aí
# docker_process_sql não existe: sem isto, as contas e os GRANTs nunca eram criados no 1º boot
if ! declare -F docker_process_sql >/dev/null; then
  docker_process_sql() { MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-}" mysql --protocol=socket -uroot "$@"; }
fi

# A senha entra num literal SQL executado como root: escapa \ e ' em vez de interpolar crua
# (uma senha com aspa quebraria o script ou injetaria SQL)
literal() { local s=${1//\\/\\\\}; printf '%s' "${s//\'/\'\'}"; }
api=$(literal "$MYSQL_API_PASSWORD")
motor=$(literal "$MYSQL_MOTOR_PASSWORD")
admin=$(literal "$MYSQL_ADMIN_PASSWORD")

docker_process_sql --database=iosephus <<-EOSQL
	CREATE USER 'ios_api'@'%' IDENTIFIED BY '${api}';
	GRANT SELECT ON iosephus.organizacoes          TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.perfis                TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.permissoes            TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.perfil_permissao      TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.usuarios              TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.ativos                TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.vulnerabilidades      TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.ativo_vulnerabilidade TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.incidente_ativo       TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.incidente_evidencia   TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.incidente_alerta      TO 'ios_api'@'%';
	GRANT SELECT ON iosephus.schema_versao         TO 'ios_api'@'%';
	GRANT SELECT, UPDATE (ultimo_uso_em) ON iosephus.coletores TO 'ios_api'@'%';
	GRANT SELECT, INSERT, UPDATE (revogada_em) ON iosephus.sessoes TO 'ios_api'@'%';
	GRANT UPDATE (mfa_ultimo_passo) ON iosephus.usuarios TO 'ios_api'@'%';
	GRANT SELECT, INSERT ON iosephus.incidente_historico TO 'ios_api'@'%';
	GRANT SELECT, UPDATE (status, analista_id, primeira_resposta_em, encerrado_em)
	      ON iosephus.incidentes TO 'ios_api'@'%';

	CREATE USER 'ios_motor'@'%' IDENTIFIED BY '${motor}';
	GRANT SELECT ON iosephus.organizacoes    TO 'ios_motor'@'%';
	GRANT SELECT ON iosephus.politicas_sla   TO 'ios_motor'@'%';
	GRANT SELECT ON iosephus.regras_deteccao TO 'ios_motor'@'%';
	GRANT SELECT ON iosephus.ativos          TO 'ios_motor'@'%';
	GRANT SELECT ON iosephus.schema_versao   TO 'ios_motor'@'%';
	GRANT SELECT, INSERT ON iosephus.incidentes          TO 'ios_motor'@'%';
	GRANT SELECT, INSERT ON iosephus.incidente_ativo     TO 'ios_motor'@'%';
	GRANT SELECT, INSERT ON iosephus.incidente_alerta    TO 'ios_motor'@'%';
	GRANT SELECT, INSERT ON iosephus.incidente_evidencia TO 'ios_motor'@'%';
	GRANT SELECT, INSERT ON iosephus.incidente_historico TO 'ios_motor'@'%';

	CREATE USER 'ios_admin'@'%' IDENTIFIED BY '${admin}';
	GRANT SELECT ON iosephus.schema_versao TO 'ios_admin'@'%';
	GRANT SELECT ON iosephus.organizacoes  TO 'ios_admin'@'%';
	GRANT SELECT, UPDATE (senha_hash, token_versao, mfa_habilitado, mfa_segredo, mfa_ultimo_passo)
	      ON iosephus.usuarios TO 'ios_admin'@'%';
	GRANT SELECT, INSERT, UPDATE (revogado_em) ON iosephus.coletores TO 'ios_admin'@'%';
EOSQL
