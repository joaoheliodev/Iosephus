#!/bin/bash
# Roda na EC2, chamado por /opt/iosephus/atualizar.sh depois de baixar o código novo em app.novo.
# Completa o .env (segredos gerados aqui, uma única vez; nunca passam pelo CDK nem pelo Git), troca o
# código e sobe os containers. Os dados dos bancos (volumes do Docker) ficam.
set -euo pipefail
cd /opt/iosephus
umask 077

bash app.novo/scripts/gerar_env.sh --completar .env
grep -q '^API_BIND=' .env || echo "API_BIND=0.0.0.0" >> .env
grep -q '^API_PORT=' .env || echo "API_PORT=80" >> .env
install -m 600 .env app.novo/.env   # já nasce 600 (cp + chmod deixava uma janela legível)

rm -rf app.anterior
if [ -d app ]; then mv app app.anterior; fi
mv app.novo app
# O fontes.json do coletor é configuração local (fica fora do Git e do pacote do CDK): passa para o código novo
if [ -f app.anterior/coletores/fontes.json ] && [ ! -e app/coletores/fontes.json ]; then
  cp -p app.anterior/coletores/fontes.json app/coletores/fontes.json
fi
cd app
# Constrói também a CLI de administração (perfil admin) e o coletor do CloudWatch (perfil coletor): o
# docker compose run e um perfil desligado não reconstroem sozinhos, e uma imagem com código velho ficaria
# para trás (a CLI falharia na conferência de versão do schema)
docker compose --profile admin --profile coletor build
docker compose up -d --remove-orphans
docker image prune -f
echo "iosephus atualizado: $(date -u +%FT%TZ)"
