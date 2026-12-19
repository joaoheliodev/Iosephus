# Ligação do Iosephus com o AgroGestor

Este guia explica como ligar o **AgroGestor** (banco MySQL 8 no AWS RDS e servidor do celular numa EC2) a um **Iosephus** que já está rodando na EC2 (`/opt/iosephus`).

## 1. O que vai acontecer

O AgroGestor grava dois logs no **CloudWatch Logs** da AWS: a auditoria do MySQL (RDS) e o arquivo `seguranca.log` do servidor do celular (em JSON, uma linha por evento). O serviço opcional `coletor-cloudwatch` do Iosephus busca esses dois grupos usando o papel IAM da própria EC2 do Iosephus — sem abrir nenhuma porta nova — e entrega os lotes em `POST /api/eventos`. A API sela cada evento (SHA-256) e normaliza para OCSF; o motor de correlação lê esse formato comum, avalia as regras e abre incidentes com prazo de SLA no painel.

> **Importante:** o Iosephus **não** se conecta ao banco do AgroGestor e **não** guarda nenhuma senha dele (nem PINs ou senhas dos trabalhadores do celular).

```mermaid
flowchart LR
    RDS[("RDS MySQL 8\n(agrogestor-db)")] -->|"log audit\n(CSV)"| CW["CloudWatch Logs\n/aws/rds/instance/agrogestor-db/audit\n/agrogestor/campo/seguranca"]
    EC2["EC2 AgroGestor\n(servidor do celular)"] -->|"agente CloudWatch\n(seguranca.log, JSON)"| CW
    CW -->|"logs:FilterLogEvents\n(papel IAM da EC2)"| COL["coletor-cloudwatch\n(perfil coletor)"]
    COL -->|"POST /api/eventos\nchave ios_... + id_origem"| API["API FastAPI\n(127.0.0.1)"]
    API -->|"SHA-256 + OCSF"| MONGO[("MongoDB\neventos · evidencias")]
    MONGO --> MOTOR["Motor de correlação\n(regras 15 e 20–26)"]
    MOTOR --> INC[("Incidente com SLA\nMySQL e painel SOC")]
```

## 2. Antes de começar

Configure primeiro o lado da AWS no AgroGestor (option group do RDS com `MARIADB_AUDIT_PLUGIN`, exportação do log `audit` para o CloudWatch e agente do CloudWatch na EC2 do celular). O passo a passo está no repositório do AgroGestor, em [`docs/deploy/LEIA-ME.md`, seção "Monitoramento pelo Iosephus"](https://github.com/joaoheliodev/agrogestor/blob/main/docs/deploy/LEIA-ME.md#monitoramento-pelo-iosephus).

Quando esse lado estiver pronto, existirão dois grupos no CloudWatch Logs:

- `/aws/rds/instance/<nome-do-banco>/audit` (nos exemplos abaixo: `/aws/rds/instance/agrogestor-db/audit`)
- `/agrogestor/campo/seguranca`

Tenha em mãos o nome real do banco RDS, a região da AWS (ex.: `sa-east-1`), o ID da conta AWS e os IPs privados/públicos que identificam o RDS e o servidor do celular no inventário.

## 3. Cadastrar o cliente no Iosephus

Abra um shell na EC2 do Iosephus usando o comando da saída `Terminal` do CDK e entre no MySQL do Iosephus (mesmo comando do README; a senha é `MYSQL_ROOT_PASSWORD`, em `/opt/iosephus/.env`):

```bash
sudo -i
cd /opt/iosephus/app
docker compose exec mysql mysql -uroot -p iosephus
```

Dentro do MySQL, cadastre a organização, as quatro políticas de SLA e os dois ativos. Os nomes, IPs e o marcador de CNPJ abaixo são fictícios — **substitua `'<CNPJ, 14 caracteres>'` pelos 14 caracteres alfanuméricos reais (sem pontuação)** antes de rodar:

```sql
-- 1. Organização (coluna cnpj: CHAR(14) NOT NULL UNIQUE; tipo: 'PROVEDOR' ou 'CLIENTE')
INSERT INTO organizacoes (nome, cnpj, tipo, pequeno_porte_lgpd)
VALUES ('Fazenda Exemplo', '<CNPJ, 14 caracteres>', 'CLIENTE', TRUE);

SET @org_id = LAST_INSERT_ID();

-- 2. Políticas de SLA (severidade: 'BAIXA', 'MEDIA', 'ALTA' ou 'CRITICA'; minutos)
INSERT INTO politicas_sla (organizacao_id, severidade, minutos_resposta, minutos_resolucao) VALUES
  (@org_id, 'CRITICA',   15,   240),
  (@org_id, 'ALTA',      60,   720),
  (@org_id, 'MEDIA',    240,  2880),
  (@org_id, 'BAIXA',   1440, 10080);

-- 3. Ativos (tipo: 'SERVIDOR', 'ESTACAO', 'FIREWALL', 'REDE', 'IOT' ou 'OUTRO')
INSERT INTO ativos (organizacao_id, hostname, ip, tipo, sistema_operacional, criticidade) VALUES
  (@org_id, 'agrogestor-db',    '192.0.2.10', 'SERVIDOR', 'Amazon RDS MySQL 8.0', 'CRITICA'),
  (@org_id, 'agrogestor-campo', '192.0.2.20', 'SERVIDOR', 'Ubuntu 24.04 LTS',     'ALTA');
```

Anote os IDs gerados, porque eles vão no `fontes.json` (nos exemplos seguintes usaremos organização `10`, RDS `100` e servidor do celular `101`):

```sql
SELECT id, nome FROM organizacoes WHERE nome = 'Fazenda Exemplo';
SELECT id, hostname, ip FROM ativos WHERE organizacao_id = @org_id;
```

Para sair do MySQL, digite `exit`.

## 4. Criar a chave do coletor

Ainda em `/opt/iosephus/app`, crie uma chave própria para o coletor do CloudWatch (troque `10` pelo `organizacao_id` anotado no passo anterior). O terceiro argumento `[DIAS]` é opcional; sem ele, a chave não expira:

```bash
cd /opt/iosephus/app
docker compose run --rm -T admin coletor-criar 10 cloudwatch-agrogestor
# ou com validade de 365 dias:
# docker compose run --rm -T admin coletor-criar 10 cloudwatch-agrogestor 365
```

O comando imprime a chave (`ios_<id>_<segredo>`) **uma única vez** na saída padrão — o banco guarda apenas o hash SHA-256 dela. Guarde-a para colocar no `.env` no passo seguinte.

## 5. Ligar o coletor

### 5.1 Arquivo `fontes.json`

Na EC2, coloque o arquivo de configuração **fora** de `/opt/iosephus/app` (por exemplo, em `/opt/iosephus/fontes.json`), para que futuras atualizações de código não o substituam. Copie o modelo do repositório e dê leitura ao usuário do container (`uid 10001`):

```bash
cp /opt/iosephus/app/coletores/fontes.exemplo.json /opt/iosephus/fontes.json
chmod 644 /opt/iosephus/fontes.json
```

Edite `/opt/iosephus/fontes.json` (não contém senhas) trocando região, nome do banco (`agrogestor-db`), `organizacao_id` e `ativo_id`:

```json
[
  {
    "grupo": "/aws/rds/instance/agrogestor-db/audit",
    "regiao": "sa-east-1",
    "formato": "mysql-audit",
    "tipo": "banco_dados",
    "produto": "MySQL 8.0 (RDS)",
    "organizacao_id": 10,
    "ativo_id": 100,
    "ignorar_se_contem": [",rdsadmin,localhost,"]
  },
  {
    "grupo": "/agrogestor/campo/seguranca",
    "regiao": "sa-east-1",
    "formato": "agrogestor-campo",
    "tipo": "autenticacao",
    "produto": "AgroGestor (celular)",
    "organizacao_id": 10,
    "ativo_id": 101
  }
]
```

Campos aceitos por cada item da lista (modelo `Fonte` em `api/app/coletor_cloudwatch.py`):

| Campo | Obrigatório | Descrição |
|---|---|---|
| `grupo` | Sim | Nome exato do grupo no CloudWatch Logs (1 a 512 caracteres). |
| `regiao` | Sim | Região da AWS onde o grupo existe (ex.: `sa-east-1`, `us-east-1`). |
| `formato` | Sim | Parser OCSF usado: `mysql-audit`, `agrogestor-campo`, `postgresql` ou `windows-security`. |
| `tipo` | Sim | Categoria da fonte: `autenticacao`, `firewall`, `ids`, `edr`, `dns` ou `banco_dados`. |
| `produto` | Sim | Rótulo exibido nos eventos e incidentes (até 80 caracteres). |
| `organizacao_id` | Sim | ID da organização dona da chave do coletor (inteiro > 0). |
| `ativo_id` | Não | ID do ativo no Iosephus (inteiro > 0). Se omitido, a API tenta resolver pelo IP de destino. |
| `inicio_horas` | Não | No **primeiro** ciclo (sem estado salvo), quantas horas voltar na leitura. Padrão: `24` (de `1` a `720`). |
| `ignorar_se_contem` | Não | Lista de até 50 trechos de texto para descartar ruído conhecido (ex.: `[",rdsadmin,localhost,"]`). |

### 5.2 Variáveis no `/opt/iosephus/.env`

Acrescente ao `/opt/iosephus/.env` (mantenha `chmod 600` e use a chave gerada no passo 4):

```bash
COMPOSE_PROFILES=coletor
COLETOR_CLOUDWATCH_CHAVE=ios_1_SUBSTITUA_PELA_CHAVE_CRIADA
AWS_REGION=sa-east-1
COLETOR_FONTES_ARQUIVO=/opt/iosephus/fontes.json
```

O `coletor_cloudwatch.py` também entende duas variáveis de ajuste (valores usados por padrão hoje):

- `COLETOR_INTERVALO_S`: intervalo em segundos entre ciclos de leitura (padrão `60`).
- `COLETOR_SOBREPOSICAO_MIN`: quantos minutos antes do último ponto cada ciclo relê para cobrir logs atrasados do CloudWatch (padrão `15`). Não gera duplicatas porque cada linha vai com `id_origem` baseado no `eventId` do CloudWatch.

> **Observação:** no `docker-compose.yml` atual, `COLETOR_INTERVALO_S` e `COLETOR_SOBREPOSICAO_MIN` ainda não são repassadas do `.env` para o container; o coletor roda com os padrões (`60` s e `15` min). Veja a seção [Para o Claude conferir](#para-o-claude-conferir).

Garanta a permissão do `.env`, replique-o para `/opt/iosephus/app/.env` (se não for rodar o `atualizar.sh` do passo 7 em seguida) e suba o coletor:

```bash
chmod 600 /opt/iosephus/.env
install -m 600 /opt/iosephus/.env /opt/iosephus/app/.env
cd /opt/iosephus/app
docker compose up -d
```

## 6. Dar permissão no CDK

No seu computador, dentro de `infra/` (com o ambiente virtual ativado), rode o `cdk deploy` mantendo **a mesma `ami_id`** da instância já implantada e passando os dois grupos de log em `coletor_grupos_logs` (separados por vírgula, com `:*` no fim do ARN para cobrir os streams):

```bash
cd infra
npx aws-cdk@2 deploy \
  -c ami_id=$(cat cdk.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["context"]["ami_id"])') \
  -c email_alerta=SEU@EMAIL \
  -c coletor_grupos_logs="arn:aws:logs:sa-east-1:123456789012:log-group:/aws/rds/instance/agrogestor-db/audit:*,arn:aws:logs:sa-east-1:123456789012:log-group:/agrogestor/campo/seguranca:*"
```

Troque `123456789012` pelo ID da sua conta AWS, `sa-east-1` pela região e `agrogestor-db` pelo identificador real do RDS. Esse contexto adiciona ao papel IAM da EC2 apenas a ação `logs:FilterLogEvents` nesses grupos específicos.

> **Limitação:** o `coletor_grupos_logs` só funciona quando o RDS/CloudWatch e o Iosephus estão na **mesma conta da AWS**. Se estiverem em contas diferentes, será preciso configurar outro mecanismo de acesso entre contas (não implementado no stack CDK atual).

## 7. Iosephus que já estava no ar

As regras de `db/mysql/04_regras_banco_de_dados.sql` rodam sozinhas apenas na **primeira** inicialização do MySQL. Num Iosephus que já estava no ar:

1. **Atualize o código e construa a imagem do coletor**: depois do `cdk deploy` (passo 6), rode o comando da saída `Atualizar` do CDK (ou `/opt/iosephus/atualizar.sh` diretamente na EC2). Ele chama `scripts/atualizar_ec2.sh`, que já roda `docker compose --profile admin --profile coletor build` e `docker compose up -d --remove-orphans`, subindo o `coletor-cloudwatch` se `COMPOSE_PROFILES=coletor` estiver no `.env`.
2. **Aplique o SQL das regras à mão** (pode rodar mais de uma vez sem alterar regras já existentes; exige que já exista pelo menos um usuário com perfil `ADMIN` em `usuarios`):

```bash
cd /opt/iosephus/app
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot iosephus' \
  < db/mysql/04_regras_banco_de_dados.sql
```

A última linha da saída deve mostrar `regras de banco de dados conferidas`.

## 8. As regras (20 a 26)

Além da regra **15** (`forca_bruta_com_sucesso`, `T1110.001`, que também cobre `mysql-audit` e `agrogestor-campo`), o arquivo `db/mysql/04_regras_banco_de_dados.sql` instala estas sete regras:

| ID | Nome | O que dispara | Tipo | Severidade | MITRE | Estado inicial |
|---|---|---|---|---|---|---|
| 20 | Privilégio ou conta alterada no banco de dados | `GRANT` ou `REVOKE` (mesmo recusado pelo banco) em `mysql-audit` ou `postgresql` (classe OCSF `3005`) | `evento_unico` | `ALTA` | `T1098` | Ativa |
| 21 | Conta do banco de dados criada, apagada ou alterada | `CREATE USER`, `DROP USER`, `ALTER USER`, `SET PASSWORD` ou papéis em `mysql-audit`/`postgresql` (classe `3001`) | `evento_unico` | `ALTA` | `T1136` | Ativa |
| 22 | Tabela ou banco de dados apagado | `DROP TABLE`, `DROP DATABASE` ou `TRUNCATE TABLE` (classe `6005`, campo `unmapped.comando`) | `evento_unico` | `CRITICA` | `T1485` | Ativa |
| 23 | Muitas senhas erradas no banco de dados | 10 falhas de login do mesmo IP em até 10 min (`classe_ocsf: 3002`, `status: 2`) em `mysql-audit`/`postgresql` | `limiar_por_ip` | `ALTA` | `T1110` | Ativa |
| 24 | Muitos PINs errados no celular do AgroGestor | 10 falhas de login do mesmo IP em até 15 min (`classe_ocsf: 3002`, `status: 2`) em `agrogestor-campo` | `limiar_por_ip` | `MEDIA` | `T1110.001` | Ativa |
| 25 | Conta do celular do AgroGestor criada ou com PIN trocado | `conta_criada` ou `pin_trocado` (`classe_ocsf: 3001`, atividades `1` e `3`) em `agrogestor-campo` | `evento_unico` | `BAIXA` | `T1098` | Ativa |
| 26 | Login no banco de dados vindo de um IP fora da lista | 1 login bem-sucedido em 60 min (`classe_ocsf: 3002`, `status: 1`) vindo de IP fora de `ip_fora_de` | `limiar_por_ip` | `ALTA` | `T1078` | **Desligada** |

### Como ligar a regra 26

A regra 26 vem desligada porque os IPs permitidos variam em cada instalação. Entre no MySQL do Iosephus (passo 3), troque os IPs de exemplo abaixo pelos IPs/redes CIDR de onde o banco pode ser acessado (por exemplo, o IP privado da EC2 do AgroGestor e o IP do escritório) e suba a `versao` junto:

```sql
UPDATE regras_deteccao
   SET ativa = TRUE,
       versao = versao + 1,
       condicao = JSON_SET(condicao, '$.ip_fora_de', JSON_ARRAY('192.0.2.20/32', '203.0.113.10/32'))
 WHERE id = 26;
```

## 9. Conferir que funciona

1. **Acompanhar os ciclos do coletor**:

   ```bash
   cd /opt/iosephus/app
   docker compose logs -f --tail=50 coletor-cloudwatch
   ```

   Você deve ver linhas no formato `<grupo>: X lidos, Y novos, Z já tinham entrado, W ignorados, R recusados`.

2. **Conferir o último uso da chave**:

   ```bash
   cd /opt/iosephus/app
   docker compose run --rm admin coletor-listar 10
   ```

   A coluna de uso deve deixar de mostrar `nunca usado` assim que o primeiro lote chegar.

3. **Teste de ponta a ponta**:
   - **Celular (regra 24)**: erre o PIN **10 vezes em até 15 minutos** no mesmo aparelho/IP (lembrando que o AgroGestor bloqueia o usuário após 5 erros — pode testar com dois trabalhadores ou esperar o bloqueio acabar).
   - **Banco (regra 23)**: de uma máquina com acesso à porta 3306 do RDS, tente conectar com a senha errada **10 vezes em até 10 minutos**.
   - Abra o painel SOC (`TunelDashboard` → `http://localhost:8000`) e aguarde até cerca de 1 a 2 minutos (ciclo do coletor + ciclo de 30 s do motor): o incidente deve aparecer com as evidências íntegras.

## 10. Problemas comuns

| Sintoma | Causa provável e o que fazer |
|---|---|
| Container sai com `defina COLETOR_CHAVE...` (código `2`) | `COLETOR_CLOUDWATCH_CHAVE` vazia ou sem o prefixo `ios_`. Confira o `/opt/iosephus/.env` e rode `docker compose up -d`. |
| `a API respondeu 401` | Chave errada, revogada ou vencida. Crie outra com `coletor-criar`, atualize o `.env` e reinicie o coletor. |
| `a API respondeu 403` | `organizacao_id` no `fontes.json` não bate com a organização dona da chave. Corrija o JSON. |
| Erro de validação Pydantic ao subir | `fontes.json` inválido (JSON quebrado, `formato` desconhecido, `regiao` fora do padrão ou campo obrigatório faltando). Confira a tabela do passo 5.1. |
| `Is a directory` ou `PermissionError` em `/config/fontes.json` | O arquivo não existia antes do `docker compose up -d` (o Docker criou uma pasta vazia) ou não tem leitura para o usuário `10001`. Remova a pasta se foi criada, copie o arquivo e rode `chmod 644`. |
| `ResourceNotFoundException` nos logs | `regiao` errada ou nome do `grupo` no `fontes.json` não existe ainda no CloudWatch Logs. |
| `AccessDeniedException` ao chamar `FilterLogEvents` | Falta a permissão `-c coletor_grupos_logs=...` no `cdk deploy` (passo 6), o ARN não tem `:*` no fim, ou o RDS está em outra conta da AWS. |
| Coletor ficou parado ou a API caiu | Não há perda imediata: o ponto de leitura fica salvo no volume Docker `coletor-estado` (`/estado/cloudwatch.json`) e só avança depois que a API confirma o lote (`201`). Ao voltar, o coletor retoma de onde parou com sobreposição de 15 min, sem duplicar eventos (graças ao `id_origem`). |

## Para o Claude conferir

Pontos encontrados durante a leitura do código que não foram alterados por esta tarefa (só documentação):

1. **`docker-compose.yml` (`coletor-cloudwatch`)**: `api/app/coletor_cloudwatch.py` lê `COLETOR_INTERVALO_S` e `COLETOR_SOBREPOSICAO_MIN`, mas o serviço `coletor-cloudwatch` não repassa essas duas variáveis em `environment:`.
2. **`scripts/atualizar_ec2.sh`**: ao trocar `/opt/iosephus/app` por `app.novo`, preserva o `.env`, mas não preserva `./coletores/fontes.json`. Se o usuário não definir `COLETOR_FONTES_ARQUIVO=/opt/iosephus/fontes.json`, uma atualização seguinte apaga o arquivo local.
3. **`infra/iosephus_infra/stack.py` (`s3_assets.Asset`)**: `coletores/fontes.json` está no `.gitignore`, mas não está na lista `exclude` do asset S3 (se alguém tiver o arquivo local ao rodar `cdk deploy`, ele sobe no pacote).
4. **`db/mysql/04_regras_banco_de_dados.sql` (linha 8)**: o exemplo comentado de `UPDATE` altera `'$.limiar'` com `WHERE id = 22`, mas a regra `22` é `evento_unico` (não tem `limiar`); as regras com `limiar` são `23`, `24` e `26`.
