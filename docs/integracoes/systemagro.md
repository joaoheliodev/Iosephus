# Ligação do Iosephus com o SystemAgro

Este guia explica como ligar o **SystemAgro** (banco MySQL 8 no AWS RDS e servidor do celular numa EC2) a um **Iosephus** que já está rodando na EC2 (`/opt/iosephus`).

## 1. O que vai acontecer

O SystemAgro grava dois logs no **CloudWatch Logs** da AWS: a auditoria do MySQL (RDS) e o arquivo `seguranca.log` do servidor do celular (em JSON, uma linha por evento). O serviço opcional `coletor-cloudwatch` do Iosephus busca esses dois grupos usando o papel IAM da própria EC2 do Iosephus — sem abrir nenhuma porta nova — e entrega os lotes em `POST /api/eventos`. A API sela cada evento (SHA-256) e normaliza para OCSF; o motor de correlação lê esse formato comum, avalia as regras e abre incidentes com prazo de SLA no painel.

> **Importante:** o Iosephus **não** se conecta ao banco do SystemAgro e **não** guarda nenhuma senha dele (nem PINs ou senhas dos trabalhadores do celular).

```mermaid
flowchart LR
    RDS[("RDS MySQL 8\n(systemagro-db)")] -->|"log audit\n(CSV)"| CW["CloudWatch Logs\n/aws/rds/instance/systemagro-db/audit\n/systemagro/campo/seguranca"]
    EC2["EC2 SystemAgro\n(servidor do celular)"] -->|"agente CloudWatch\n(seguranca.log, JSON)"| CW
    CW -->|"logs:FilterLogEvents\n(papel IAM da EC2)"| COL["coletor-cloudwatch\n(perfil coletor)"]
    COL -->|"POST /api/eventos\nchave ios_... + id_origem"| API["API FastAPI\n(127.0.0.1)"]
    API -->|"SHA-256 + OCSF"| MONGO[("MongoDB\neventos · evidencias")]
    MONGO --> MOTOR["Motor de correlação\n(regras 15 e 20–31)"]
    MOTOR --> INC[("Incidente com SLA\nMySQL e painel SOC")]
```

## 2. Antes de começar

Configure primeiro o lado da AWS no SystemAgro (option group do RDS com `MARIADB_AUDIT_PLUGIN`, exportação do log `audit` para o CloudWatch e agente do CloudWatch na EC2 do celular). O passo a passo está no repositório do SystemAgro, em [`docs/deploy/LEIA-ME.md`, seção "Monitoramento pelo Iosephus"](https://github.com/joaoheliodev/systemagro/blob/main/docs/deploy/LEIA-ME.md#monitoramento-pelo-iosephus).

Quando esse lado estiver pronto, existirão dois grupos no CloudWatch Logs:

- `/aws/rds/instance/<nome-do-banco>/audit` (nos exemplos abaixo: `/aws/rds/instance/systemagro-db/audit`)
- `/systemagro/campo/seguranca`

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
-- 1. Organização (coluna cnpj: CHAR(14) NOT NULL UNIQUE; tipo: 'PROVEDOR' ou 'CLIENTE').
--    pequeno_porte_lgpd = TRUE só se a fazenda for agente de tratamento de pequeno porte na LGPD
--    (os prazos da ANPD contam em dobro). Na dúvida, deixe FALSE, que é o prazo mais curto.
INSERT INTO organizacoes (nome, cnpj, tipo, pequeno_porte_lgpd)
VALUES ('Fazenda Exemplo', '<CNPJ, 14 caracteres>', 'CLIENTE', FALSE);

SET @org_id = LAST_INSERT_ID();

-- 2. Políticas de SLA (severidade: 'BAIXA', 'MEDIA', 'ALTA' ou 'CRITICA'; minutos)
INSERT INTO politicas_sla (organizacao_id, severidade, minutos_resposta, minutos_resolucao) VALUES
  (@org_id, 'CRITICA',   15,   240),
  (@org_id, 'ALTA',      60,   720),
  (@org_id, 'MEDIA',    240,  2880),
  (@org_id, 'BAIXA',   1440, 10080);

-- 3. Ativos (tipo: 'SERVIDOR', 'ESTACAO', 'FIREWALL', 'REDE', 'IOT' ou 'OUTRO')
INSERT INTO ativos (organizacao_id, hostname, ip, tipo, sistema_operacional, criticidade) VALUES
  (@org_id, 'systemagro-db',    '192.0.2.10', 'SERVIDOR', 'Amazon RDS MySQL 8.0', 'CRITICA'),
  (@org_id, 'systemagro-campo', '192.0.2.20', 'SERVIDOR', 'Ubuntu 24.04 LTS',     'ALTA');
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
docker compose run --rm -T admin coletor-criar 10 cloudwatch-systemagro
# ou com validade de 365 dias:
# docker compose run --rm -T admin coletor-criar 10 cloudwatch-systemagro 365
```

O comando imprime a chave (`ios_<id>_<segredo>`) **uma única vez** na saída padrão — o banco guarda apenas o hash SHA-256 dela. Guarde-a para colocar no `.env` no passo seguinte.

## 5. Ligar o coletor

### 5.1 Arquivo `fontes.json`

Na EC2, coloque o arquivo de configuração **fora** de `/opt/iosephus/app` (por exemplo, em `/opt/iosephus/fontes.json`). O `atualizar.sh` também leva para o código novo um `app/coletores/fontes.json` que já exista, mas fora da pasta do código ele não depende disso. Copie o modelo do repositório e dê leitura ao usuário do container (`uid 10001`):

```bash
cp /opt/iosephus/app/coletores/fontes.exemplo.json /opt/iosephus/fontes.json
chmod 644 /opt/iosephus/fontes.json
```

Edite `/opt/iosephus/fontes.json` (não contém senhas) trocando região, nome do banco (`systemagro-db`), `organizacao_id` e `ativo_id`:

```json
[
  {
    "grupo": "/aws/rds/instance/systemagro-db/audit",
    "regiao": "sa-east-1",
    "formato": "mysql-audit",
    "tipo": "banco_dados",
    "produto": "MySQL 8.0 (RDS)",
    "organizacao_id": 10,
    "ativo_id": 100,
    "ignorar_se_contem": [",rdsadmin,localhost,"]
  },
  {
    "grupo": "/systemagro/campo/seguranca",
    "regiao": "sa-east-1",
    "formato": "systemagro-campo",
    "tipo": "autenticacao",
    "produto": "SystemAgro (celular)",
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
| `formato` | Sim | Parser OCSF usado: `mysql-audit`, `systemagro-campo`, `postgresql` ou `windows-security`. |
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

Duas variáveis opcionais ajustam o ritmo do coletor (o `docker-compose.yml` repassa as duas para o container):

- `COLETOR_INTERVALO_S`: intervalo em segundos entre ciclos de leitura (padrão `60`).
- `COLETOR_SOBREPOSICAO_MIN`: quantos minutos antes do último ponto cada ciclo relê para cobrir logs atrasados do CloudWatch (padrão `15`). Não gera duplicatas porque cada linha vai com `id_origem` baseado no `eventId` do CloudWatch.

Garanta a permissão do `.env`, replique-o para `/opt/iosephus/app/.env` (se não for rodar o `atualizar.sh` do passo 7 em seguida) e suba o coletor:

```bash
chmod 600 /opt/iosephus/.env
install -m 600 /opt/iosephus/.env /opt/iosephus/app/.env
cd /opt/iosephus/app
docker compose up -d
```

## 6. Dar permissão no CDK

No seu computador, dentro de `infra/` (com o ambiente virtual ativado), repita o `cdk deploy` **com as mesmas opções `-c` do primeiro deploy** (a mesma `ami_id`, senão a EC2 é trocada) e acrescente os dois grupos de log em `coletor_grupos_logs` (separados por vírgula, com `:*` no fim do ARN para cobrir os streams):

```bash
cd infra
npx aws-cdk@2 deploy -c ami_id=$AMI -c email_alerta=SEU@EMAIL \
  -c coletor_grupos_logs="arn:aws:logs:sa-east-1:123456789012:log-group:/aws/rds/instance/systemagro-db/audit:*,arn:aws:logs:sa-east-1:123456789012:log-group:/systemagro/campo/seguranca:*"
```

Troque `123456789012` pelo ID da sua conta AWS, `sa-east-1` pela região e `systemagro-db` pelo identificador real do RDS. Esse contexto adiciona ao papel IAM da EC2 apenas a ação `logs:FilterLogEvents` nesses grupos específicos.

> **Atenção:** o CDK não guarda o `-c` de um deploy para o outro. Um `cdk deploy` futuro **sem** `coletor_grupos_logs` tira a permissão, e o coletor passa a receber `AccessDeniedException`. Passe sempre a opção (ou guarde-a no seu `cdk.json` local, sem fazer commit dele com o ID da conta).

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

Em seguida, aplique também as regras de equipe, folha e contas bloqueadas (27 a 30) e as regras de login (32 e 33):

```bash
cd /opt/iosephus/app
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot iosephus' \
  < db/mysql/05_regras_equipe_e_folha.sql
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot iosephus' \
  < db/mysql/06_regras_login.sql
```

As últimas linhas da saída devem mostrar `regras de equipe e folha conferidas` e `regras de login do SystemAgro conferidas`.

Os dois arquivos só **criam** as regras que faltam (a 30 e a 31 entram assim, mesmo num banco que já tinha as outras); uma regra que já existe fica como está. Se você rodou o `04_regras_banco_de_dados.sql` antes de 21/12/2026, as regras 24 e 25 ficaram só com o formato antigo `agrogestor-campo` e não veem um coletor configurado com `systemagro-campo`. Conserte uma vez (pode rodar de novo, não muda nada na segunda):

```sql
UPDATE regras_deteccao
   SET condicao = JSON_SET(condicao, '$.filtro.formatos', JSON_ARRAY('systemagro-campo', 'agrogestor-campo')),
       nome = REPLACE(nome, 'AgroGestor', 'SystemAgro'),
       versao = versao + 1
 WHERE id IN (24, 25)
   AND NOT JSON_CONTAINS(JSON_EXTRACT(condicao, '$.filtro.formatos'), '"systemagro-campo"');
```

## 8. Eventos do `systemagro-campo` e regras (20 a 33)

### Eventos reconhecidos (`logs/seguranca.log`)

Cada linha JSON (sem PIN, senha nem salário) é normalizada pelo leitor `api/app/normalizacao/systemagro.py` (`systemagro-campo`; o formato antigo `agrogestor-campo` continua aceito como apelido do mesmo leitor):

| `evento` | Quando acontece | OCSF (`class_uid` / `activity_id` / `status_id`) | Campos relevantes |
|---|---|---|---|
| `login_ok` | Entrada bem-sucedida (celular ou painel) | `3002` / `1` / `1` | `usuario`, `usuario_id`, `papel`, `ip`, `aparelho_conhecido` (`true`/`false`, conforme o cookie `campo_aparelho`) |
| `login_falhou` | Erro de PIN/senha (inclusive na reconfirmação) ou formato inválido | `3002` / `1` / `2` | `motivo` (`pin_errado`, `usuario_inexistente`, `travado`, `bloqueado`, `limite_endereco`, `formato_invalido`), `usuario`, `papel`, `ip` (nunca traz o texto digitado) |
| `senha_confirmada` | Senha digitada de novo e aceita antes de ação sensível | `3002` / `1` / `1` | `motivo` (`abrir_folha`, `novo_administrador`, `trocar_senha_administrador`, `desativar_administrador`, `reativar_administrador`, `trocar_minha_senha`), `usuario`, `papel`, `ip` |
| `conta_criada` | Novo trabalhador ou administrador criado (site ou terminal) | `3001` / `1` / `1` | `usuario`, `papel`, `por`, `por_id`, `ip` |
| `conta_reativada` | Acesso de trabalhador ou administrador devolvido | `3001` / `2` / `1` | `usuario`, `papel`, `por`, `por_id`, `ip` |
| `pin_trocado` | PIN de trabalhador ou senha de administrador trocada | `3001` / `3` / `1` | `usuario`, `papel`, `por`, `por_id`, `ip` |
| `conta_desativada` | Acesso de trabalhador ou administrador encerrado | `3001` / `5` / `1` | `usuario`, `papel`, `por`, `por_id`, `ip` |
| `usuario_bloqueado` | Conta bloqueada após erros seguidos | `3001` / `9` / `1` | `usuario`, `usuario_id`, `papel`, `ip` |
| `sessoes_encerradas` | Encerramento administrativo de sessões (sem trocar PIN/senha) | `3001` / `99` / `1` | `usuario`, `usuario_id`, `papel`, `por`, `por_id`, `ip`, `motivo` |
| `folha_importada` | Importação de CSV da folha confirmada (só contagem de linhas, sem salários nem nomes) | `6005` / `5` / `1` | `usuario`, `usuario_id`, `papel`, `ip`, `motivo` (`linhas:<N>`) |

Eventos desconhecidos entram apenas com o log bruto, sem derrubar o lote.

### Regras (20 a 33)

Além da regra **15** (`forca_bruta_com_sucesso`, `T1110.001`, que também cobre `mysql-audit` e `systemagro-campo`), o arquivo `db/mysql/04_regras_banco_de_dados.sql` instala as regras **20 a 26** e **31**, o arquivo `db/mysql/05_regras_equipe_e_folha.sql` instala as regras **27 a 30**, e o arquivo `db/mysql/06_regras_login.sql` instala as regras **32 e 33**:

| ID | Nome | O que dispara | Tipo | Severidade | MITRE | Estado inicial |
|---|---|---|---|---|---|---|
| 20 | Privilégio ou conta alterada no banco de dados | `GRANT` ou `REVOKE` (mesmo recusado pelo banco) em `mysql-audit` ou `postgresql` (classe OCSF `3005`) | `evento_unico` | `ALTA` | `T1098` | Ativa |
| 21 | Conta do banco de dados criada, apagada ou alterada | `CREATE USER`, `DROP USER`, `ALTER USER`, `SET PASSWORD` ou papéis em `mysql-audit`/`postgresql` (classe `3001`) | `evento_unico` | `ALTA` | `T1136` | Ativa |
| 22 | Tabela ou banco de dados apagado | `DROP TABLE`, `DROP DATABASE` ou `TRUNCATE TABLE` (classe `6005`, campo `unmapped.comando`) | `evento_unico` | `CRITICA` | `T1485` | Ativa |
| 23 | Muitas senhas erradas no banco de dados | 10 falhas de login do mesmo IP em até 10 min (`classe_ocsf: 3002`, `status: 2`) em `mysql-audit`/`postgresql` | `limiar_por_ip` | `ALTA` | `T1110` | Ativa |
| 24 | Muitos PINs errados no celular do SystemAgro | 10 falhas de login do mesmo IP em até 15 min (`classe_ocsf: 3002`, `status: 2`) em `systemagro-campo` | `limiar_por_ip` | `MEDIA` | `T1110.001` | Ativa |
| 25 | Conta do celular do SystemAgro criada ou com PIN trocado | `conta_criada` ou `pin_trocado` (`classe_ocsf: 3001`, atividades `1` e `3`) em `systemagro-campo` | `evento_unico` | `BAIXA` | `T1098` | Ativa |
| 26 | Login no banco de dados vindo de um IP fora da lista | 1 login bem-sucedido em 60 min (`classe_ocsf: 3002`, `status: 1`) vindo de IP fora de `ip_fora_de` | `limiar_por_ip` | `ALTA` | `T1078` | **Desligada** |
| 27 | Administrador criado ou reativado no SystemAgro | `conta_criada` ou `conta_reativada` (`3001`, atividades `1` e `2`) com `unmapped.papel = administrador` em `systemagro-campo` | `evento_unico` | `MEDIA` | `T1136` | Ativa |
| 28 | Administrador desativado no SystemAgro | `conta_desativada` (`3001`, atividade `5`) com `unmapped.papel = administrador` em `systemagro-campo` | `evento_unico` | `MEDIA` | `T1098` | Ativa |
| 29 | Folha de pagamento aberta no SystemAgro | `senha_confirmada` (`3002`, atividade `1`, `status: 1`) com `unmapped.motivo = abrir_folha` em `systemagro-campo` | `evento_unico` | `BAIXA` | `T1213` | Ativa |
| 30 | Conta do SystemAgro bloqueada por PIN ou senha errada | `usuario_bloqueado` (`3001`, atividade `9`) em `systemagro-campo`. Pega o ataque espalhado por vários IPs e o lento, que a 24 não vê | `evento_unico` | `MEDIA` | `T1110` | Ativa |
| 31 | Estrutura do banco de dados alterada | `ALTER TABLE`, `RENAME TABLE` ou `CREATE TABLE AS SELECT` (cópia dos dados) em `mysql-audit`/`postgresql` (classe `6005`, campo `unmapped.comando`). Uma atualização do SystemAgro também dispara | `evento_unico` | `MEDIA` | `T1565.001` | Ativa |
| 32 | Administrador entrou no SystemAgro de aparelho desconhecido (confira se foi você) | `login_ok` (`3002`, atividade `1`, `status: 1`) com `unmapped.papel = administrador` e `unmapped.aparelho_conhecido = false` em `systemagro-campo`. Ajuda a detectar senha roubada mesmo sem falhas antes | `evento_unico` | `MEDIA` | `T1078` | Ativa |
| 33 | Tentativa de injeção no login do SystemAgro | `login_falhou` (`3002`, atividade `1`, `status: 2`) com `unmapped.motivo = formato_invalido` em `systemagro-campo` (usuário não numérico ou PIN com caracteres além de dígitos, sem gravar o texto digitado) | `evento_unico` | `ALTA` | `T1190` | Ativa |

O leitor do `mysql-audit` lê a consulta como o banco lê: o que está num comentário executável (`/*!50000 DROP TABLE x */`, `/*M!100100 ... */`) conta, porque o banco roda; o que está num comentário comum ou num texto entre aspas não conta (`CREATE TABLE nota (t VARCHAR(60) DEFAULT 'DROP TABLE area')` não é um `DROP`).

### Como ligar a regra 26

A regra 26 vem desligada porque os IPs permitidos variam em cada instalação. Entre no MySQL do Iosephus (passo 3), troque os IPs de exemplo abaixo pelos IPs/redes CIDR de onde o banco pode ser acessado (por exemplo, o IP privado da EC2 do SystemAgro e o IP do escritório) e suba a `versao` junto:

```sql
UPDATE regras_deteccao
   SET ativa = TRUE,
       versao = versao + 1,
       condicao = JSON_SET(condicao, '$.ip_fora_de', JSON_ARRAY('192.0.2.20/32', '203.0.113.10/32'))
 WHERE id = 26;
```

### Quando o site fica atrás da Cloudflare

Com o proxy da Cloudflare ligado (nuvem laranja), quem se conecta ao servidor é ela, e o IP de quem usa vem no cabeçalho `CF-Connecting-IP`. O Iosephus lê o campo `ip` do `seguranca.log`, então a ordem importa:

1. **Publique antes** a versão do SystemAgro que lê esse cabeçalho (commit `5e106b3`, de 22/12/2026, ou mais nova) e só depois ligue o proxy. Com uma versão anterior, todo login chega com um IP da Cloudflare: os erros de pessoas diferentes se somam nas regras 15 e 24, e o alerta não diz de onde veio.
2. **Confira depois de ligar**: entre pelo celular e veja, no servidor, a última linha do log (`sudo tail -1 /opt/systemagro/logs/seguranca.log`). O `ip` tem de ser o seu, e não um das faixas em `deploy/cloudflare-faixas.txt` do SystemAgro.

A Cloudflare também atende por IPv6. Nele, cada casa ou celular recebe uma rede `/64` inteira e pode trocar de IP a cada tentativa, por isso as regras 15, 23 e 24 contam a rede, como o limite de PINs errados do SystemAgro. O alerta mostra a rede (`2001:db8:1:2::/64`), e cada evidência mostra o IP exato.

A regra 26 não muda, porque o banco não passa pela Cloudflare.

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

3. **Ver o projeto no painel**: na aba **Projetos** (`http://localhost:8000/#projetos`), o SystemAgro tem de aparecer como *Conectado*, com uma linha para o banco e outra para os logins. O coletor avisa que está vivo a cada ciclo, mesmo sem log novo; depois de 5 minutos sem aviso, a situação vira *Sem sinal*.

4. **Teste de ponta a ponta**:
   - **Celular (regra 24)**: com um usuário de teste, erre o PIN **10 vezes em até 15 minutos** no mesmo aparelho. O SystemAgro bloqueia o usuário no 5º erro, mas as tentativas seguintes também entram no log como `login_falhou` (motivo `bloqueado` ou `travado`) e contam para a regra. Não use a conta de um trabalhador de verdade, porque ela pode ficar travada até o administrador dar um PIN novo.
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
| Aba Projetos mostra *Sem sinal* | O coletor parou ou não conseguiu ler todas as fontes. Veja o motivo com `docker compose logs --tail=50 coletor-cloudwatch`. |
| Coletor ficou parado ou a API caiu | Não há perda imediata: o ponto de leitura fica salvo no volume Docker `coletor-estado` (`/estado/cloudwatch.json`) e só avança depois que a API confirma o lote (`201`). Ao voltar, o coletor retoma de onde parou com sobreposição de 15 min, sem duplicar eventos (graças ao `id_origem`). |

## Limites conhecidos

Conferidos na revisão de 21/12/2026 e na simulação de ataques ao SystemAgro (20/12/2026). Nada disso impede a ligação; são os pontos em que o Iosephus ainda não enxerga:

1. **Login com a senha certa roubada**: o motor não tem regra de "primeiro login deste IP" nem de horário. O que o atacante faz depois de entrar aparece (regras 25, 27, 28 e 29), o login em si não.
2. **Troca da senha de um administrador por outra pessoa**: `FiltroEventos.campos` só compara um campo com uma lista de valores (`$in`), não `por` com `usuario`. Hoje a troca entra na regra 25 (`BAIXA`), junto com as trocas de PIN de trabalhador.
3. **Folha aberta de madrugada**: o motor não tem faixa de horário. A regra 29 fica como trilha em `BAIXA` (a menor severidade aceita) para toda abertura.
4. **Regras 25 e 27 juntas**: criar um administrador dispara as duas (a 25 em `BAIXA`, a 27 em `MEDIA`). Ficou assim de propósito: a 25 é a trilha de toda conta criada.
5. **Site e API**: o Iosephus não recebe o log do Caddy, então tentativas de invasão pelo site que o SystemAgro recusa (rotas de administrador, cookie forjado, pedidos de outro site, varredura de caminhos) não aparecem. Só os logins aparecem, pelo `logs/seguranca.log`. Quem for ligar o log do Caddy com o site atrás da Cloudflare precisa tirar o IP de `request.headers.Cf-Connecting-Ip`, e só quando o `remote_ip` estiver numa faixa dela: quem fala direto com o servidor pode inventar esse cabeçalho.
6. **Regras para `folha_importada` e `sessoes_encerradas`**: os dois eventos já são reconhecidos pelo leitor `systemagro-campo` (e apelido `agrogestor-campo`), mas ainda não têm regras de alerta próprias (entram normalizados para auditoria/consulta).
7. **Só uma das fontes falhando**: o sinal do coletor para, mas os eventos da outra fonte também contam como contato. Enquanto eles chegarem, o projeto continua *Conectado*; quem mostra a falha é a coluna *Último evento* da fonte parada.
