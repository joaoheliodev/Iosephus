# Iosephus: auditoria do código e projeto de evolução

Auditoria do commit `02d90a3`, feita em 29/11/2026. O documento tem duas metades: o que o código faz hoje, com prova, e como levá-lo de um SOC pequeno para um defensor de bancos de dados na AWS.

## Sumário

- [Como ler](#como-ler)
- [Parte 0. O que a auditoria encontrou](#parte-0-o-que-a-auditoria-encontrou)
- [Pilar 1. Coleta agnóstica e normalização](#pilar-1-coleta-agnóstica-e-normalização)
- [Pilar 2. Motor de detecção](#pilar-2-motor-de-detecção)
- [Pilar 3. Cadeia de custódia](#pilar-3-cadeia-de-custódia)
- [Pilar 4. Contenção automatizada (SOAR)](#pilar-4-contenção-automatizada-soar)
- [Pilar 5. Arquitetura na AWS](#pilar-5-arquitetura-na-aws)
- [Pilar 6. Blindagem do próprio Iosephus](#pilar-6-blindagem-do-próprio-iosephus)
- [Roadmap em quatro fases](#roadmap-em-quatro-fases)
- [Apêndice A. Como reproduzir os achados](#apêndice-a-como-reproduzir-os-achados)
- [Apêndice B. Fontes](#apêndice-b-fontes)

## Como ler

Cada melhoria tem as mesmas cinco partes, sempre nesta ordem:

1. **O que é**: o conceito, explicado do zero.
2. **Estado atual no código**: o arquivo e a linha onde a limitação está hoje.
3. **Por que essa decisão**: o ataque ou a falha que ela elimina, e o que se perde ao adotá-la.
4. **O que agrega na defesa de bancos de dados**: o efeito prático.
5. **Como encaixa na AWS (CDK)**: os recursos envolvidos.

Três rótulos dizem de onde vem cada afirmação sobre o estado atual:

- **Executado**: rodei contra o MySQL 8.4.13 e o MongoDB 8.0.38 reais, subidos pelo seu `docker-compose.yml` com os seus scripts de inicialização, e contra a API, tanto direto do código quanto no container construído a partir do seu `Dockerfile`.
- **Lido**: conclusão da leitura do código, sem execução.
- **Documentação**: comportamento de um serviço da AWS ou de um produto, conferido na documentação oficial e não testado numa conta.

O que ficou fora dos testes, para você saber onde a prova termina:

- A imagem da API foi construída a partir de uma cópia do seu `Dockerfile` com uma linha a mais. O ambiente onde rodei a auditoria intercepta TLS, e o `pip install` precisou confiar no certificado desse proxy. Fora isso, é o seu arquivo. As versões instaladas foram FastAPI 0.165.0, PyMongo 4.20.2 e PyJWT 2.15.1.
- Nada foi implantado na AWS. Sintetizei o seu stack com a `aws-cdk-lib` 2.278.0 e li o template gerado. Os trechos de CDK propostos aqui também foram sintetizados, mas nunca aplicados numa conta.
- Os parsers de log são esboços testados com linhas escritas a partir do formato documentado, não com logs reais.
- Os dois diagramas Mermaid não foram renderizados aqui. Confira na pré-visualização do GitHub depois do push.
- Os preços são aproximações de `us-east-1`. Confira na calculadora da AWS antes de ligar qualquer serviço.

## Parte 0. O que a auditoria encontrou

### 0.1 O que já está sólido

Estes pontos foram verificados e não precisam de retrabalho:

- Os 23 testes passam contra o MySQL 8.4.13 real, com o schema e os `GRANT`s do repositório.
- A role `iosephus_app` do MongoDB nega `delete` e `drop` (erro 13), e o `$jsonSchema` rejeita documento fora do formato (erro 121).
- A conta `app_soc` do MySQL não consegue `DELETE` em `incidente_historico`, `UPDATE` em `incidente_evidencia`, `UPDATE` em `regras_deteccao` (erro 1142) nem alterar `usuarios.ativo` (erro 1143).
- O isolamento entre clientes funciona: o gestor de um cliente recebe 404 no incidente de outro.
- Toda consulta SQL usa parâmetros (`text()` com binds). Não encontrei SQL montado com entrada do usuário.
- Argon2id com hash falso para igualar o tempo de resposta, semáforo contra exaustão de memória, segredos com tamanho mínimo que derrubam a subida, comparação de chaves em tempo constante.
- Os SHAs fixados no workflow correspondem às tags declaradas: `actions/checkout` v7.0.1 e `actions/setup-python` v7.1.0.
- No stack: nenhuma porta de entrada aberta por padrão, IMDSv2 obrigatório, disco cifrado, acesso por SSM em vez de SSH, binários do Compose e do Buildx conferidos por SHA-256.
- A ordem de escrita entre os dois bancos (MySQL primeiro, MongoDB depois, reconciliação idempotente com `UNIQUE`) é um bom desenho e serve de modelo para o resto.

### 0.2 Achados

**Integridade e custódia**

| # | Achado | Onde | Prova |
|---|---|---|---|
| C1 | A conta da API apaga eventos e evidências do MongoDB sem ter permissão de `delete` | `db/mongo/01_init.js:14` e `:44` | Executado. Um `update` com `preservado: false` e `recebido_em` no ano 2000 fez o TTL do MongoDB apagar dois documentos em 16 s. A evidência passou a aparecer como `AUSENTE` |
| C2 | A verificação de integridade cobre só o texto bruto | `api/app/dominio.py:28`, `api/app/incidentes.py:101` | Executado. Troquei IP de origem, usuário e horário de uma evidência. O painel mostrou os valores falsos com o selo `INTEGRA` |
| C3 | Evento que ainda não virou evidência não tem âncora nenhuma | `api/app/ingestao.py:119`, `api/app/motor.py:127` | Executado. Reescrevi `bruto` e `hash_bruto` de um evento de firewall. Nenhuma linha no MySQL aponta para ele, então nada detecta |
| C4 | A conta da API no MySQL toma a conta ADMIN | `db/mysql/02_usuario_app.sh:31` | Executado. `UPDATE usuarios SET senha_hash` no admin, seguido de login como ADMIN com as cinco permissões |
| C5 | "Só `INSERT`" não impede forjar registros | `db/mysql/02_usuario_app.sh:29` | Executado. Uma linha de histórico em nome de outro analista, datada de 2020, apareceu no painel. Uma evidência forjada apareceu como `INTEGRA` |
| C6 | A conta da API reescreve o próprio incidente | `db/mysql/02_usuario_app.sh:27` | Executado. Mudei severidade, título e prazo. Troquei `organizacao_id` e o gestor do cliente passou a receber 404 no próprio incidente |
| C7 | O dado e quem o verifica vivem no mesmo domínio de confiança | `infra/iosephus_infra/stack.py:169` | Lido. Um único `.env` na mesma máquina guarda o root dos dois bancos e o `JWT_SECRET`. Quem for root no host reescreve log e hash juntos |

**Motor de detecção**

| # | Achado | Onde | Prova |
|---|---|---|---|
| M1 | Evento que chega atrasado nunca é correlacionado | `api/app/motor.py:52` | Executado. O cenário de ataque entregue com 15 min de atraso gerou 0 alertas. Datas de 1999 e 2027 são aceitas pela API |
| M2 | A regra não confere a ordem nem o usuário | `api/app/motor.py:56` | Executado. Um logon legítimo seguido de 20 falhas de outra conta disparou alerta `CRITICA` de "força bruta seguida de logon" |
| M3 | Reenvio de lote duplica eventos | `api/app/ingestao.py:123` | Executado. Dez falhas e um sucesso, enviados duas vezes, viraram 20 falhas e um incidente falso |
| M4 | Dois motores criam dois incidentes para o mesmo ataque | `api/app/motor.py:87`, `api/app/main.py:43` | Executado. Com dois processos largando juntos, duplicou em 12 de 12 tentativas. Com `uvicorn --workers 2`, não duplicou em 3 rodadas, porque os dois laços ficaram defasados. O risco aparece quando os ciclos coincidem, que é o caso medido nos 12 de 12 |
| M5 | Ataque contínuo abre um incidente novo a cada janela | `api/app/motor.py:87` | Executado. 25 min de ataque geraram 2 incidentes abertos para o mesmo IP e ativo |
| M6 | Um ataque muito barulhento derruba o ciclo inteiro, para todos os clientes | `api/app/motor.py:60` | Executado. Com 700 mil falhas na janela o ciclo roda. Com 900 mil ele falha (`BSONObj size ... is invalid`) e nenhum alerta sai. A API aceitou cerca de 20 mil eventos por segundo, sem limite de taxa (medido com o cliente de teste no mesmo processo, sem rede) |
| M7 | Uma regra malformada derruba todas as outras | `api/app/motor.py:83` | Lido. `regra["condicao"]["janela_min"]` é lido fora de qualquer `try` |
| M8 | Alerta crítico de cliente sem SLA vira só uma linha de log | `api/app/motor.py:133` | Lido. O alerta fica `SEM_SLA` e a reconciliação não tenta de novo |
| M9 | O motor não enxerga nenhum banco de dados | `api/app/ingestao.py:20` | Lido. Cinco tipos de fonte, nenhum de banco. A única regra depende de Event ID do Windows |

**Autenticação e operação**

| # | Achado | Onde | Prova |
|---|---|---|---|
| S1 | O token antigo continua valendo depois da troca de senha, e não existe logout | `api/app/auth.py:176` | Executado. Token emitido antes da troca respondeu 200. `POST /api/auth/logout` devolve 404. As claims são só `sub` e `exp` |
| S2 | MFA não é exigido | `api/app/auth.py:157` | Executado. Usuário com `mfa_habilitado = 1` entrou só com senha |
| S3 | O limite de login é por processo | `api/app/auth.py:24` | Executado. Com 2 workers, 10 tentativas chegaram ao Argon2 antes do bloqueio (o limite é 5). Reiniciar a API zera o contador |
| S4 | A API não enxerga o IP real do cliente atrás de qualquer proxy | `api/Dockerfile:18`, `api/app/auth.py:147` | Executado. O log de acesso da API em container registra o gateway da rede do compose (`172.18.0.1`) em toda conexão vinda do host, que é o caminho do túnel SSM |
| S5 | `/api/saude` responde 200 com banco fora do ar e ignora o motor | `api/app/main.py:74` | Executado. Com o MongoDB parado: `{"mysql":"ok","mongodb":"erro"}` e HTTP 200 |
| S6 | O Iosephus não registra os próprios eventos de segurança | `api/app/auth.py` | Lido. Não há log de login, de falha de login nem de acesso negado |
| S7 | A chave do provedor vale para todos os clientes, e trocar chave exige reiniciar | `api/app/config.py:42` e `:78` | Lido. As chaves vivem em variável de ambiente, em texto puro, atrás de um `lru_cache` |
| S8 | A documentação da API fica aberta sem login | `api/app/main.py:50` | Executado. `/api/docs` e `/api/openapi.json` respondem 200 |

**Infraestrutura e CI**

| # | Achado | Onde | Prova |
|---|---|---|---|
| I1 | Um `cdk deploy` futuro pode recriar a máquina e apagar os dois bancos | `infra/iosephus_infra/stack.py:73` e `:78` | Template sintetizado e Documentação. O `ImageId` vem de um parâmetro SSM "latest", que o CloudFormation relê em toda atualização. A documentação do CDK avisa que isso substitui a instância quando sai imagem nova. O disco tem `DeleteOnTermination: true`, e não há backup nem proteção contra término |
| I2 | A role da instância lê todo o bucket de assets do CDK | `infra/iosephus_infra/stack.py:62` | Template sintetizado. `s3:GetObject*` em `cdk-hnb659fds-assets-<conta>-<região>/*`, o que inclui os assets de qualquer outro stack da conta |
| I3 | Só HTTP | `infra/iosephus_infra/stack.py:177` | Lido. Com o `acesso_cidr` aberto, senha, token, chave de coletor e logs trafegam em claro |
| I4 | O CI não exercita o MongoDB real nem constrói a imagem | `api/tests/test_fluxo.py:49`, `.github/workflows/testes.yml` | Executado. Trocando o `mongomock` pelo MongoDB real sem mudar os testes, a fixture falha de duas formas (permissão e chave duplicada). Ajustadas as duas, os 23 passam |
| I5 | O freio de orçamento desliga o próprio SOC | `infra/iosephus_infra/stack.py:83` | Lido. Bom para laboratório, mas em produção é um botão de desligar o monitoramento |

### 0.3 A distância até o objetivo

Hoje o Iosephus é um SOC pequeno para logs de Windows, firewall e IDS. Os únicos bancos de dados no projeto são os dele mesmo. Para virar um defensor de bancos de dados faltam quatro coisas, que são as quatro fases do roadmap:

1. Consertar o núcleo, porque as falhas de C1 a M6 anulam qualquer coisa construída por cima.
2. Ensinar o sistema a ler telemetria de banco, tanto o que acontece dentro do banco quanto o que acontece com ele pela API da AWS.
3. Dar à evidência uma âncora fora do alcance de quem ataca.
4. Só então responder sozinho, com travas.

### 0.4 Vocabulário usado no documento

| Termo | Significado |
|---|---|
| Plano de dados | O que acontece dentro do banco: logins, consultas, `GRANT`, `DROP` |
| Plano de controle | O que acontece com o banco pela API da nuvem: snapshot, rede, parâmetros, exclusão |
| DAM | Database Activity Monitoring. Vigiar a atividade do banco de forma que o próprio DBA não consiga apagar o rastro |
| SIEM | Sistema que recebe logs de muitas fontes, normaliza e correlaciona |
| SOAR | Automação da resposta: o sistema executa passos de contenção |
| Idempotente | Operação que, repetida, dá o mesmo resultado de uma execução só |
| Condição de corrida | Dois processos fazem "verifica e depois age" ao mesmo tempo, e os dois passam na verificação |
| WORM | Write Once, Read Many. Armazenamento em que o que foi gravado não pode ser alterado nem apagado até uma data |
| Domínio de confiança | Conjunto de coisas que caem juntas se uma credencial for comprometida |
| Raio de impacto | Quanto estrago uma ação automática causa se disparar por engano |

## Pilar 1. Coleta agnóstica e normalização

A ideia central deste pilar: cada banco escreve log num dialeto diferente, e o motor não pode conhecer nenhum deles. Entre a coleta e a detecção entra uma camada que traduz tudo para um formato só.

### 1.1 Schema canônico com envelope de custódia

**1. O que é.** Um schema canônico é um formato único de evento, com nomes de campo fixos, para o qual todo log é traduzido. Uma falha de login vira o mesmo objeto, venha do PostgreSQL, do MongoDB ou do Windows. Existem dois padrões abertos conhecidos:

- **OCSF** (Open Cybersecurity Schema Framework): define classes de evento. Cada classe tem um número (`class_uid`), uma lista de atividades (`activity_id`) e atributos padronizados. É mantido sob a Linux Foundation.
- **ECS** (Elastic Common Schema): uma convenção de nomes de campo criada pela Elastic, hoje convergindo com as convenções do OpenTelemetry. É uma lista de campos, não um modelo de classes.

**2. Estado atual no código.** `Fonte.tipo` aceita cinco valores fixos (`api/app/ingestao.py:20`), repetidos no `$jsonSchema` (`db/mongo/01_init.js:31`). O campo `dados` é um dicionário livre (`api/app/ingestao.py:51`). A regra 15 lê `dados.evento_id` com os códigos 4625 e 4624 (`api/app/motor.py:51`, `db/mysql/03_seed_demo.sql:40`), que só existem no Windows. Lido.

**3. Por que essa decisão.** Recomendo OCSF, por três motivos:

- Ele tem uma classe feita para banco, a *Datastore Activity* (6005), com as atividades Read, Update, Connect, Query, Write, Create e Delete.
- É o formato do ecossistema AWS: o Amazon Security Lake armazena em OCSF e o Security Hub novo trabalha em OCSF. O MongoDB 8.0 Enterprise já emite auditoria nesse formato (`auditLog.schema: OCSF`).
- O ECS serve melhor quando o destino é Elasticsearch ou OpenSearch, que não é o caso aqui.

O que se perde: o OCSF é grande e muda entre versões. A classe 6005, por exemplo, ganhou atividades novas ao longo da série 1.x. Fixe uma versão e grave-a em `metadata.version`. Não tente adotar o schema inteiro. Use um perfil pequeno, com seis classes:

| Classe OCSF | `class_uid` | Uso no Iosephus |
|---|---|---|
| Authentication | 3002 | Login e logout de banco, e do próprio painel |
| Account Change | 3001 | Criar, alterar e remover usuário; troca de senha |
| User Access Management | 3005 | `GRANT` (Assign Privileges) e `REVOKE` (Revoke Privileges) |
| Datastore Activity | 6005 | Consultas, DML e DDL |
| API Activity | 6003 | Chamadas à API da AWS vindas do CloudTrail |
| Detection Finding | 2004 | A saída do motor |

O evento guardado passa a ter duas partes: um envelope de custódia, que é do Iosephus, e um corpo OCSF, que é o que as regras leem.

```json
{
  "organizacao_id": 7,
  "coletor_id": 12,
  "evento_uid": "c3ab8ff1…",
  "recebido_em": "2026-11-29T03:22:03.120Z",
  "bruto": "2026-11-29 03:22:02 UTC:10.0.1.25(51234):app_loja@loja:[12345]:LOG:  AUDIT: SESSION,3,1,READ,SELECT,…",
  "hash_evento": "b8f2d993…",
  "ocsf": {
    "class_uid": 6005, "activity_id": 4, "status_id": 1,
    "time": "2026-11-29T03:22:02Z",
    "metadata": {"version": "1.x", "product": {"name": "PostgreSQL", "feature": {"name": "pgaudit"}}},
    "actor": {"user": {"name": "app_loja"}},
    "src_endpoint": {"ip": "10.0.1.25", "port": 51234},
    "database": {"name": "loja"},
    "table": {"name": "public.clientes"},
    "query_info": {"query_string": "select nome, cpf from clientes where id = 42"},
    "unmapped": {"pgaudit_classe": "READ", "linhas": null}
  }
}
```

O que não couber no schema vai para `unmapped`. O log original nunca é descartado. Não consegui abrir o site oficial do OCSF durante a auditoria, então confira os números de classe e de atividade, e os nomes de atributo, em `schema.ocsf.io` para a versão que você fixar.

**4. O que agrega na defesa de bancos de dados.** A regra "N falhas de login e depois um sucesso" passa a valer para RDP, PostgreSQL, MySQL, SQL Server e MongoDB sem mudar uma linha. Uma regra de `GRANT` escrita uma vez cobre todos os bancos.

**5. Como encaixa na AWS (CDK).** O schema é um contrato de código, não um recurso. O ganho aparece na integração: eventos em OCSF podem ser gravados em Parquet no S3 e registrados como fonte customizada do Security Lake, e os achados do motor ficam a um mapeamento de distância do Security Hub.

### 1.2 Um parser por fonte

**1. O que é.** Um parser é uma função que recebe o registro de um produto e devolve o evento canônico. Um registro de parsers é um dicionário que liga o nome do formato à função. Suportar um banco novo passa a ser escrever uma função e seus testes, sem tocar no resto.

**2. Estado atual no código.** `receber()` confia que o coletor já mandou `dados` estruturado (`api/app/ingestao.py:80`). Nenhum código interpreta `bruto`. O único lugar que monta `dados` é o simulador (`scripts/simular_ataque.py:42`). Lido.

**3. Por que essa decisão.** Normalizar no servidor, e não no coletor, por três motivos:

- O coletor fica simples e só transporta (Fluent Bit, Vector, ou o próprio CloudWatch).
- A lógica fica versionada e testada num lugar só.
- Como o bruto é guardado, dá para normalizar de novo o histórico quando o parser melhora.

O custo é CPU no servidor e parsers que quebram quando o produto muda o formato. Três defesas: testes com amostras reais de cada produto, um contador de falhas de parse por fonte, e a regra de que linha não reconhecida entra só com o bruto, nunca é descartada.

O que cada fonte exige:

| Fonte | Como ligar | Formato | Cuidados |
|---|---|---|---|
| PostgreSQL | Extensão `pgaudit` em `shared_preload_libraries`, `pgaudit.log`, e `log_connections` para logins | Linha de log com prefixo e `AUDIT: SESSION,id,sub,CLASSE,COMANDO,TIPO,OBJETO,CONSULTA,PARÂMETRO` | A parte após `AUDIT:` é CSV: a consulta pode conter vírgula, aspas e quebra de linha. Falha de senha não é linha de auditoria, é `FATAL: password authentication failed`. Contagem de linhas só com `pgaudit.log_rows` (confira se a versão do seu RDS oferece) |
| MySQL | A edição Community não tem auditoria. Opções: plugin de auditoria do MariaDB (o que o RDS usa), Percona, Enterprise Audit | CSV: `timestamp,serverhost,username,host,connectionid,queryid,operation,database,object,retcode` | O general log registra tudo, mas sem código de retorno. Use só como último recurso |
| Aurora MySQL | Advanced Auditing: `server_audit_logging` e `server_audit_events` | O mesmo CSV | Publicar o log no CloudWatch Logs |
| MongoDB | Auditoria só existe no Enterprise, no Atlas e no Percona Server | JSON: `atype`, `ts`, `local`, `remote`, `users`, `roles`, `param`, `result` | `result: 18` é falha de autenticação. Leituras e escritas só com `auditAuthorizationSuccess`, que é caro. No 8.0, `auditLog.schema: OCSF` |
| SQL Server | SQL Server Audit, com especificação de servidor e de banco | Arquivo `.sqlaudit`: `event_time`, `action_id`, `succeeded`, `server_principal_name`, `database_name`, `statement`, `client_ip`, `application_name` | `action_id` usa códigos curtos: `LGIF` login falho, `LGIS` login ok, `G` grant, `DR` drop |
| Oracle | Unified Auditing | Visão `UNIFIED_AUDIT_TRAIL`: `EVENT_TIMESTAMP`, `DBUSERNAME`, `ACTION_NAME`, `RETURN_CODE`, `SQL_TEXT`, `USERHOST` | `RETURN_CODE` 1017 é senha inválida |
| DynamoDB | Não existe log dentro do banco | Eventos de dados do CloudTrail (`GetItem`, `Query`, `Scan`, `PutItem`) | São opcionais e cobrados por evento. Ligue só nas tabelas sensíveis |
| API da AWS | CloudTrail | JSON: `eventSource`, `eventName`, `userIdentity`, `sourceIPAddress`, `requestParameters`, `errorCode`, `eventID` | Ver 1.3 |

Um detalhe do seu próprio ambiente: o `mongo:8.0` do compose é a edição Community (confirmei: `modules: []`). Ela não audita. Isso volta no Pilar 6.

Esboço de registro e de um parser, testado com linhas de exemplo no formato do RDS:

```python
# api/app/normalizacao/__init__.py
PARSERS = {}

def parser(formato: str):
    def registrar(funcao):
        PARSERS[formato] = funcao
        return funcao
    return registrar
```

```python
# api/app/normalizacao/postgres.py
import csv, io, re
from datetime import datetime, timezone
from . import parser

PREFIXO_RDS = re.compile(  # log_line_prefix do RDS: %t:%r:%u@%d:[%p]:
    r"^(?P<quando>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC:(?P<ip>[^(:]*)(?:\((?P<porta>\d+)\))?:"
    r"(?P<usuario>[^@]*)@(?P<banco>[^:]*):\[(?P<pid>\d+)\]:(?P<nivel>[A-Z]+):\s+(?P<msg>.*)$", re.S)
ATIVIDADE = {("READ", "SELECT"): (6005, 4), ("WRITE", "INSERT"): (6005, 5), ("WRITE", "UPDATE"): (6005, 2),
             ("WRITE", "DELETE"): (6005, 7), ("DDL", "DROP TABLE"): (6005, 7), ("DDL", "CREATE TABLE"): (6005, 6),
             ("ROLE", "GRANT"): (3005, 1), ("ROLE", "REVOKE"): (3005, 2), ("ROLE", "CREATE ROLE"): (3001, 1)}

@parser("postgresql")
def linha_postgres(linha: str) -> dict | None:
    m = PREFIXO_RDS.match(linha)
    if not m:
        return None                                   # não reconhecida: entra só com o bruto
    base = {"time": datetime.strptime(m["quando"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc),
            "actor": {"user": {"name": m["usuario"]}}, "src_endpoint": {"ip": m["ip"] or None},
            "database": {"name": m["banco"]}}
    msg = m["msg"]
    if msg.startswith("AUDIT: "):
        c = next(csv.reader(io.StringIO(msg[7:])))    # CSV de verdade, não split(",")
        classe, comando, objeto, consulta = c[3], c[4], c[6], c[7]
        class_uid, atividade = ATIVIDADE.get((classe, comando), (6005, 99))
        return base | {"class_uid": class_uid, "activity_id": atividade, "status_id": 1,
                       "table": {"name": objeto} if objeto else None,
                       "query_info": {"query_string": consulta},
                       "unmapped": {"pgaudit_classe": classe, "linhas": c[9] if len(c) > 9 else None}}
    if "password authentication failed" in msg:
        return base | {"class_uid": 3002, "activity_id": 1, "status_id": 2}   # Logon, falha
    if msg.startswith("connection authorized"):
        return base | {"class_uid": 3002, "activity_id": 1, "status_id": 1}   # Logon, sucesso
    return base | {"class_uid": 0, "activity_id": 0}
```

**4. O que agrega na defesa de bancos de dados.** Cobertura real de vários bancos. O `GRANT rds_superuser` do PostgreSQL e o `ALTER SERVER ROLE sysadmin` do SQL Server chegam ao motor como o mesmo evento de classe 3005.

**5. Como encaixa na AWS (CDK).** O mesmo pacote Python roda em dois lugares: dentro do serviço de ingestão, para o que chega por HTTP, e numa função Lambda, para o que chega por CloudWatch Logs, Kinesis ou EventBridge. No CDK é um `lambda_.Function` (ou `DockerImageFunction`) com o pacote `normalizacao` empacotado junto.

### 1.3 Plano de controle: CloudTrail pelo EventBridge

**1. O que é.** Toda chamada à API da AWS (criar snapshot, mudar regra de rede, apagar instância) fica registrada pelo CloudTrail. O EventBridge é um barramento de eventos: você escreve um padrão, como "chamadas ao RDS com este nome", e ele entrega os registros que casam a um destino, em segundos.

**2. Estado atual no código.** Não existe. O stack não cria trilha, regra nem fila, e `Fonte.tipo` não tem um tipo para API de nuvem (`api/app/ingestao.py:20`). Lido.

**3. Por que essa decisão.** O EventBridge entrega quase em tempo real e filtra antes de qualquer código seu rodar. A alternativa, ler os arquivos do CloudTrail no S3, tem minutos de atraso. Mantenha os dois: o EventBridge para detectar e a trilha no S3, com validação de integridade ligada, como registro forense. Quatro detalhes que costumam surpreender (Documentação):

- Eventos do tipo `AWS API Call via CloudTrail` só chegam ao EventBridge se houver uma trilha ativa na conta.
- Chamadas somente de leitura, como `GetSecretValue`, só são entregues a regras no estado `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`.
- Os eventos de dados do DynamoDB são opcionais e pagos.
- A regra vale para uma região e uma conta. Em produção, cada conta encaminha para um barramento central.

**4. O que agrega na defesa de bancos de dados.** O sistema passa a ver ataques que nunca abrem uma conexão SQL: snapshot tornado público, restauração do banco com senha nova, exportação para o S3, grupo de segurança aberto para a internet, logs desligados. Nenhum log de auditoria de banco registra essas ações.

**5. Como encaixa na AWS (CDK).** Trecho sintetizado sem erros:

```python
dlq = sqs.Queue(self, "EventosDLQ", retention_period=Duration.days(14), enforce_ssl=True)
fila = sqs.Queue(self, "Eventos", visibility_timeout=Duration.seconds(120), enforce_ssl=True,
                 dead_letter_queue=sqs.DeadLetterQueue(max_receive_count=5, queue=dlq))

events.Rule(self, "PlanoDeControleDosBancos", event_pattern=events.EventPattern(
    source=["aws.rds", "aws.ec2", "aws.dynamodb", "aws.kms", "aws.cloudtrail"],
    detail_type=["AWS API Call via CloudTrail"],
    detail={"eventName": [
        "ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute", "AuthorizeSecurityGroupIngress",
        "ModifySecurityGroupRules", "ModifyDBInstance", "ModifyDBCluster", "ModifyDBParameterGroup",
        "ModifyDBClusterParameterGroup", "DeleteDBInstance", "DeleteDBCluster", "StartExportTask",
        "RestoreDBInstanceFromDBSnapshot",
        "UpdateContinuousBackups", "DeleteTable", "DisableKey", "ScheduleKeyDeletion",
        "StopLogging", "DeleteTrail"]}),
    targets=[targets.SqsQueue(fila)])

# Leitura de segredo é evento somente leitura: precisa do estado especial, que só o construto L1 expõe
events.CfnRule(self, "LeituraDeSegredos", state="ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS",
               event_pattern={"source": ["aws.secretsmanager"], "detail-type": ["AWS API Call via CloudTrail"],
                              "detail": {"eventName": ["GetSecretValue"]}},
               targets=[events.CfnRule.TargetProperty(arn=fila.queue_arn, id="fila")])

cloudtrail.Trail(self, "Trilha", bucket=bucket_da_trilha, is_multi_region_trail=True,
                 enable_file_validation=True)
```

### 1.4 Plano de dados nativo da AWS: CloudWatch Logs e Database Activity Streams

**1. O que é.** O RDS e o Aurora publicam os logs do motor no CloudWatch Logs. Um *subscription filter* empurra cada linha nova para uma função Lambda ou um stream. O *Database Activity Streams* (DAS) é outra coisa: um fluxo de atividade gerado pelo próprio serviço, cifrado com KMS e entregue num Kinesis, fora do alcance de quem administra o banco.

**2. Estado atual no código.** Não existe. Lido.

**3. Por que essa decisão.** A escolha depende do motor (Documentação):

- **RDS para PostgreSQL e para MySQL**: não têm DAS. O caminho é `pgaudit` ou o plugin de auditoria, publicado no CloudWatch Logs.
- **Aurora PostgreSQL, Aurora MySQL, RDS para Oracle e para SQL Server**: têm DAS. Use quando a separação de funções importar, porque o DBA não consegue desligar o fluxo por SQL, e desligar pela API deixa rastro no CloudTrail.

O que se perde com o DAS: ele exige um Kinesis, que tem custo fixo, e o consumidor precisa decifrar os registros com a chave KMS. O modo síncrono, que garante que nenhuma atividade se perde, só existe no Aurora PostgreSQL e acrescenta latência a cada comando.

**4. O que agrega na defesa de bancos de dados.** Uma trilha que o atacante com acesso de administrador do banco não apaga com um comando SQL. É a propriedade que define um DAM.

**5. Como encaixa na AWS (CDK).** Para o caminho de logs, sintetizado sem erros:

```python
grupo = logs.LogGroup.from_log_group_name(self, "LogsDoPostgres", "/aws/rds/instance/banco-lab/postgresql")
logs.SubscriptionFilter(self, "LinhasDeAuditoria", log_group=grupo,
                        destination=destinos.LambdaDestination(normalizador),
                        filter_pattern=logs.FilterPattern.any_term("AUDIT:", "FATAL:", "connection authorized"))
```

O DAS é ligado pela API `StartActivityStream`. No CDK isso fica num `AwsCustomResource`, porque não há construto de alto nível para ele.

### 1.5 Entrega confiável: fila, idempotência e dois relógios

**1. O que é.** Três ideias que andam juntas:

- **Fila e contrapressão.** Hoje a API grava no banco dentro da requisição. Com uma fila no meio, a API só valida e enfileira, e um consumidor grava no ritmo que o banco aguenta. Contrapressão é o sistema lento avisar o rápido para desacelerar (um `429` com `Retry-After`) em vez de cair.
- **Idempotência.** Redes falham, então todo coletor reenvia. O servidor precisa reconhecer o que já recebeu.
- **Dois relógios.** Todo evento tem a hora em que aconteceu e a hora em que chegou. Elas diferem, às vezes por horas.

**2. Estado atual no código.**

- A gravação é síncrona e sem limite de taxa (`api/app/ingestao.py:123`). Medi cerca de 20 mil eventos por segundo com um único cliente de teste, no mesmo processo e sem rede. Executado.
- Não há chave de idempotência. Um lote de 11 eventos reenviado virou 22 documentos e um incidente falso. Executado.
- `ocorrido_em` é aceito sem comparação com o relógio do servidor (`api/app/ingestao.py:54`). A API gravou eventos datados de 1999 e de 2027. Executado.
- `insert_many(ordered=True)` deixa o lote pela metade se falhar no meio, e o reenvio duplica a primeira metade. Lido.

**3. Por que essa decisão.**

- `POST /api/eventos` valida, autentica, calcula o hash, enfileira e responde `202 Accepted`.
- Cada evento ganha um identificador único. Quando a fonte tem um ID nativo (o `eventID` do CloudTrail, o número de sequência do Kinesis), use-o. Quando não tem, use `(coletor, lote_id, posição)`, com o `lote_id` escolhido pelo coletor e repetido no reenvio. Um índice único no MongoDB faz o resto. Testei: o reenvio gravou 0 documentos.
- Guarde os dois relógios. Marque como suspeito, em vez de aceitar em silêncio, o evento com data mais de 5 minutos no futuro ou mais antiga que a retenção.
- Limite de taxa por credencial de coletor.

Não use o hash do conteúdo como identificador. Dois eventos legítimos podem ser idênticos byte a byte, como duas linhas iguais de firewall no mesmo segundo, e um deles sumiria.

O que se perde: `202` significa "aceito, ainda não gravado". O coletor deixa de ter a confirmação de gravação. Por isso a fila precisa de uma fila de mensagens mortas (DLQ) e de um alarme sobre a idade da mensagem mais antiga.

**4. O que agrega na defesa de bancos de dados.** Um ataque gera um pico de log exatamente quando a evidência mais importa. Com a fila, o pico vira atraso, não perda. Com idempotência, contagens de falha de login deixam de inflar. Com os dois relógios, um coletor não consegue esconder eventos no passado nem plantá-los no futuro.

**5. Como encaixa na AWS (CDK).** No laboratório, SQS com DLQ, que praticamente não custa. Em produção, Kinesis Data Streams, que guarda os eventos por dias e permite reprocessar o passado com uma regra nova. A comparação completa está em 5.3. Os alarmes, sintetizados sem erros:

```python
dlq.metric_approximate_number_of_messages_visible().create_alarm(
    self, "DlqComMensagens", threshold=1, evaluation_periods=1)
fila.metric_approximate_age_of_oldest_message().create_alarm(
    self, "FilaAtrasada", threshold=300, evaluation_periods=3)
```

## Pilar 2. Motor de detecção

Antes de escrever regras de banco, o motor precisa de quatro consertos de base (2.1 e 2.2). Sem eles, cada regra nova herda os mesmos defeitos da regra 15.

### 2.1 Disparar pela chegada, medir pelo tempo do evento

**1. O que é.** Uma regra de janela diz "N coisas em T minutos". Falta dizer T minutos contados a partir de quê. Há duas respostas possíveis:

- **Janela presa ao relógio do servidor**: "os últimos 10 minutos a partir de agora". É o que o motor faz.
- **Janela presa ao evento**: "os 10 minutos antes deste logon bem-sucedido". A pergunta não depende de quando o motor rodou.

Um *checkpoint* é uma marca gravada que diz até onde o motor já processou. Ao voltar de uma parada, ele continua dali.

**2. Estado atual no código.** `_forca_bruta_com_sucesso` filtra `ocorrido_em` entre `agora - janela` e `agora` (`api/app/motor.py:52`) e soma falhas e sucessos do grupo, sem olhar a ordem (`api/app/motor.py:56`). O laço roda a cada 30 s sem guardar posição (`api/app/main.py:22`). Três consequências, todas executadas:

- O cenário de ataque entregue com 15 minutos de atraso não gerou alerta. Os mesmos dados geram alerta se o motor for chamado com o relógio 15 minutos atrás.
- Um logon legítimo às 03:15:07, seguido de 20 falhas de outra conta a partir das 03:16:07, gerou um alerta `CRITICA` de "força bruta seguida de logon bem-sucedido".
- Se o motor ficar parado mais que a janela, os eventos do intervalo nunca são avaliados. O freio de orçamento do stack, que desliga a EC2, produz exatamente essa situação.

**3. Por que essa decisão.** O gatilho passa a ser a chegada de um evento interessante, e a janela olha para trás a partir da hora dele:

1. Busque os logons bem-sucedidos que chegaram depois do checkpoint, com dois minutos de sobreposição.
2. Para cada um, conte as falhas do mesmo IP contra o mesmo ativo nos 10 minutos anteriores ao horário dele.
3. Pare de contar ao atingir o limiar.
4. Avance o checkpoint.

```python
SOBREPOSICAO = timedelta(minutes=2)   # cobre lotes gravados fora de ordem; a chave única de 2.2 absorve a repetição

def detectar(regra) -> int:
    janela = timedelta(minutes=regra["janela_min"])
    ponto = estado.find_one({"_id": "regra15"})["checkpoint"]
    criados, visto = 0, ponto
    novos = eventos.find({"fonte.tipo": "autenticacao", "dados.evento_id": regra["evento_sucesso"],
                          "recebido_em": {"$gt": ponto - SOBREPOSICAO},
                          "rede.ip_origem": {"$ne": None}}).sort("recebido_em", 1)
    for s in novos:
        visto = max(visto, s["recebido_em"])
        chave = {"organizacao_id": s["organizacao_id"], "rede.ip_origem": s["rede"]["ip_origem"],
                 "ativo_id": s.get("ativo_id")}
        falhas_antes = chave | {"dados.evento_id": regra["evento_falha"],
                                "ocorrido_em": {"$gte": s["ocorrido_em"] - janela, "$lt": s["ocorrido_em"]}}
        # limit: para de contar no limiar, então o custo não cresce com o tamanho do ataque
        if eventos.count_documents(falhas_antes, limit=regra["limiar_falhas"]) < regra["limiar_falhas"]:
            continue
        criados += abrir_alerta(regra, chave, s, falhas_antes)        # ver 2.2
    estado.update_one({"_id": "regra15", "checkpoint": {"$lt": visto}}, {"$set": {"checkpoint": visto}})
    return criados
```

Rodei esse desenho no MongoDB 8.0 real contra os mesmos cenários:

| Cenário | Motor atual | Desenho proposto |
|---|---|---|
| Ataque normal | 1 alerta | 1 alerta, 38 evidências |
| Entregue com 15 min de atraso | 0 alertas | 1 alerta |
| Motor parado por 3 horas | 0 alertas | 1 alerta |
| Sucesso antes das falhas | 1 falso positivo crítico | 0 alertas |
| 900 mil falhas na janela | o ciclo inteiro falha | 1 alerta em 0,004 s |

Por que a sobreposição: um checkpoint por horário tem uma armadilha. Duas réplicas da API podem gravar lotes com horários fora de ordem, e um lote com horário anterior, gravado um instante depois de o checkpoint avançar, seria pulado para sempre. Voltar dois minutos a cada ciclo cobre esse caso, e reprocessar não cria alerta repetido por causa da chave única de 2.2.

O que se perde: uma consulta por logon recém-chegado, o que é aceitável enquanto o volume for de laboratório. São necessários dois índices novos: `{fonte.tipo, dados.evento_id, recebido_em}` para o gatilho e `{organizacao_id, rede.ip_origem, ativo_id, dados.evento_id, ocorrido_em}` para a contagem. O índice TTL de `recebido_em` que já existe não serve para o gatilho, porque é parcial (`db/mongo/01_init.js:44`).

**4. O que agrega na defesa de bancos de dados.** Logs de banco chegam atrasados com frequência: o CloudWatch agrupa, o coletor reinicia, a rede cai. Uma força bruta contra um PostgreSQL passa a ser detectada mesmo que o log demore uma hora, e o usuário que errou a senha depois de entrar deixa de virar incidente crítico.

**5. Como encaixa na AWS (CDK).** No laboratório, é o mesmo processo de hoje com o checkpoint no banco. Em produção, quando a ingestão for um Kinesis, a contagem sai do banco e vai para o consumidor do stream: uma função Lambda com janela fixa de até 15 minutos, ou o Managed Service for Apache Flink quando houver sequências e janelas deslizantes. O checkpoint passa a ser a posição no stream, que o serviço guarda para você.

### 2.2 Limites, isolamento e deduplicação atômica

**1. O que é.** Quatro proteções para o motor não cair nem se repetir:

- **Limite de memória**: nenhuma consulta pode crescer junto com o ataque.
- **Isolamento**: a falha de uma regra ou de um cliente não derruba os outros.
- **Deduplicação atômica**: "já existe alerta para isto?" e "crie o alerta" precisam ser uma operação só.
- **Agrupamento**: o mesmo ataque, se continuar, alimenta o incidente já aberto.

**2. Estado atual no código.**

- O `$group` acumula o `_id` de todos os eventos com `$push` e só corta para 100 depois, em Python (`api/app/motor.py:60` e `:103`). O documento de um grupo não pode passar de 16 MB. Com 700 mil falhas o ciclo roda em 2,2 s. Com 900 mil ele falha. Executado.
- O pipeline é um só para todos os clientes, e a exceção só é capturada no laço externo (`api/app/main.py:34`). Um cliente barulhento, ou uma chave de coletor vazada, deixa todos sem detecção enquanto os eventos estiverem na janela. Como `ocorrido_em` aceita datas futuras, esses eventos podem ser plantados com hora marcada (inferência a partir do código, não testada).
- A deduplicação é um `find_one` seguido de `insert_one` (`api/app/motor.py:87` e `:110`). Com dois processos largando juntos, os dois passaram pela verificação em 12 de 12 tentativas, e cada alerta virou um incidente. O `UNIQUE` de `alerta_origem_id` só protege contra promover o mesmo alerta duas vezes. Executado.
- Passada a janela, o mesmo ataque gera outro alerta. 25 minutos de ataque produziram dois incidentes abertos. Executado.
- `regra["condicao"]["janela_min"]` é lido fora de qualquer `try` (`api/app/motor.py:83`). Uma regra sem esse campo derruba o ciclo de todas. Lido.
- O alerta de cliente sem política de SLA fica `SEM_SLA` e some num log (`api/app/motor.py:133`). Lido.

**3. Por que essa decisão.**

- Troque `$push` por `$lastN`, que existe desde o MongoDB 5.2 e guarda só os N últimos. Com os mesmos 900 mil eventos, o pipeline atual com essa única troca rodou em 1,5 s.
- Um `try` por regra e por cliente, com tempo máximo por ciclo.
- Valide a regra ao salvá-la, com um modelo Pydantic por tipo de condição, em vez de descobrir o erro em produção.
- Dê a cada alerta uma chave determinística, calculada de regra, cliente, entidade e balde de tempo, e crie um índice único nela. A corrida deixa de existir: o banco aceita um e recusa o outro.
- Ao promover, procure um incidente aberto para a mesma regra e a mesma entidade. Se existir, anexe as evidências novas e registre no histórico.
- Cliente sem política de SLA usa um SLA padrão do provedor e gera aviso. Um alerta crítico nunca deve morrer por falta de cadastro.

```python
alertas.create_index([("chave_dedup", 1)], unique=True)

def abrir_alerta(regra, chave, sucesso, falhas_antes) -> int:
    balde = int(sucesso["ocorrido_em"].timestamp() // (regra["janela_min"] * 60))
    org, ip, ativo = chave["organizacao_id"], chave["rede.ip_origem"], chave["ativo_id"]
    evidencias = [d["_id"] for d in eventos.find(falhas_antes, {"_id": 1}).sort("ocorrido_em", -1).limit(99)]
    try:
        alertas.insert_one({"chave_dedup": sha256(f'{regra["id"]}|{org}|{ip}|{ativo}|{balde}'),
                            "regra_id": regra["id"], "organizacao_id": org, "ip_origem": ip, "ativo_id": ativo,
                            "criado_em": datetime.now(timezone.utc),
                            "eventos_ids": evidencias + [sucesso["_id"]]})
        return 1
    except DuplicateKeyError:
        return 0        # outro motor, ou outro ciclo, já abriu este alerta
```

Com esse índice, dois processos largando juntos produziram exatamente um alerta em 12 de 12 tentativas.

O que se perde: o balde de tempo tem fronteira. Dois sucessos em lados opostos dela geram dois alertas. É o agrupamento por incidente que resolve isso, não a chave.

**4. O que agrega na defesa de bancos de dados.** Ataques a banco são barulhentos por natureza: uma força bruta ou um dump geram centenas de milhares de eventos. O detector deixa de falhar justamente no caso mais grave, e um cliente comprometido deixa de cegar os outros.

**5. Como encaixa na AWS (CDK).** Dois alarmes do CloudWatch cobrem o que hoje falha em silêncio: "ciclos com erro maior que zero" e "idade do checkpoint maior que X minutos". As métricas saem do log estruturado descrito em 5.8.

### 2.3 Primitivas de detecção declarativas

**1. O que é.** Em vez de uma função Python para cada regra, um conjunto pequeno de verbos parametrizados. A regra vira dado: um JSON que escolhe o verbo e preenche os parâmetros. O projeto já aponta nessa direção com a coluna `regras_deteccao.condicao`.

**2. Estado atual no código.** `DETECTORES` tem uma entrada (`api/app/motor.py:70`), escolhida por `condicao.tipo` (`api/app/motor.py:79`). Lido.

**3. Por que essa decisão.** Oito primitivas cobrem quase tudo que este documento propõe:

| Primitiva | Pergunta que responde | Exemplo |
|---|---|---|
| `evento_unico` | Aconteceu um evento com estas características? | `DROP DATABASE`, snapshot tornado público |
| `limiar` | Mais de N eventos por chave na janela? | 20 falhas de login do mesmo IP |
| `distintos` | Mais de N valores diferentes de um campo? | Um IP tentando 15 usuários |
| `soma` | A soma de um campo passou de X? | Linhas lidas por um usuário em uma hora |
| `sequencia` | A aconteceu e depois B, na mesma chave? | Falhas e depois um sucesso |
| `ausencia` | A fonte ficou muda por T? | Banco monitorado parou de enviar auditoria |
| `primeira_vez` | Esta combinação nunca tinha aparecido? | Conta de aplicação vinda de um IP novo |
| `desvio` | O valor foge do histórico desta entidade? | Volume lido muito acima do normal |

`limiar`, `distintos` e `sequencia` correspondem às correlações `event_count`, `value_count` e `temporal` do formato aberto Sigma. Vale conhecer esse vocabulário antes de inventar outro.

Exemplo de regra de *password spraying* sobre o schema canônico:

```json
{"tipo": "distintos", "classe": 3002,
 "filtro": {"activity_id": 1, "status_id": 2},
 "agrupar_por": ["organizacao_id", "src_endpoint.ip", "dst_endpoint.uid"],
 "campo": "user.name", "minimo": 15, "janela_min": 10}
```

O que se perde: uma linguagem própria precisa de manutenção e tem expressividade limitada de propósito. A regra que não couber vira um detector Python registrado, como hoje.

**4. O que agrega na defesa de bancos de dados.** Escrever a regra de `GRANT` ou de `TRUNCATE` passa a levar minutos, e ela vale para todo banco que tenha parser.

**5. Como encaixa na AWS (CDK).** As regras `evento_unico` de plano de controle podem ser o próprio padrão do EventBridge, que filtra antes de qualquer computação. O padrão abaixo já seleciona o caso do snapshot público:

```python
events.Rule(self, "SnapshotPublico", event_pattern=events.EventPattern(
    source=["aws.rds"], detail_type=["AWS API Call via CloudTrail"],
    detail={"eventName": ["ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute"],
            "requestParameters": {"attributeName": ["restore"], "valuesToAdd": ["all"]}}),
    targets=[targets.SqsQueue(fila)])
```

### 2.4 Regras do plano de dados

**1. O que é.** O catálogo de ataques que acontecem dentro do banco, cada um traduzido para um sinal no log canônico e uma primitiva.

**2. Estado atual no código.** Uma regra, de RDP (`db/mysql/03_seed_demo.sql:39`). Lido.

**3. Por que essa decisão.** A ordem abaixo vai do sinal mais confiável para o mais ruidoso. Comece pelas regras de evento único: elas quase não erram.

| Ataque | Sinal | Primitiva | ATT&CK |
|---|---|---|---|
| Sabotagem de auditoria | `SET pgaudit.log = 'none'`, `ALTER SYSTEM`, `SET GLOBAL general_log = OFF`, `UNINSTALL PLUGIN`, `ALTER SERVER AUDIT … STATE = OFF`, `NOAUDIT` | `evento_unico` | T1562 |
| Fonte muda | O banco monitorado para de enviar eventos | `ausencia` | T1562 |
| Escalonamento de privilégio | `GRANT`, `ALTER ROLE … SUPERUSER`, `CREATE USER`, `grantRolesToUser`, `ALTER SERVER ROLE sysadmin ADD MEMBER` | `evento_unico` | T1098, T1136 |
| Sabotagem de schema | `DROP DATABASE`, `DROP TABLE`, `TRUNCATE` | `evento_unico` | T1485 |
| Execução no sistema operacional | `xp_cmdshell`, `COPY … FROM PROGRAM` | `evento_unico` | T1059, T1505.001 |
| Força bruta numa conta | Muitas falhas de login de um IP para um usuário, com ou sem sucesso depois | `limiar`, `sequencia` | T1110.001 |
| Password spraying | Um IP, muitas contas, poucas tentativas em cada | `distintos` | T1110.003 |
| Exfiltração em massa | Soma de linhas ou bytes por usuário; `SELECT *` sem `WHERE` em tabela sensível; `pg_dump`, `mysqldump` ou `mongodump` no nome da aplicação; `COPY … TO`, `INTO OUTFILE` | `soma`, `evento_unico` | T1213.006 |
| Reconhecimento | Conta de aplicação lendo `information_schema`, `pg_catalog`, `mysql.user`; muitas tabelas distintas | `distintos`, `primeira_vez` | Tática Discovery |
| Acesso fora do padrão | IP, aplicação cliente ou horário nunca vistos para aquela conta | `primeira_vez`, `desvio` | T1078 |

Duas observações. A regra de fonte muda é a mais importante da lista: não dá para detectar "a auditoria foi desligada" lendo uma auditoria que parou. Detecta-se pelo silêncio e pelo plano de controle. E a contagem de linhas depende da fonte: o `pgaudit` só a registra com `log_rows`, o DAS traz `rowCount`, e o plugin do MariaDB não traz nada.

**4. O que agrega na defesa de bancos de dados.** É a lista do que um DAM precisa pegar. As cinco primeiras linhas são determinísticas e já cobrem o que mais dói num incidente real: alguém se dá privilégio, apaga dados ou desliga a auditoria.

**5. Como encaixa na AWS (CDK).** Estas regras rodam no motor, não em serviço da AWS. A integração é na saída: cada achado é publicado num barramento do EventBridge (4.1) e importado no Security Hub (5.7).

### 2.5 Injeção de SQL e NoSQL pelo comportamento

**1. O que é.** Injeção de SQL acontece quando um texto digitado pelo usuário vira parte do comando enviado ao banco. A defesa clássica olha a requisição HTTP procurando padrões. A detecção comportamental olha o outro lado: o banco passa a receber consultas que a aplicação nunca fez.

**2. Estado atual no código.** Não há nada parecido no motor. Um ponto positivo: o próprio Iosephus usa parâmetros em todas as consultas, então o risco de injeção nele é baixo. Lido.

**3. Por que essa decisão.** Quatro sinais, do mais forte ao mais fraco:

- **Modelo de consulta novo.** Tire os literais de cada consulta e fique com o molde. Uma conta de aplicação tem um conjunto pequeno e estável de moldes. Um molde novo é suspeito, e um molde novo que toca tabela de catálogo é quase certeza.
- **Rajada de erros de sintaxe** vindos da conta da aplicação (SQLSTATE 42601 no PostgreSQL, erro 1064 no MySQL). Quem injeta às cegas erra muito antes de acertar.
- **Leitura de catálogo** pela conta da aplicação.
- **Funções de atraso e comandos empilhados**: `pg_sleep`, `SLEEP`, `BENCHMARK`, `WAITFOR DELAY`.

No MongoDB os sinais equivalentes são `$where` e `$function`, `$regex` em campo de senha, e operadores como `$ne` e `$gt` onde a aplicação sempre mandou texto.

```python
import re

def modelo(sql: str) -> str:
    """Consultas iguais com valores diferentes viram o mesmo modelo."""
    s = re.sub(r"'(?:[^']|'')*'", "?", sql)                 # literais de texto
    s = re.sub(r"\b\d+(?:\.\d+)?\b", "?", s)                 # números
    s = re.sub(r"\(\s*\?(?:\s*,\s*\?)*\s*\)", "(?)", s)      # listas IN (…)
    return re.sub(r"\s+", " ", s).strip().lower()
```

Com essa função, `WHERE id = 42` e `WHERE id = 7781` dão o mesmo modelo, e `WHERE id = 42 UNION SELECT usename, passwd FROM pg_shadow` dá outro.

O que se perde:

- Expressão regular é frágil para SQL. Sirva-se dela para aprender e troque por um parser de verdade (`sqlglot`, ou `pglast` para PostgreSQL).
- Toda versão nova da aplicação traz moldes novos. Sem um período de aprendizado depois de cada deploy, a regra vira ruído.
- Registrar o texto completo das consultas põe dados pessoais no log. Decida o que mascarar antes de ligar `pgaudit.log_parameter`.

**4. O que agrega na defesa de bancos de dados.** Pega a injeção que passou pelo WAF, a que veio de dentro da rede e a que entrou por um serviço interno sem WAF nenhum.

**5. Como encaixa na AWS (CDK).** O AWS WAF, com o grupo de regras gerenciado de SQL injection no ALB ou no API Gateway, é a camada de prevenção na borda HTTP. A detecção comportamental é a camada do banco. Os logs do WAF vão para o S3 por Firehose, e o motor pode cruzar o IP bloqueado na borda com a consulta estranha no banco.

### 2.6 Regras do plano de controle na AWS

**1. O que é.** O catálogo de ataques feitos pela API da AWS, sem abrir conexão com o banco.

**2. Estado atual no código.** Não existe. Lido.

**3. Por que essa decisão.** Quase todas as linhas são `evento_unico` sobre eventos do CloudTrail, e determinísticas, o que as torna as melhores candidatas a resposta automática no Pilar 4. A exceção é a última, que depende de linha de base.

| Evento | Condição | Por que importa | ATT&CK |
|---|---|---|---|
| `ModifyDBSnapshotAttribute`, `ModifyDBClusterSnapshotAttribute` | `attributeName = restore` e `valuesToAdd` contém `all`, ou uma conta fora da sua lista | Qualquer conta AWS restaura o banco inteiro | T1537 |
| `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules` | `0.0.0.0/0` ou `::/0` numa faixa que inclua 3306, 5432, 1433, 1521 ou 27017 | Banco exposto à internet | T1562.007 |
| `ModifyDBInstance`, `ModifyDBCluster` | `publiclyAccessible = true`; `backupRetentionPeriod = 0`; `deletionProtection = false`; `masterUserPassword` presente; `disableLogTypes` preenchido | Exposição, perda de recuperação, tomada da conta mestre, cegueira | T1562.008, T1490, T1098 |
| `ModifyDBParameterGroup`, `ModifyDBClusterParameterGroup` | Parâmetros de auditoria ou de TLS: `pgaudit.log`, `log_statement`, `server_audit_logging`, `rds.force_ssl`, `require_secure_transport` | Desliga a auditoria ou a criptografia em trânsito | T1562 |
| `RestoreDBInstanceFromDBSnapshot`, `StartExportTask`, `CopyDBSnapshot` | Principal incomum, ou destino em outra conta ou região | Cópia do banco fora do alcance da auditoria SQL | T1537, T1213.006 |
| `DeleteDBInstance`, `DeleteDBCluster` | `skipFinalSnapshot = true` | Destruição sem volta | T1485 |
| `GetSecretValue` | Segredo de banco lido por principal ou IP novos | A credencial saiu do cofre | T1555.006 |
| `StopLogging`, `DeleteTrail`, `DisableKey`, `ScheduleKeyDeletion` | Qualquer ocorrência fora de uma janela de mudança | Cegar o registro, ou tornar o banco ilegível | T1562.008, T1485 |
| DynamoDB: `UpdateContinuousBackups`, `DeleteBackup`, `DeleteTable`, `ExportTableToPointInTime` | Desligar a recuperação pontual, apagar, exportar | Perda de recuperação e exfiltração | T1490, T1485 |
| Qualquer chamada | Rajada de `AccessDenied` de um mesmo principal; chave de acesso usada de IP, região ou agente nunca vistos | Credencial IAM roubada sendo testada ou usada | T1078.004 |

Três correções ao que costuma constar em listas desse tipo:

- **"Desativar a criptografia" do RDS não existe como evento.** A criptografia em repouso não pode ser desligada numa instância existente. Os ataques reais são outros: desligar a exigência de TLS no grupo de parâmetros, criar uma instância nova sem criptografia, ou desabilitar a chave KMS, o que torna o banco ilegível.
- **A autenticação IAM no banco não aparece no CloudTrail.** O token é gerado localmente, por assinatura. O login aparece no log do banco e no GuardDuty RDS Protection.
- **Um grupo de segurança aberto só é um problema se estiver ligado a um banco.** A regra precisa enriquecer o evento com essa informação, senão vira ruído.

A última linha da tabela também é coberta, em parte, pelos achados de credencial anômala do GuardDuty, que entram no motor como fonte (5.7).

**4. O que agrega na defesa de bancos de dados.** Os vazamentos de banco mais comuns na nuvem acontecem aqui: um snapshot público ou uma porta aberta. Nenhum log de auditoria SQL registra isso.

**5. Como encaixa na AWS (CDK).** A regra do EventBridge de 1.3 entrega os eventos. Para várias linhas da tabela (snapshot público, instância pública, porta aberta) existe também uma regra gerenciada do AWS Config ou um controle do Security Hub que avalia o estado do recurso. O EventBridge diz "alguém acabou de fazer isso" e o Config diz "isso está assim agora". Os dois se complementam.

### 2.7 Linha de base estatística

**1. O que é.** Uma linha de base é a descrição do comportamento normal de cada entidade, aprendida dos dados. Uma anomalia é um desvio grande em relação a ela. Três ferramentas simples resolvem a maior parte:

- **Conjuntos de "já visto"**: os IPs, aplicações e tabelas que cada conta já usou.
- **Mediana e desvio absoluto mediano (MAD)**: uma medida de "quão longe do normal" que não se deixa distorcer por um único pico, ao contrário da média com desvio padrão.
- **Perfil por hora da semana**: 168 caixinhas, porque segunda às 10h e domingo às 3h têm normais diferentes.

**2. Estado atual no código.** Nenhum estado histórico. O único limiar é um número fixo no seed (`limiar_falhas: 20`), igual para todos os clientes. Lido.

**3. Por que essa decisão.** Comece pelos três detectores que um analista consegue entender ao ler o alerta: primeira vez, desvio de volume e modelo de consulta novo.

```python
from statistics import median

def desvio_robusto(valor: float, historico: list[float]) -> float:
    """Quantos 'desvios' o valor está acima do normal desta entidade. Acima de ~3,5 é anômalo."""
    if len(historico) < 30:
        return 0.0                              # pouca amostra: não opina
    m = median(historico)
    mad = median(abs(x - m) for x in historico) or 1.0
    return 0.6745 * (valor - m) / mad
```

Regras de uso, que importam mais que a fórmula:

- Período de aprendizado em silêncio, de duas semanas por exemplo, antes de qualquer alerta.
- Amostra mínima. Sem dados suficientes, o detector não opina.
- Anomalia estatística nunca dispara contenção automática. Ela chama um humano.
- O analista marca falso positivo, e isso ajusta o perfil.

O que se perde: partida a frio, sazonalidade (fechamento de mês parece exfiltração) e envenenamento lento, em que um atacante paciente aumenta o volume aos poucos até o anormal virar normal. Modelos de aprendizado de máquina ficam para quando houver dados e uma medida de precisão. Antes disso só acrescentam um alerta que ninguém sabe explicar.

**4. O que agrega na defesa de bancos de dados.** Pega o que não tem assinatura: a credencial válida usada de um jeito anormal. É o caso do funcionário mal-intencionado e da senha roubada.

**5. Como encaixa na AWS (CDK).** Os perfis cabem numa tabela do DynamoDB, que tem expiração nativa por item, ou no próprio MongoDB. O histórico longo sai do arquivo no S3, consultado com Athena. Para logins em Aurora e nos RDS suportados, o GuardDuty RDS Protection já faz essa linha de base. Consuma os achados dele em vez de refazer o trabalho.

### 2.8 MITRE ATT&CK e detecção como código

**1. O que é.** O ATT&CK é um catálogo público de táticas (o objetivo do atacante) e técnicas (como ele chega lá). Detecção como código é tratar a regra como software: versionada, revisada, e acompanhada de testes que provam que ela dispara quando deve e fica quieta quando deve.

**2. Estado atual no código.** `tecnica_mitre` guarda uma técnica só (`db/mysql/01_schema.sql:104`). A regra vive no banco, sem rota para editá-la e sem histórico de mudança, embora a permissão `regra.editar` exista. Dois pontos bons: o alerta copia `id` e `versao` da regra (`api/app/motor.py:95`), e o `simular_ataque.py` já é o embrião de um teste de detecção. Lido.

**3. Por que essa decisão.**

- As regras passam a morar em arquivos no repositório e são carregadas no banco por migração. Toda mudança passa por revisão.
- Cada regra tem ao menos um cenário positivo e um negativo no CI. Os cenários que quebraram o motor nesta auditoria (atraso, ordem invertida, reenvio) viram testes permanentes.
- A regra passa a ter uma lista de técnicas e a tática.

O que se perde: o ATT&CK tem pouca granularidade para banco de dados. A subtécnica *Databases* (T1213.006) é recente. Mapeie o que couber e não force o resto.

**4. O que agrega na defesa de bancos de dados.** Uma regra não quebra em silêncio numa refatoração, e você consegue mostrar ao cliente quais táticas estão cobertas.

**5. Como encaixa na AWS (CDK).** Nenhum recurso novo. Na exportação para o Security Hub, o tipo do achado e as técnicas vão nos campos do formato ASFF (5.7).

## Pilar 3. Cadeia de custódia

A pergunta deste pilar: se alguém com acesso elevado quiser alterar ou apagar um rastro, o que o impede e o que denuncia? A resposta depende de qual acesso ele tem.

| Quem ataca | O que consegue hoje | O que passa a conseguir com este pilar |
|---|---|---|
| Tem a credencial da API (`app_soc` nos dois bancos) | Apaga evento e evidência pelo TTL (C1). Altera IP, horário e usuário sem quebrar o selo (C2). Reescreve evento ainda não promovido (C3). Forja histórico e evidência (C5). Reescreve o incidente (C6). Vira ADMIN (C4) | Só acrescenta. Não altera nem apaga. Ainda pode gravar um registro falso novo, mas não retroativo |
| É root de um dos bancos | No MongoDB: a troca de `bruto` numa evidência é denunciada pelo hash guardado no MySQL, mas metadados e eventos que não viraram evidência mudam sem deixar sinal. No MySQL: apaga ou reescreve incidentes, evidências e histórico, e nada denuncia | Qualquer mudança em dado já ancorado diverge do checkpoint assinado que está fora da máquina |
| É root na máquina | Tem os dois bancos e todos os segredos. Reescreve log e hash juntos, sem deixar vestígio | O mesmo que acima. Pode parar de emitir checkpoints, e isso aparece como lacuna |
| Administra a conta AWS | Termina a instância e tudo desaparece, porque não há cópia | Não consegue apagar o arquivo durante a retenção. Com conta de arquivo separada, nem alcança o bucket |

O limite que permanece, em qualquer desenho: quem controla a aplicação consegue gravar mentiras novas, e elas saem assinadas. A cadeia prova que o registro não mudou desde que chegou. Ela não prova que a origem disse a verdade.

### 3.1 Fechar os furos atuais sem criptografia nova

**1. O que é.** Menor privilégio significa dar a cada conta só as ações de que ela precisa. Uma coleção *só de acréscimo* aceita inserções e mais nada. A lição desta auditoria é que permissão de alterar equivale a permissão de destruir sempre que a retenção depende de um campo que pode ser alterado.

**2. Estado atual no código.** A role tem `update` em `eventos` (`db/mongo/01_init.js:14`) porque o motor precisa marcar `preservado: true` (`api/app/motor.py:201`). O índice TTL só apaga documentos com `preservado: false` (`db/mongo/01_init.js:44`). Juntando as duas coisas, a conta da API marca `preservado: false`, põe `recebido_em` no ano 2000 e o próprio MongoDB apaga. O README afirma que a API não consegue apagar nem alterar evidência. Para o MongoDB isso não se sustenta. Executado.

**3. Por que essa decisão.** Separar estruturalmente, em vez de confiar num campo:

- `eventos`: a role fica com `find` e `insert`. O TTL passa a valer para todos os documentos, sem filtro.
- `evidencias`: coleção nova, só de acréscimo e sem TTL. Na promoção, cada evento usado é copiado para ela.
- `alertas`: continua com `update`, porque o status muda e alerta não é evidência.

```javascript
db.createRole({ role: "iosephus_app", roles: [], privileges: [
  { resource: { db: "iosephus", collection: "eventos" },            actions: ["find", "insert"] },
  { resource: { db: "iosephus", collection: "evidencias" },         actions: ["find", "insert"] },
  { resource: { db: "iosephus", collection: "alertas" },            actions: ["find", "insert", "update"] },
  { resource: { db: "iosephus", collection: "indicadores_ameaca" }, actions: ["find"] } ] });
db.eventos.createIndex({ recebido_em: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 180 });
db.evidencias.createIndex({ alerta_id: 1, evento_id: 1 }, { unique: true });
```

Testei essa role no MongoDB 8.0: o `update` em `eventos` e o truque do TTL são negados (erro 13), a cópia para `evidencias` passa, e `update` e `delete` na evidência são negados.

A cópia acontece antes do `COMMIT` no MySQL. Como o índice é único, repetir a cópia só gera um erro de chave duplicada, que o código ignora, e a reconciliação que já existe continua valendo.

O que se perde: a evidência ocupa espaço duas vezes, o que é pouco (no máximo 100 eventos por alerta). E num banco já existente a troca exige uma migração única, feita por um administrador: copiar para `evidencias` os eventos hoje marcados como `preservado`, e remover o índice TTL antigo antes de criar o novo, porque o MongoDB recusa dois índices com a mesma chave e opções diferentes.

**4. O que agrega na defesa de bancos de dados.** A credencial que fica exposta na aplicação deixa de ser capaz de destruir ou alterar prova. É a correção de maior efeito por linha de código deste documento.

**5. Como encaixa na AWS (CDK).** A mesma ideia reaparece no S3: a retenção passa a ser uma política do bucket (3.6), e a role da aplicação recebe só `s3:PutObject`, sem nenhuma permissão de apagar.

### 3.2 Hash canônico do evento inteiro

**1. O que é.** Uma função de hash transforma qualquer texto num número de tamanho fixo. No SHA-256, mudar uma letra muda o resultado inteiro, e não há jeito prático de achar outro texto com o mesmo resultado. Para usar hash em dados estruturados falta uma peça: a *serialização canônica*. O mesmo conteúdo precisa virar sempre os mesmos bytes, com chaves em ordem fixa, sem espaços e com datas num formato só. Sem isso, dois JSON iguais com as chaves em ordem diferente dão hashes diferentes.

**2. Estado atual no código.** O hash é `sha256(e.bruto)` (`api/app/ingestao.py:119`), e `integridade()` compara só isso (`api/app/dominio.py:28`). O painel mostra `ocorrido_em`, `ip_origem` e `usuario_alvo`, que vêm de campos fora do hash (`api/app/incidentes.py:102`). O hash fica guardado ao lado do dado e não depende de segredo nenhum, então quem altera o dado recalcula o hash. Executado (C2 e C3).

**3. Por que essa decisão.** O hash passa a cobrir o documento inteiro como foi gravado: cliente, coletor, identificador, os dois horários, a fonte, os campos estruturados enviados pelo coletor e o bruto.

```python
import hashlib, json
from datetime import datetime, timezone

def canonico(obj) -> bytes:
    """Mesmo conteúdo, mesmos bytes: chaves ordenadas, sem espaços, datas em UTC."""
    def padrao(v):
        if isinstance(v, datetime):
            return v.astimezone(timezone.utc).isoformat(timespec="milliseconds")
        raise TypeError(type(v))
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=padrao).encode("utf-8")

def hash_evento(evento: dict) -> str:
    return hashlib.sha256(b"\x00" + canonico(evento)).hexdigest()
```

No teste, trocar só o IP de origem mudou o hash canônico, enquanto o `sha256(bruto)` continuou igual.

Uma exceção, para quando houver normalização no servidor (1.2), evita dor depois: o que um parser deriva do bruto fica fora do hash, com a versão do parser gravada ao lado. Se entrasse, toda melhoria de parser invalidaria os hashes antigos. O verificador refaz a derivação a partir do bruto.

O que se perde: um pouco de CPU na ingestão, e a obrigação de nunca mudar a função `canonico` sem versioná-la, porque ela passa a fazer parte da prova.

**4. O que agrega na defesa de bancos de dados.** O selo de integridade passa a cobrir o que o analista lê. Numa investigação de banco, o IP de origem e o horário costumam ser a prova mais importante.

**5. Como encaixa na AWS (CDK).** Nenhum recurso. Ao arquivar no S3, envie o objeto com `ChecksumAlgorithm="SHA256"`: o S3 confere o conteúdo na chegada e guarda esse valor, que vira um segundo hash mantido por alguém que não é você.

### 3.3 Histórico encadeado e regras dentro do banco

**1. O que é.** Numa *cadeia de hashes*, cada linha guarda o hash da linha anterior. Alterar ou remover uma linha quebra todas as seguintes. Uma *regra dentro do banco* (gatilho, `CHECK`, permissão por coluna) vale para qualquer cliente que se conecte, não só para o código Python.

**2. Estado atual no código.**

- A aplicação escolhe a data e o autor de cada linha de `incidente_historico` (`db/mysql/01_schema.sql:163`). Executado (C5).
- Nada liga uma linha à outra. Um root apaga ou altera sem deixar marca. Lido.
- A máquina de estados existe só em Python (`api/app/dominio.py:16`). Pelo banco, a conta da API volta um incidente para `ABERTO` ou o troca de cliente. Executado (C6).
- Uma conta só serve a API, o motor e a CLI, e ela tem `UPDATE (senha_hash)` (`db/mysql/02_usuario_app.sh:31`). Executado (C4).

**3. Por que essa decisão.** Quatro mudanças, todas testadas no MySQL 8.4.13.

Um gatilho fixa a data e calcula o elo. A aplicação continua fazendo o mesmo `INSERT`:

```sql
ALTER TABLE incidente_historico
  ADD COLUMN hash_anterior CHAR(64) NOT NULL DEFAULT '',
  ADD COLUMN hash_linha    CHAR(64) NOT NULL DEFAULT '';

CREATE TRIGGER historico_encadeia BEFORE INSERT ON incidente_historico FOR EACH ROW
BEGIN
  DECLARE anterior CHAR(64) DEFAULT NULL;
  DECLARE trava INT UNSIGNED;
  DECLARE CONTINUE HANDLER FOR NOT FOUND SET anterior = NULL;
  SELECT id INTO trava FROM incidentes WHERE id = NEW.incidente_id FOR UPDATE;   -- uma linha por vez, por incidente
  SELECT hash_linha INTO anterior FROM incidente_historico
   WHERE incidente_id = NEW.incidente_id ORDER BY id DESC LIMIT 1;
  SET NEW.registrado_em = UTC_TIMESTAMP();                                        -- a API não escolhe a data
  SET NEW.hash_anterior = COALESCE(anterior, REPEAT('0', 64));
  SET NEW.hash_linha = SHA2(CONCAT_WS('|', NEW.hash_anterior, NEW.incidente_id, NEW.usuario_id,
        COALESCE(NEW.status_anterior, ''), NEW.status_novo, HEX(COALESCE(NEW.comentario, '')),
        DATE_FORMAT(NEW.registrado_em, '%Y-%m-%dT%H:%i:%s')), 256);
END
```

Outro gatilho leva a máquina de estados para o banco:

```sql
CREATE TRIGGER incidentes_so_avanca BEFORE UPDATE ON incidentes FOR EACH ROW
BEGIN
  IF NEW.organizacao_id <> OLD.organizacao_id OR NEW.aberto_em <> OLD.aberto_em
     OR NOT (NEW.alerta_origem_id <=> OLD.alerta_origem_id) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'incidentes: organizacao, origem e abertura sao imutaveis';
  END IF;
  IF NEW.status + 0 < OLD.status + 0 THEN          -- ENUM comparado pela posição
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'incidentes: o status so avanca';
  END IF;
END
```

As permissões descem ao nível da coluna, e a conta única vira três:

```sql
GRANT UPDATE (status, analista_id, primeira_resposta_em, encerrado_em) ON iosephus.incidentes TO 'ios_painel'@'%';
```

| Conta | Quem usa | O que pode |
|---|---|---|
| `ios_painel` | A API | Ler; `INSERT` no histórico; `UPDATE` só nas quatro colunas acima |
| `ios_motor` | O motor | Ler as tabelas de apoio; `INSERT` em incidentes, evidências, ativos do incidente e histórico |
| `ios_cli` | Um operador humano | `UPDATE (senha_hash)`. A credencial não existe no container da API |

Resultados do teste: a API pediu a data 2020-01-01 e o banco gravou 2026. A cadeia conferiu num verificador Python fora do banco. Depois de um `UPDATE` direto num comentário, ou da remoção de uma linha, a verificação falhou. Voltar o status e trocar a organização foram negados (erro 1644), e alterar severidade ou título com a conta do painel foi negado (erro 1143).

O verificador, para rodar fora do banco:

```python
def historico_integro(linhas) -> bool:      # linhas de um incidente, em ordem de id
    anterior = "0" * 64
    for l in linhas:
        texto = "|".join([anterior, str(l.incidente_id), str(l.usuario_id), l.status_anterior or "", l.status_novo,
                          (l.comentario or "").encode("utf-8").hex().upper(),
                          l.registrado_em.strftime("%Y-%m-%dT%H:%M:%S")])
        if l.hash_anterior != anterior or l.hash_linha != hashlib.sha256(texto.encode("utf-8")).hexdigest():
            return False
        anterior = l.hash_linha
    return True
```

O que se perde, e o que continua em aberto:

- Lógica em gatilho é mais difícil de enxergar e de testar. Mantenha os gatilhos no script de schema e cubra-os no CI, como você já faz com os `GRANT`s.
- O `01_schema.sql` roda pelo cliente `mysql`, que precisa de `DELIMITER //` antes de cada gatilho e `DELIMITER ;` depois, por causa dos `;` internos.
- No RDS, com o log binário ligado (o que acontece quando há backup), criar gatilho exige `log_bin_trust_function_creators = 1` no grupo de parâmetros.
- Um root desabilita o gatilho e recalcula a cadeia inteira. A cadeia sozinha não resiste a ele. Quem resiste é o checkpoint fora da máquina (3.4 a 3.6).
- O autor continua declarado pela aplicação. A cadeia prova que a linha não mudou depois. Não prova quem a escreveu.

**4. O que agrega na defesa de bancos de dados.** A trilha de decisões de um incidente passa a resistir à credencial mais exposta do sistema. E o padrão é o mesmo que você vai recomendar aos bancos que o Iosephus protege: regra crítica mora no banco, conta separada por função.

**5. Como encaixa na AWS (CDK).** No RDS, cada conta vira um usuário com autenticação IAM, sem senha fixa, ou um segredo próprio no Secrets Manager com rotação (5.4). A conta `ios_cli` fica reservada a um operador com MFA.

### 3.4 Lotes com árvore de Merkle e cadeia de checkpoints

**1. O que é.** Numa *árvore de Merkle*, as folhas são os hashes dos eventos de um lote. Cada nó acima é o hash dos dois filhos. O nó do topo, a *raiz*, resume o lote inteiro em 32 bytes. Ela tem uma propriedade que a cadeia simples não tem: para provar que um evento pertence ao lote, basta mostrar os hashes vizinhos no caminho até a raiz. Para um lote de 1 milhão de eventos, são 20 hashes.

Um *checkpoint* é um registro pequeno com a raiz, a contagem, o intervalo de eventos e o hash do checkpoint anterior. Os checkpoints formam uma cadeia. É o mesmo desenho que o CloudTrail usa na validação de integridade dos seus arquivos de log.

**2. Estado atual no código.** Cada evento tem só o próprio hash, sem ligação com os vizinhos. Evento não promovido não tem âncora (C3). Remover um evento inteiro não deixa marca nenhuma. Executado.

**3. Por que essa decisão.**

- Por cliente, a cada intervalo fixo (um minuto, por exemplo): calcule a raiz dos eventos que chegaram nele e emita o checkpoint. Por intervalo, e não por requisição de ingestão, para o custo de assinatura (3.5) não crescer com o volume. É esse conjunto de eventos que o resto da seção chama de lote.
- Emita o checkpoint mesmo quando não chegou nada. Sem isso, cortar o final do registro não seria percebido. Com isso, a falta de um checkpoint é o sinal.
- Por que árvore e não só cadeia: a prova de inclusão permite entregar uma evidência a um perito sem expor os outros eventos do lote, e a verificação pode ser feita em paralelo.
- Por que cadeia entre checkpoints: garante a ordem e a completude entre os lotes.

```python
def raiz_merkle(folhas: list[str]) -> str:
    """Folhas: hashes dos eventos do lote, em ordem."""
    if not folhas:
        return "0" * 64
    nivel = [bytes.fromhex(f) for f in folhas]
    while len(nivel) > 1:
        proximo = [hashlib.sha256(b"\x01" + nivel[i] + nivel[i + 1]).digest() for i in range(0, len(nivel) - 1, 2)]
        if len(nivel) % 2:
            proximo.append(nivel[-1])            # nó ímpar sobe sem par
        nivel = proximo
    return nivel[0].hex()

def prova_de_inclusao(folhas: list[str], i: int) -> list[tuple[str, str]]:
    """Os vizinhos necessários para ir da folha i até a raiz."""
    nivel, prova = [bytes.fromhex(f) for f in folhas], []
    while len(nivel) > 1:
        par = i ^ 1
        if par < len(nivel):
            prova.append(("esq" if par < i else "dir", nivel[par].hex()))
        proximo = [hashlib.sha256(b"\x01" + nivel[j] + nivel[j + 1]).digest() for j in range(0, len(nivel) - 1, 2)]
        if len(nivel) % 2:
            proximo.append(nivel[-1])
        nivel, i = proximo, i // 2
    return prova

def conferir_inclusao(folha: str, prova: list[tuple[str, str]], raiz: str) -> bool:
    atual = bytes.fromhex(folha)
    for lado, vizinho in prova:
        b = bytes.fromhex(vizinho)
        atual = hashlib.sha256(b"\x01" + (b + atual if lado == "esq" else atual + b)).digest()
    return atual.hex() == raiz
```

O prefixo `0x00` nas folhas (em `hash_evento`) e `0x01` nos nós impede que alguém apresente um nó interno como se fosse um evento.

Testei num lote de sete eventos: trocar um IP, apagar um evento e inverter a ordem de dois produziram raízes diferentes da registrada. As provas de inclusão conferiram em todas as posições para lotes de 1, 2, 3, 7, 8, 13 e 1000 eventos.

O que se perde: complexidade. Esta implementação é didática. Em produção, siga a RFC 6962 ou use uma biblioteca auditada. Numerar os eventos de cada cliente em sequência exige um contador atômico, que vira um ponto de disputa.

**4. O que agrega na defesa de bancos de dados.** Todo evento fica ancorado desde a chegada, não só os que viraram incidente. Um ataque a banco muitas vezes só é entendido semanas depois. O log daquele dia, que na época parecia rotina, ainda precisa valer como prova.

**5. Como encaixa na AWS (CDK).** O checkpoint é o objeto que será assinado pelo KMS (3.5) e gravado no S3 com Object Lock (3.6).

### 3.5 Assinatura dos checkpoints com AWS KMS

**1. O que é.** Uma *assinatura digital* usa um par de chaves. A privada assina. A pública confere. Quem tem só a pública consegue conferir, mas não consegue assinar. O AWS KMS guarda a chave privada dentro de hardware dedicado e nunca a entrega: você envia o dado e pede "assine". Cada pedido fica registrado no CloudTrail.

**2. Estado atual no código.** Não há assinatura. Os segredos do sistema são todos simétricos e ficam num `.env` na mesma máquina que guarda os dados (`infra/iosephus_infra/stack.py:169`). Lido.

**3. Por que essa decisão.**

- Chave assimétrica de curva elíptica (`ECC_NIST_P256`), com uso restrito a assinar e verificar.
- Assine o checkpoint, não cada evento. O KMS cobra por requisição e tem cota de requisições por segundo. Um checkpoint tem cerca de 400 bytes, bem abaixo do limite de 4096 bytes por mensagem (Documentação).
- A role da aplicação recebe só `kms:Sign` e `kms:GetPublicKey`. Ninguém do dia a dia pode desabilitar ou agendar a exclusão da chave.
- A verificação é feita com a chave pública, fora da AWS, por qualquer pessoa.

```python
import boto3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

kms = boto3.client("kms")
CHAVE = "alias/iosephus/checkpoint"

def assinar(checkpoint: dict) -> bytes:
    resposta = kms.sign(KeyId=CHAVE, Message=canonico(checkpoint), MessageType="RAW",
                        SigningAlgorithm="ECDSA_SHA_256")
    return resposta["Signature"]

def conferir_fora_da_aws(checkpoint: dict, assinatura: bytes, chave_publica_der: bytes) -> bool:
    publica = serialization.load_der_public_key(chave_publica_der)   # kms.get_public_key(KeyId=CHAVE)["PublicKey"]
    try:
        publica.verify(assinatura, canonico(checkpoint), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
```

Testei a conferência com uma chave P-256 local no lugar do KMS: a assinatura confere, e alterar um único campo do checkpoint a invalida. A chamada ao KMS não foi executada.

O que a assinatura prova: o checkpoint não mudou desde que foi assinado, e quem assinou tinha a permissão. O que ela não prova: que o conteúdo é verdadeiro. O CloudTrail dá uma segunda testemunha, independente, de quando cada assinatura foi pedida.

Uma alternativa é o HMAC do KMS, com chave simétrica. Ele não serve aqui: quem consegue verificar também consegue forjar, e a verificação depende de chamar a AWS.

Tutoriais antigos recomendam o Amazon QLDB para este problema. Ele foi descontinuado, com fim de suporte em 31/07/2025. O desenho com cadeia, KMS e S3 não depende de produto nenhum.

**4. O que agrega na defesa de bancos de dados.** A prova passa a ser verificável por terceiros, como o cliente ou um perito, sem que eles precisem confiar no Iosephus nem ter acesso à sua conta.

**5. Como encaixa na AWS (CDK).** Sintetizado sem erros. Custa cerca de US$ 1 por mês pela chave, mais as assinaturas: com um checkpoint por minuto por cliente, são cerca de 43 mil por mês. A cerca de US$ 0,15 por 10 mil requisições assimétricas, isso dá menos de US$ 1. Confirme o preço atual na página do KMS.

```python
chave = kms.Key(self, "ChaveCheckpoint", key_spec=kms.KeySpec.ECC_NIST_P256,
                key_usage=kms.KeyUsage.SIGN_VERIFY, alias="iosephus/checkpoint",
                removal_policy=RemovalPolicy.RETAIN)
chave.grant(papel_da_aplicacao, "kms:Sign", "kms:GetPublicKey")
```

### 3.6 Arquivo imutável: S3 Object Lock e Legal Hold

**1. O que é.** O *Object Lock* do S3 impede que uma versão de objeto seja apagada ou sobrescrita até uma data. Tem dois modos (Documentação):

- **Governance**: quem tem a permissão `s3:BypassGovernanceRetention` consegue apagar antes do prazo.
- **Compliance**: ninguém apaga antes do prazo, nem o usuário root da conta, e o prazo não pode ser encurtado.

O *Legal Hold* é uma trava separada, sem data de fim, que vale até alguém removê-la. Tudo isso exige versionamento no bucket.

**2. Estado atual no código.** Não existe cópia fora da máquina. A retenção é o TTL do MongoDB mais o campo `preservado`, que a conta da API altera (C1). O disco é apagado junto com a instância (`infra/iosephus_infra/stack.py:78`). Lido e Executado.

**3. Por que essa decisão.**

- O bucket de arquivo recebe duas coisas: os eventos brutos, um objeto por intervalo de checkpoint, e os checkpoints assinados.
- A retenção padrão repete a política de hoje, 180 dias.
- O `preservado: true` vira um pacote por incidente: as evidências, as provas de inclusão e os checkpoints correspondentes, num objeto com Legal Hold. O conceito é o mesmo que você já modelou: o comum expira, a evidência fica. E o pacote não prende junto os eventos de outros clientes que caíram no mesmo intervalo.
- **Laboratório**: modo Governance com 1 dia. No modo Compliance, um objeto de teste fica preso até o prazo vencer, e a única saída antecipada é encerrar a conta.
- **Produção**: modo Compliance, e o bucket numa conta AWS separada, onde a role do Iosephus só tem `PutObject`.

O que se perde:

- É irreversível por definição. Um prazo errado em Compliance não tem conserto.
- Logs de banco contêm dados pessoais: IP, nome de usuário, às vezes o texto da consulta. Pela LGPD, o prazo de retenção precisa de justificativa, e travar por mais tempo que o necessário vira um problema seu. Para "apagar" algo num arquivo imutável e cifrado, a técnica é destruir a chave de criptografia daquele cliente. Isso também não tem volta.

**4. O que agrega na defesa de bancos de dados.** Apagar rastro deixa de ser possível durante a retenção, mesmo para quem domina a conta. E a evidência sobrevive à perda da máquina, que hoje levaria tudo junto.

**5. Como encaixa na AWS (CDK).** Sintetizado sem erros. O template gerado traz `GOVERNANCE` com 1 dia no laboratório e `COMPLIANCE` com 180 dias em produção.

```python
retencao = (s3.ObjectLockRetention.compliance(Duration.days(180)) if producao
            else s3.ObjectLockRetention.governance(Duration.days(1)))
arquivo = s3.Bucket(self, "Arquivo", versioned=True, object_lock_enabled=True,
                    object_lock_default_retention=retencao, enforce_ssl=True,
                    encryption=s3.BucketEncryption.S3_MANAGED,
                    block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                    removal_policy=RemovalPolicy.RETAIN)
```

Um cuidado que só apareceu ao ler o template: o atalho `arquivo.grant_put(papel)` concede também `s3:PutObjectLegalHold` e `s3:PutObjectRetention`. Com isso a aplicação conseguiria remover um Legal Hold. Escreva a política à mão:

```python
papel.add_to_policy(iam.PolicyStatement(actions=["s3:PutObject"], resources=[arquivo.arn_for_objects("*")]))
papel.add_to_policy(iam.PolicyStatement(                       # pode ligar a trava, não desligar
    actions=["s3:PutObjectLegalHold"], resources=[arquivo.arn_for_objects("*")],
    conditions={"StringEquals": {"s3:object-lock-legal-hold": "ON"}}))
```

Não testei a chave de condição `s3:object-lock-legal-hold`. Confirme tentando remover uma trava com a role da aplicação: o resultado esperado é `AccessDenied`.

### 3.7 Verificação contínua e registro de acesso

**1. O que é.** No sentido forense, cadeia de custódia é o registro de quem teve a evidência nas mãos, quando e por quê. A prova de que ela não mudou é só uma parte. A outra parte é um verificador que roda sozinho e avisa, em vez de esperar que alguém abra a tela certa.

**2. Estado atual no código.** A integridade só é conferida quando um analista abre o incidente (`api/app/incidentes.py:101`). O resultado não é gravado e ninguém é avisado. Ler uma evidência não deixa registro. Lido.

**3. Por que essa decisão.**

- Um comando `python -m app.cli verificar-custodia` recalcula hashes, cadeias e raízes, e confere as assinaturas contra os checkpoints do S3. Roda todo dia.
- Uma divergência abre um incidente crítico e dispara um alarme por um canal que não passa pelo Iosephus.
- O verificador usa credencial só de leitura e, em produção, roda em outra conta. O suspeito não confere a si mesmo.
- Uma tabela `evidencia_acesso`, só de acréscimo e encadeada como o histórico, registra quem leu ou exportou cada evidência.
- A exportação gera um pacote autossuficiente: os eventos, as provas de inclusão, os checkpoints, as assinaturas, a chave pública e as instruções para conferir.

O que se perde: uma escrita a mais por visualização, e o custo de leitura da verificação completa. Uma amostragem diária com verificação total semanal equilibra os dois.

**4. O que agrega na defesa de bancos de dados.** Uma adulteração passa a ser descoberta em horas. E a evidência chega a um auditor ou a um juiz com a trilha de quem a acessou.

**5. Como encaixa na AWS (CDK).** Uma regra agendada do EventBridge dispara uma função Lambda, ou uma tarefa do ECS, com uma role só de leitura. O alarme sai por CloudWatch e SNS. Os eventos de dados do CloudTrail no bucket de arquivo registram quem leu cada objeto.

## Pilar 4. Contenção automatizada (SOAR)

Resposta automática troca um risco por outro. Sem ela, o atacante tem horas até alguém olhar. Com ela mal desenhada, o próprio sistema derruba a produção, ou o atacante o usa para isso. A ordem dos itens abaixo segue essa preocupação: primeiro o mecanismo, depois o que ele pode fazer, por último as travas.

### 4.1 Barramento de achados e playbooks em modo simulação

**1. O que é.** Um *playbook* é a sequência de passos de resposta a um tipo de incidente, escrita como código. Uma *máquina de estados* é a forma de executá-lo: cada passo é um estado, as transições são explícitas e um estado pode ficar esperando uma decisão humana por horas. Um *barramento de eventos* separa quem detecta de quem age: o motor publica "aconteceu isto", e regras decidem quem reage.

**2. Estado atual no código.** A resposta é toda manual. O analista muda o status para `CONTIDO` e escreve um comentário (`api/app/incidentes.py:161`). Não existe saída nenhuma do sistema, nem um aviso: um incidente crítico só é visto por quem estiver com o painel aberto, que se atualiza a cada 30 s (`api/app/static/app.js:196`). Lido.

**3. Por que essa decisão.**

- O motor publica cada achado num barramento próprio. A role dele só tem permissão de publicar. Quem detecta não consegue agir.
- A primeira regra do barramento é a mais simples e a de maior retorno: avisar. Um tópico SNS com e-mail ou chat já resolve o "ninguém viu".
- Todo playbook nasce em **modo simulação**: registra o que faria, sem fazer. Só depois de semanas, com a taxa de acerto medida, uma ação é promovida a real.
- Use Step Functions do tipo Standard. Ele suporta execuções longas, necessárias para a espera humana, e guarda o histórico de cada passo.

O que se perde: mais peças para operar, alguns segundos de latência e um risco novo, que é a automação errar. O item 4.5 trata disso.

**4. O que agrega na defesa de bancos de dados.** O tempo entre "o snapshot ficou público" e "alguém soube" cai de horas para segundos. Cada ação tomada fica registrada passo a passo.

**5. Como encaixa na AWS (CDK).** Sintetizado sem erros:

```python
barramento = events.EventBus(self, "Achados", event_bus_name="iosephus")
avisos = sns.Topic(self, "Avisos")
avisos.add_subscription(assinaturas.EmailSubscription("soc@example.com"))

events.Rule(self, "AchadosCriticos", event_bus=barramento, event_pattern=events.EventPattern(
    source=["iosephus.motor"], detail_type=["Achado"], detail={"severidade": ["CRITICA", "ALTA"]}),
    targets=[targets.SnsTopic(avisos), targets.SfnStateMachine(playbook)])

barramento.grant_put_events_to(papel_do_motor)      # o motor só publica
ssm.StringParameter(self, "ChaveGeral", parameter_name="/iosephus/soar/modo", string_value="simulacao")
```

### 4.2 Catálogo de ações por raio de impacto

**1. O que é.** Duas perguntas decidem quanto uma ação pode ser automática: dá para desfazer? E quanto ela quebra se disparar por engano? A segunda é o *raio de impacto*.

**2. Estado atual no código.** Nenhuma ação existe. Lido.

**3. Por que essa decisão.** Uma tabela fixa, decidida antes do incidente, evita discutir no meio dele.

| Ação | Desfaz? | Raio | Nível |
|---|---|---|---|
| Avisar, enriquecer, abrir incidente | Sim | Nenhum | Automática |
| Remover o compartilhamento público de um snapshot | Sim | Baixo | Automática |
| Revogar regra `0.0.0.0/0` recém-criada numa porta de banco | Sim | Baixo | Automática, salvo recurso marcado como exceção |
| Bloquear IP externo no WAF | Sim, expira sozinha | Baixo | Automática com prazo |
| Encerrar as sessões de uma conta no banco | Sim | Médio | Aprovação humana |
| Bloquear uma conta no banco | Sim | Alto, se for conta de aplicação | Aprovação humana |
| Rotacionar um segredo | Em parte | Alto, se a aplicação não recarregar | Aprovação humana |
| Desativar chave de acesso, revogar sessões de uma role | Sim | Médio a alto | Aprovação humana |
| Quarentena da instância de banco | Com esforço | Alto: o banco sai do ar | Dois aprovadores |
| Parar, apagar ou restaurar | Não | Total | Nunca automática |

Quatro correções ao pedido original, que citava "bloqueio de IP em Security Group, Network ACL e WAF" (Documentação):

- **Um Security Group só tem regras de permissão.** Não existe "bloquear um IP" nele. O que se faz é remover a regra que deixava aquele IP entrar, ou trocar o grupo do recurso. Se a regra é `0.0.0.0/0`, não há como excluir um IP só.
- **Remover uma regra não derruba conexões abertas.** O Security Group rastreia conexões, e as já estabelecidas continuam até ficarem ociosas e expirarem. Para cortar um atacante conectado é preciso também encerrar a sessão no banco.
- **A Network ACL tem regra de negação, mas vale para a sub-rede inteira**, é avaliada em ordem numérica e tem limite de regras. Como não rastreia conexões, ela corta inclusive as já abertas. Serve para uma emergência, não para uma lista de bloqueio.
- **O WAF só enxerga HTTP.** Ele protege a aplicação por onde a injeção entra, não a porta do banco.

A consequência prática: um banco bem posicionado não é alcançável da internet. Bloqueio por IP acontece na borda, no WAF. Dentro da rede, a resposta é por identidade: sessão, conta e credencial.

**4. O que agrega na defesa de bancos de dados.** Resposta proporcional. Evita o erro mais comum, que é tirar o banco do ar para conter um alerta que pedia só o bloqueio de uma conta.

**5. Como encaixa na AWS (CDK).** Uma função Lambda por ação, cada uma com uma role que só permite aquela ação. A lista de IPs bloqueados é um `wafv2.CfnIPSet` referenciado pela Web ACL. As ações ativas e seus prazos ficam numa tabela do DynamoDB com expiração automática:

```python
dynamodb.TableV2(self, "AcoesAtivas",
    partition_key=dynamodb.Attribute(name="acao_id", type=dynamodb.AttributeType.STRING),
    time_to_live_attribute="expira_em", billing=dynamodb.Billing.on_demand(),
    removal_policy=RemovalPolicy.RETAIN)
```

### 4.3 Contenção dentro do banco: sessão, conta e segredo

**1. O que é.** As três alavancas que cortam um atacante sem tirar o banco do ar: encerrar as sessões dele, impedir que a conta entre de novo, e trocar a senha que vazou.

**2. Estado atual no código.** Não existe. O Iosephus só recebe logs. Ele não tem credencial em nenhum banco monitorado. Lido.

**3. Por que essa decisão.** Crie em cada banco uma conta dedicada à resposta, separada da de monitoramento, com só dois privilégios: encerrar sessão e bloquear conta. A credencial fica no Secrets Manager e só a função de resposta a lê.

| Banco | Encerrar sessões | Impedir novo login |
|---|---|---|
| PostgreSQL | `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'x'` | `ALTER ROLE x NOLOGIN` |
| MySQL | `KILL CONNECTION id`; no RDS, `CALL mysql.rds_kill(id)` | `ALTER USER 'x'@'%' ACCOUNT LOCK` |
| MongoDB | `db.adminCommand({ killAllSessions: [{ user: "x", db: "admin" }] })` | Trocar a senha (`db.changeUserPassword`) ou remover os papéis (`db.revokeRolesFromUser`), pois não há bloqueio nativo |
| SQL Server | `KILL session_id` | `ALTER LOGIN [x] DISABLE` |
| Oracle | `ALTER SYSTEM KILL SESSION 'sid,serial#' IMMEDIATE` | `ALTER USER x ACCOUNT LOCK` |

A ordem importa:

1. Registre o que a sessão estava fazendo (`pg_stat_activity`, `SHOW PROCESSLIST`). Isso é evidência e some quando a sessão morre.
2. Bloqueie a conta.
3. Só então encerre as sessões. Invertendo os passos 2 e 3, o cliente reconecta no intervalo.
4. Rotacione o segredo.

O que se perde:

- Bloquear a conta de uma aplicação para a produção. Para contas de aplicação, a resposta padrão é rotacionar o segredo, não bloquear.
- A conta de resposta é um alvo valioso. Ela precisa de privilégio mínimo e de ter o próprio uso auditado.
- Cada banco tem particularidades. No RDS, por exemplo, o usuário mestre não é superusuário de verdade, e o encerramento passa por procedimentos próprios do serviço.

**4. O que agrega na defesa de bancos de dados.** O acesso do atacante é cortado em segundos e o banco continua servindo todos os outros.

**5. Como encaixa na AWS (CDK).** A função de resposta roda dentro da VPC do banco, com uma regra de Security Group que a deixa alcançar a porta dele. Ela recebe `secretsmanager:GetSecretValue` só no segredo da conta de resposta e `secretsmanager:RotateSecret` só nos segredos de aplicação marcados.

### 4.4 Contenção pela API da AWS: IAM, snapshot, rede e quarentena

**1. O que é.** Desfazer a mudança perigosa feita pela API e cortar a credencial AWS que a fez.

**2. Estado atual no código.** Não existe. Lido.

**3. Por que essa decisão.** As respostas, da mais segura para a mais pesada:

- **Snapshot público**: `modify_db_snapshot_attribute(AttributeName="restore", ValuesToRemove=["all"])`. Pode ser automática.
- **Regra de rede aberta**: `revoke_security_group_ingress` com a mesma permissão que veio no evento. Automática, a menos que o grupo tenha a marca de exceção.
- **Exclusão de chave KMS agendada**: `cancel_key_deletion`. A exclusão tem espera mínima de 7 dias, então há tempo.
- **Chave de acesso de um usuário IAM**: `update_access_key(Status="Inactive")`. Desative, não apague: apagar perde a evidência e a chance de reverter.
- **Sessões de uma role**: credenciais temporárias não podem ser apagadas, valem até expirar. O que se faz é anexar à role uma política de negação para tudo que foi emitido antes de agora, usando a condição `aws:TokenIssueTime`. É o que o botão "Revoke active sessions" do console faz (Documentação).
- **Quarentena de um banco**: snapshot para perícia, troca do Security Group por um de quarentena e encerramento das sessões.

Três cuidados com a revogação de sessões (Documentação):

- Ela atinge todos que usam a role, inclusive serviços legítimos, que precisam obter credenciais novas.
- Para cortar uma sessão só, use uma condição por `aws:userid` ou `aws:SourceIdentity`.
- Roles criadas pelo IAM Identity Center não podem ser editadas assim. A sessão é revogada lá.

O que se perde: uma ação automática pode desfazer uma mudança legítima feita numa janela de manutenção, e por isso existem as marcas de exceção. A role do SOAR também passa a ter permissões fortes, o que a torna um alvo.

**4. O que agrega na defesa de bancos de dados.** Um snapshot público pode ser copiado por qualquer conta AWS enquanto estiver exposto, e depois de copiado não há como recolher. O que limita o dano é o tamanho da janela de exposição, e só uma resposta automática a reduz a segundos.

**5. Como encaixa na AWS (CDK).** Cada permissão vale só para recursos marcados. Sintetizado sem erros:

```python
remover.add_to_role_policy(iam.PolicyStatement(
    actions=["rds:ModifyDBSnapshotAttribute"], resources=["*"],
    conditions={"StringEquals": {"aws:ResourceTag/iosephus:monitorado": "true"}}))
```

A síntese não confere se a ação aceita a condição por tag. Confirme na referência de autorização do RDS antes de depender dela. Com várias contas, cada conta monitorada tem uma role de resposta, assumida a partir da conta de segurança.

### 4.5 Travas de segurança

**1. O que é.** O conjunto de limites que contém o estrago quando a automação erra ou é enganada. O caso a evitar tem nome, *auto-DoS*: o atacante usa a sua resposta como arma. Ele gera falhas de login a partir de um endereço que a produção também usa, como um NAT compartilhado, e a automação bloqueia a própria aplicação.

**2. Estado atual no código.** Como não há automação, não há travas. Existe um parente próximo: o freio de orçamento desliga a EC2 inteira com `approval_model="AUTOMATIC"` (`infra/iosephus_infra/stack.py:94`). É uma ação automática de raio total. Faz sentido num laboratório e precisa sair antes de qualquer uso real. Lido.

**3. Por que essa decisão.** Onze travas. Nenhuma é opcional para ações reais.

| Trava | O que faz |
|---|---|
| Classificação por risco | A tabela de 4.2 decide o nível de automação, não o momento |
| Lista de proteção | Nunca age sobre contas de replicação, a conta da aplicação, as roles de emergência, a role do próprio SOAR, IPs internos, saídas de NAT e verificadores de saúde |
| Marca de exceção | Recurso com `iosephus:contencao=manual` só recebe ação humana |
| Confiança mínima | Só detecção determinística dispara ação automática. Anomalia estatística chama um humano |
| Prazo e reversão | Toda ação guarda a sua inversa e uma data de expiração. O desbloqueio é automático |
| Limite de taxa | No máximo N ações por hora, por cliente |
| Disjuntor | Estourado o limite, a automação para sozinha e chama um humano. Como um disjuntor elétrico: é melhor ficar sem luz do que pegar fogo |
| Chave geral | Um parâmetro que todo playbook lê antes de agir. Desligado, tudo volta a ser simulação |
| Aprovação com prazo | Sem resposta em 30 minutos, não age, e escala. Ações destrutivas exigem duas pessoas, e quem pediu não aprova |
| Evidência antes | Snapshot ou registro do estado antes de qualquer mudança |
| Registro | Toda ação entra na trilha encadeada do incidente (3.3) |

O fluxo de aprovação usa um recurso do Step Functions: o estado publica uma mensagem com um código de retorno e fica parado até alguém devolver esse código.

```python
executar = tarefas.LambdaInvoke(self, "Executar contencao", lambda_function=conter, payload_response_only=True)
sem_acao = sfn.Succeed(self, "Encerrar sem agir")
pedir = tarefas.SnsPublish(
    self, "Pedir aprovacao humana", topic=aprovadores,
    integration_pattern=sfn.IntegrationPattern.WAIT_FOR_TASK_TOKEN,
    message=sfn.TaskInput.from_object({"achado": sfn.JsonPath.string_at("$.achado.titulo"),
                                       "acao": sfn.JsonPath.string_at("$.acao.nome"),
                                       "token": sfn.JsonPath.task_token}),
    task_timeout=sfn.Timeout.duration(Duration.minutes(30)), result_path="$.aprovacao")
pedir.add_catch(sem_acao, errors=["States.Timeout", "Rejeitado"], result_path="$.motivo")
fluxo = (sfn.Choice(self, "Risco da acao")
         .when(sfn.Condition.string_equals("$.acao.risco", "baixo"), executar)
         .otherwise(pedir.next(executar)))
sfn.StateMachine(self, "PlaybookDeContencao", timeout=Duration.hours(1),
                 definition_body=sfn.DefinitionBody.from_chainable(fluxo))
```

Sintetizado sem erros. O template gerado tem o estado de aprovação como `sns:publish.waitForTaskToken`, com tempo limite de 1800 segundos, e o caminho de expiração leva a "Encerrar sem agir".

O que se perde: velocidade. Uma aprovação humana leva minutos. É o preço de não derrubar a produção sozinho.

**4. O que agrega na defesa de bancos de dados.** É o que torna a resposta automática aceitável para quem é dono do banco. Sem travas, ninguém liga a automação num banco de produção, e ela não protege nada.

**5. Como encaixa na AWS (CDK).** Step Functions para o fluxo, SSM Parameter Store para a chave geral, DynamoDB para os contadores e as ações ativas, e um alarme do CloudWatch em execuções com falha (`playbook.metric_failed().create_alarm(...)`). Em produção, uma política de controle de serviço (SCP) da organização impede que qualquer role, inclusive a do SOAR, apague o arquivo ou a chave de assinatura.

## Pilar 5. Arquitetura na AWS

O destino é o desenho abaixo. Os itens deste pilar dizem como chegar nele sem perder dados no caminho, e o item 5.9 separa o que cabe num laboratório do que é de produção.

```mermaid
flowchart LR
    subgraph Fontes
        PG["RDS e Aurora<br>logs e Activity Streams"]
        CT["CloudTrail"]
        GD["GuardDuty"]
        AG["Agentes<br>bancos fora da AWS"]
    end
    PG -->|"CloudWatch Logs ou Kinesis"| NORM["Normalizadores<br>Lambda"]
    CT -->|"EventBridge"| NORM
    GD -->|"EventBridge"| NORM
    AG -->|"HTTPS"| API["API de ingestão"]
    API --> FILA["Fila ou stream"]
    NORM --> FILA
    FILA --> MOTOR["Motor de detecção"]
    FILA --> ARQ[("S3 com Object Lock<br>lotes e checkpoints")]
    KMS["KMS"] -.->|"assina"| ARQ
    MOTOR --> QUENTE[("Armazenamento quente<br>eventos e alertas")]
    MOTOR --> DEC[("MySQL<br>incidentes")]
    MOTOR -->|"achados"| BUS["Barramento de achados"]
    BUS --> AVISO["Avisos"]
    BUS --> HUB["Security Hub"]
    BUS --> SFN["Playbooks<br>Step Functions"]
    SFN -->|"com travas"| ACAO["Ações de contenção"]
```

### 5.1 Parar a perda de dados no stack atual

**1. O que é.** No CloudFormation, alguns atributos de um recurso não podem ser alterados depois de criado. Quando um deles muda, o serviço faz uma *substituição*: cria um recurso novo e apaga o antigo. Para um servidor sem dados, isso é rotina. Para um servidor que guarda dois bancos no próprio disco, é perda total. A AMI, que é a imagem do disco inicial de uma EC2, é um desses atributos.

**2. Estado atual no código.** `latest_amazon_linux2023()` (`infra/iosephus_infra/stack.py:73`) gera no template um `ImageId` que aponta para um parâmetro público do SSM, o da "imagem mais recente". O CloudFormation relê esse parâmetro em toda atualização do stack. A documentação do CDK avisa que isso substitui a instância quando sai imagem nova e pede para não guardar estado nela (Documentação). No seu fluxo, todo código novo exige um `cdk deploy`, que é uma atualização do stack.

O que a substituição levaria: o volume raiz tem `DeleteOnTermination: true` (`infra/iosephus_infra/stack.py:78`) e é nele que o Docker guarda os volumes dos dois bancos e o `.env`. Não há backup, e a instância não tem proteção contra término. Conferi esses três pontos no template sintetizado.

O comentário em `stack.py:75` mostra que você já se protegeu da outra causa de substituição, a mudança no `user_data`. A da imagem ficou de fora.

**3. Por que essa decisão.** Quatro mudanças:

- **Fixar a imagem**: `cached_in_context=True` grava o ID da AMI em `cdk.context.json`. Esse arquivo deve ser commitado.
- **Proteger contra término**: `disable_api_termination=True`.
- **Tirar os dados do volume raiz**: um volume separado, com `RemovalPolicy.RETAIN`, montado onde o Docker guarda os volumes.
- **Backup diário** do volume de dados.

No `stack.py`, a instância fica igual à de hoje, com duas linhas diferentes, marcadas:

```python
instancia = ec2.Instance(
    self, "Servidor",
    vpc=vpc, vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PUBLIC),
    associate_public_ip_address=True,
    instance_type=ec2.InstanceType(tipo),
    machine_image=ec2.MachineImage.latest_amazon_linux2023(
        cpu_type=ec2.AmazonLinuxCpuType.ARM_64, cached_in_context=True),   # MUDA (stack novo; ver os passos abaixo)
    security_group=sg, role=papel, user_data=dados_usuario,
    user_data_causes_replacement=False,
    require_imdsv2=True,
    disable_api_termination=True,                                        # NOVO
    block_devices=[ec2.BlockDevice(device_name="/dev/xvda", volume=ec2.BlockDeviceVolume.ebs(
        20, volume_type=ec2.EbsDeviceVolumeType.GP3, encrypted=True, delete_on_termination=True))],
)

volume = ec2.Volume(self, "DadosDosBancos", availability_zone=instancia.instance_availability_zone,
                    size=Size.gibibytes(20), volume_type=ec2.EbsDeviceVolumeType.GP3, encrypted=True,
                    removal_policy=RemovalPolicy.RETAIN)
ec2.CfnVolumeAttachment(self, "AnexarDados", instance_id=instancia.instance_id,
                        volume_id=volume.volume_id, device="/dev/sdf")

plano = backup.BackupPlan.daily35_day_retention(self, "BackupDiario")
plano.add_selection("Volumes", resources=[backup.BackupResource.from_arn(
    self.format_arn(service="ec2", resource="volume", resource_name=volume.volume_id))])
```

Apliquei esses trechos numa cópia do seu stack e sintetizei. O disco raiz sai idêntico ao de hoje, o template traz `DisableApiTermination: true`, e o volume novo vem com `DeletionPolicy: Retain`. Sem credenciais, a síntese usa um valor provisório no lugar da AMI. Com credenciais, o CLI busca o ID e o grava no `cdk.context.json`. O `cached_in_context` exige conta e região conhecidas na síntese. O seu `infra/app.py` as lê de `CDK_DEFAULT_ACCOUNT` e `CDK_DEFAULT_REGION`, que o CLI preenche quando há credenciais. Para sintetizar no CI sem credenciais, fixe as duas no código.

**Se o stack já está implantado, cuidado com a ordem.** Fixar a imagem "mais recente de hoje" numa instância que roda uma imagem mais antiga é, em si, uma substituição. Faça assim:

1. Tire um snapshot do volume atual antes de qualquer coisa.
2. Descubra qual AMI a instância usa hoje (`aws ec2 describe-instances`, campo `ImageId`).
3. Fixe exatamente esse ID com `ec2.MachineImage.generic_linux({"sua-regiao": "ami-…"})`.
4. Não mude `block_devices`. Alterar o disco de uma instância existente também a substitui, e é por isso que o trecho acima mantém o volume raiz com os 20 GB de hoje.
5. Rode `cdk diff` e confira que a linha da instância não fala em substituição.
6. Só então faça o deploy.

Vale como hábito para sempre: `cdk diff` antes de todo `cdk deploy`, procurando a palavra "replace".

O que se perde: uma imagem fixa envelhece. As correções do sistema operacional passam a ser tarefa sua. A resposta de longo prazo é a máquina virar descartável, com os dados em outro lugar (5.6).

**4. O que agrega na defesa de bancos de dados.** Um sistema de custódia não pode estar a um deploy de apagar as próprias evidências.

**5. Como encaixa na AWS (CDK).** É o trecho acima. O script de primeiro boot (`_script_inicial`) precisa formatar e montar o volume novo. Como ele só roda no primeiro boot, numa máquina existente esse passo é manual: parar os containers, copiar os volumes do Docker para o disco novo e montá-lo no lugar.

### 5.2 Stacks separados, versões fixas e testes de infraestrutura

**1. O que é.** Um *stack* é um conjunto de recursos criado e atualizado junto. Separar o que guarda dados do que só computa faz com que mexer num não arrisque o outro. *Teste de infraestrutura* é conferir o template gerado, sem precisar de uma conta AWS.

**2. Estado atual no código.** Um stack só (`infra/app.py:9`). A dependência é `aws-cdk-lib==2.*` (`infra/requirements.txt:1`): a auditoria sintetizou com a 2.278.0, e qualquer versão futura pode gerar um template diferente sem que o repositório mude. O CI não sintetiza nem testa nada de `infra/`. Lido.

**3. Por que essa decisão.**

- Dois stacks para começar: `Dados` (bucket de arquivo, chave de assinatura, volumes), com `termination_protection=True` e `RemovalPolicy.RETAIN`, e o resto.
- Um parâmetro de contexto, `-c modo=lab` ou `-c modo=producao`, muda tamanhos e retenções. O código é o mesmo.
- Versão exata do CDK no `requirements.txt`.
- No CI: sintetizar, rodar o `cdk-nag`, que confere o template contra um catálogo de boas práticas, e testes com `assertions`.

```python
from aws_cdk import assertions

def test_o_motor_nunca_roda_em_dobro_e_nao_ha_nat():
    modelo = assertions.Template.from_stack(stack)
    modelo.has_resource_properties("AWS::ECS::Service",
        {"DesiredCount": 1, "DeploymentConfiguration": {"MaximumPercent": 100}})
    modelo.resource_count_is("AWS::EC2::NatGateway", 0)
```

O que se perde: stacks separados criam referências entre si, e elas dificultam certas mudanças. Por isso dois stacks no início, não seis.

**4. O que agrega na defesa de bancos de dados.** A infraestrutura que guarda evidência deixa de mudar por acidente, e uma mudança perigosa aparece na revisão, antes do deploy.

**5. Como encaixa na AWS (CDK).** `Stack(..., termination_protection=True)` no stack de dados e `cdk.Aspects.of(app).add(AwsSolutionsChecks())` para o `cdk-nag`.

Rodei o `cdk-nag` 2.38.2 sobre o seu stack atual. A versão 3.1.0 falhou ao carregar com a `aws-cdk-lib` 2.278.0, então fixe a série 2.x por enquanto. Ele aponta cinco itens:

- EC29, instância sem proteção contra término. É o achado I1.
- IAM5, curingas na política IAM. É o achado I2.
- VPC7, VPC sem Flow Logs (ver 5.5).
- EC28, instância sem monitoramento detalhado.
- IAM4, uso de política gerenciada da AWS. Aqui é aceitável, porque é a do SSM. Registre a exceção com o motivo, que é como o `cdk-nag` trata esses casos.

### 5.3 Ingestão assíncrona: SQS no laboratório, Kinesis e Firehose em produção

**1. O que é.** Três serviços que parecem iguais e não são:

| | SQS | Kinesis Data Streams | Firehose |
|---|---|---|---|
| O que é | Fila: a mensagem é entregue e some | Registro ordenado, guardado por dias | Entrega em lotes para um destino |
| Ordem | Não garantida na fila padrão | Garantida por chave de partição | Não se aplica |
| Reler o passado | Não | Sim | Não |
| Vários consumidores | Disputam as mensagens | Cada um lê tudo | Um destino |
| Custo parado | Praticamente zero | Cobra por hora de stream | Zero |

**2. Estado atual no código.** A ingestão grava no banco dentro da requisição (`api/app/ingestao.py:123`). Lido.

**3. Por que essa decisão.**

- **Laboratório**: SQS com fila de mensagens mortas. Custa quase nada e ensina o essencial: entrega repetida e idempotência.
- **Produção**: Kinesis, com chave de partição formada por cliente e banco de origem, o que preserva a ordem por fonte. A retenção de alguns dias permite reprocessar o passado quando você escreve uma regra nova. O Firehose lê o mesmo stream e grava no S3, formando o arquivo.

O que se perde com o Kinesis: custo fixo mesmo sem tráfego, e a necessidade de vigiar a "idade do iterador", que mede o atraso do consumidor.

**4. O que agrega na defesa de bancos de dados.** Reprocessar o passado é uma capacidade forense: ao descobrir uma técnica nova, você pergunta "isso já aconteceu aqui na última semana?" e obtém resposta.

**5. Como encaixa na AWS (CDK).** O trecho do SQS está em 1.3. O de produção, sintetizado sem erros:

```python
fluxo = kinesis.Stream(self, "FluxoDeEventos", stream_mode=kinesis.StreamMode.ON_DEMAND,
                       encryption=kinesis.StreamEncryption.KMS, retention_period=Duration.days(7))
firehose.DeliveryStream(self, "ArquivarEventos", source=firehose.KinesisStreamSource(fluxo),
                        destination=firehose.S3Bucket(arquivo, data_output_prefix="eventos/",
                                                      buffering_interval=Duration.minutes(5)))
```

### 5.4 Segredos: cofre, rotação e autenticação IAM no banco

**1. O que é.** Um *cofre de segredos* guarda credenciais fora do código e do disco, e registra cada leitura. *Rotação* é trocar a senha periodicamente, sem intervenção humana. *Autenticação IAM no banco* elimina a senha: a aplicação apresenta um token de 15 minutos, assinado com a identidade AWS dela.

**2. Estado atual no código.** Os segredos são gerados na própria instância e nunca passam pelo Git nem pelo CDK (`infra/iosephus_infra/stack.py:169`). É uma boa decisão. As limitações: fica tudo num arquivo só, o root dos bancos ao lado das credenciais da aplicação, sem rotação e sem registro de quem leu. As chaves de coletor são acrescentadas à mão no `.env`. Lido.

**3. Por que essa decisão.**

- Cada credencial vira um segredo separado, lido em tempo de execução pela role de quem precisa dele.
- Cada leitura aparece no CloudTrail, e vira telemetria para a regra de `GetSecretValue` de 2.6.
- A senha mestre do banco gerenciado tem rotação automática.
- As contas de aplicação usam autenticação IAM, ou rotação com dois usuários alternados, que não tem janela de indisponibilidade.

O que se perde:

- Rotação quebra a aplicação que lê a senha uma vez e a guarda para sempre. O pool de conexões precisa reler o segredo quando a autenticação falha.
- O Secrets Manager custa cerca de US$ 0,40 por segredo por mês. A alternativa gratuita, um parâmetro `SecureString` do SSM, não pode ser criada pelo CloudFormation, então não cabe em infraestrutura como código.

**4. O que agrega na defesa de bancos de dados.** A senha do banco deixa de ser um arquivo. Um vazamento passa a ter prazo de validade. E "alguém leu a senha do banco" vira um evento que o motor enxerga.

**5. Como encaixa na AWS (CDK).** Sintetizado sem erros:

```python
banco = rds.DatabaseInstance(
    self, "Decisoes", engine=rds.DatabaseInstanceEngine.mysql(version=rds.MysqlEngineVersion.VER_8_4_3),
    vpc=vpc, vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED),
    instance_type=ec2.InstanceType("t4g.medium"), multi_az=True, storage_encrypted=True,
    credentials=rds.Credentials.from_generated_secret("administrador"), iam_authentication=True,
    deletion_protection=True, backup_retention=Duration.days(14), removal_policy=RemovalPolicy.RETAIN,
    cloudwatch_logs_exports=["audit", "error"], publicly_accessible=False)
banco.add_rotation_single_user(automatically_after=Duration.days(30))
```

### 5.5 Rede: sub-redes privadas, endpoints, TLS e WAF

**1. O que é.**

- **Sub-rede privada**: não tem rota para a internet.
- **VPC endpoint**: uma porta privada para um serviço da AWS. O de *interface* (PrivateLink) é um endereço IP dentro da sua sub-rede. O de *gateway* é uma rota, existe só para S3 e DynamoDB e é gratuito.
- **NAT Gateway**: dá saída para a internet a quem está em sub-rede privada.
- **ALB com certificado**: o balanceador termina o TLS, e o tráfego chega cifrado até ele.

**2. Estado atual no código.** Sub-rede pública com IP público (`infra/iosephus_infra/stack.py:41`), saída liberada para qualquer destino (`:45`) e HTTP puro na porta 80 (`:177`). A ausência de NAT é uma decisão de custo consciente e bem explicada no cabeçalho do arquivo. Lido.

**3. Por que essa decisão.**

- **Produção**: tarefas e bancos em sub-redes sem rota para a internet. O acesso aos serviços da AWS passa por endpoints. Uma política no endpoint restringe a quais buckets e chaves se chega, de modo que uma tarefa comprometida não consegue enviar dados a um bucket de fora. Na frente, um ALB com certificado do ACM e o WAF.
- **Laboratório**: manter a sub-rede pública sem regra de entrada, acrescentar o endpoint de gateway do S3, que é gratuito, e continuar usando o túnel SSM.
- **Nos dois modos**: VPC Flow Logs gravados no S3. É o registro de cada conexão de rede aceita ou recusada. Numa investigação de banco, mostra quem falou com a porta do banco e para onde os dados saíram.

O que se perde: cada endpoint de interface custa cerca de US$ 7 por mês por zona. Oito endpoints em duas zonas somam cerca de US$ 115 por mês, mais que um NAT Gateway (cerca de US$ 32 por mês, mais o tráfego). A escolha é entre controle e custo.

**4. O que agrega na defesa de bancos de dados.** Nem o banco nem o Iosephus ficam com caminho direto para a internet. Tirar dados de dentro exige passar por pontos que você controla e vigia.

**5. Como encaixa na AWS (CDK).** Sintetizado sem erros, com dez endpoints e nenhum NAT:

```python
vpc = ec2.Vpc(self, "Rede", max_azs=2, nat_gateways=0, subnet_configuration=[
    ec2.SubnetConfiguration(name="privada", subnet_type=ec2.SubnetType.PRIVATE_ISOLATED, cidr_mask=24)])
fluxos = s3.Bucket(self, "FluxosDeRede", enforce_ssl=True, block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                   removal_policy=RemovalPolicy.RETAIN)
vpc.add_flow_log("FluxoDeRede", destination=ec2.FlowLogDestination.to_s3(fluxos),
                 traffic_type=ec2.FlowLogTrafficType.ALL)
vpc.add_gateway_endpoint("S3", service=ec2.GatewayVpcEndpointAwsService.S3)
vpc.add_gateway_endpoint("DynamoDB", service=ec2.GatewayVpcEndpointAwsService.DYNAMODB)
for nome, servico in {"Kms": ec2.InterfaceVpcEndpointAwsService.KMS,
                      "Segredos": ec2.InterfaceVpcEndpointAwsService.SECRETS_MANAGER,
                      "Sqs": ec2.InterfaceVpcEndpointAwsService.SQS,
                      "Kinesis": ec2.InterfaceVpcEndpointAwsService.KINESIS_STREAMS,
                      "Logs": ec2.InterfaceVpcEndpointAwsService.CLOUDWATCH_LOGS,
                      "Ecr": ec2.InterfaceVpcEndpointAwsService.ECR,
                      "EcrDocker": ec2.InterfaceVpcEndpointAwsService.ECR_DOCKER,
                      "Sts": ec2.InterfaceVpcEndpointAwsService.STS}.items():
    vpc.add_interface_endpoint(nome, service=servico)
```

### 5.6 Computação: API e motor separados, bancos gerenciados

**1. O que é.** No *Fargate*, você entrega uma imagem de container e a AWS a executa, sem servidor para manter. Num *banco gerenciado*, o serviço cuida de backup, réplica em outra zona e correções.

**2. Estado atual no código.**

- Tudo roda numa `t4g.small` com 2 GB de memória e swap (`infra/iosephus_infra/stack.py:38` e `:150`).
- O motor é uma thread dentro do processo da API (`api/app/main.py:44`).
- A imagem é construída na própria máquina de produção (`stack.py:187`), baixando imagens-base e pacotes na hora. As imagens são referenciadas por tag e as dependências por faixa de versão, então duas instalações do mesmo commit podem diferir.
- A role da instância lê todo o bucket de assets do CDK (`stack.py:62`). Template sintetizado.
- Quem puder escrever no parâmetro `/iosephus/codigo-s3`, ou no bucket de assets, executa código como root na máquina do SOC na próxima atualização. Lido.

**3. Por que essa decisão.**

- Dois serviços: `api`, com duas ou mais tarefas atrás do ALB, e `motor`, com uma tarefa.
- O serviço do motor é implantado parando a tarefa antiga antes de subir a nova. O padrão do ECS é o contrário, sobe a nova primeiro, e isso criaria dois motores durante todo deploy, que é a condição de corrida de M4.
- A imagem é construída no CI, enviada a um repositório com varredura de vulnerabilidades e tag imutável, e referenciada pelo resumo criptográfico.
- O MySQL vai para o RDS em duas zonas.
- Para o MongoDB, mantenha a API do Mongo: Atlas por PrivateLink, ou DocumentDB depois de testar a compatibilidade. Os recursos que você usa e que precisam ser conferidos são a validação por `$jsonSchema`, o TTL e as coleções de série temporal. Com o S3 como fonte da verdade (3.6), o MongoDB passa a ser só o armazenamento quente.

Enquanto a EC2 existir, restrinja a role ao objeto que ela precisa:

```python
papel.add_to_policy(iam.PolicyStatement(
    actions=["s3:GetObject"], resources=[codigo.bucket.arn_for_objects(codigo.s3_object_key)]))
```

O que se perde: custo (ver 5.9) e a simplicidade de uma máquina só. Tarefas em sub-rede sem internet também dependem dos endpoints de 5.5 para baixar a imagem e enviar logs.

**4. O que agrega na defesa de bancos de dados.** A queda de uma zona ou de uma máquina não cega o SOC. E a máquina deixa de ser um lugar onde se guarda algo.

**5. Como encaixa na AWS (CDK).** Sintetizado sem erros:

```python
tarefa = ecs.FargateTaskDefinition(self, "TarefaMotor", cpu=256, memory_limit_mib=512)
tarefa.add_container("motor", image=ecs.ContainerImage.from_ecr_repository(repositorio, "v1"),
                     command=["python", "-m", "app.worker"], readonly_root_filesystem=True,
                     logging=ecs.LogDrivers.aws_logs(stream_prefix="motor"))
ecs.FargateService(self, "Motor", cluster=cluster, task_definition=tarefa, desired_count=1,
                   min_healthy_percent=0, max_healthy_percent=100,      # nunca dois motores ao mesmo tempo
                   vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED))
```

### 5.7 Serviços de segurança gerenciados

**1. O que é.**

- **CloudTrail**: o registro de todas as chamadas à API da conta.
- **GuardDuty**: detecção gerenciada. A parte *RDS Protection* aprende o padrão de logins dos bancos suportados e aponta os anômalos.
- **AWS Config**: avalia continuamente se a configuração dos recursos obedece a regras.
- **Security Hub**: o painel que reúne os achados de todos.
- **IAM Access Analyzer**: aponta recursos compartilhados com fora da conta.

**2. Estado atual no código.** O stack não liga nenhum deles, nem cria a trilha. Lido.

**3. Por que essa decisão.** Não reimplemente o que a AWS já detecta. Consuma e correlacione.

- Os achados do GuardDuty chegam pelo EventBridge e entram no motor como eventos da classe *Detection Finding*.
- O Config cobre o estado: snapshot público, instância pública.
- O Iosephus envia os próprios achados ao Security Hub pela API `BatchImportFindings`, no formato ASFF.

```python
securityhub.batch_import_findings(Findings=[{
    "SchemaVersion": "2018-10-08",
    "Id": f"iosephus/{alerta_id}",
    "ProductArn": f"arn:aws:securityhub:{regiao}:{conta}:product/{conta}/default",
    "GeneratorId": f"iosephus-regra-{regra_id}",
    "AwsAccountId": conta,
    "Types": ["TTPs/Credential Access"],
    "CreatedAt": criado_em, "UpdatedAt": criado_em,          # ISO 8601 em UTC
    "Severity": {"Label": "CRITICAL"},
    "Title": titulo, "Description": descricao,
    "Resources": [{"Type": "AwsRdsDbInstance", "Id": arn_do_banco}],
}])
```

Esse trecho não foi executado. Os campos seguem a documentação do ASFF.

Três avisos sobre nomes e disponibilidade (Documentação):

- A AWS passou a chamar o Security Hub original de **Security Hub CSPM**. É dele a API `BatchImportFindings` e o formato ASFF. O Security Hub novo trabalha em OCSF. Não encontrei documentação clara de como os achados de integrações próprias aparecem no novo. Confirme na sua conta antes de depender disso.
- O **GuardDuty RDS Protection** cobre o monitoramento de logins em Aurora e em versões recentes do RDS para PostgreSQL e MySQL. Confira a tabela de versões.
- O **Incident Manager** do Systems Manager está fechado para novos clientes desde 07/11/2025. Para plantão, use SNS com uma ferramenta de plantão, ou o OpsCenter.

O que se perde: os três cobram por volume. O GuardDuty e o Security Hub têm 30 dias de teste, que servem para medir o custo real na sua conta.

**4. O que agrega na defesa de bancos de dados.** A linha de base de logins de Aurora e RDS vem pronta. O Iosephus acrescenta o que a AWS não vê: o conteúdo das consultas, os bancos fora da AWS e a correlação entre os dois planos.

**5. Como encaixa na AWS (CDK).** Sintetizado sem erros:

```python
guardduty.CfnDetector(self, "GuardDuty", enable=True, features=[
    guardduty.CfnDetector.CFNFeatureConfigurationProperty(name="RDS_LOGIN_EVENTS", status="ENABLED")])
securityhub.CfnHub(self, "SecurityHub")
config.ManagedRule(self, "SnapshotPrivado", identifier=config.ManagedRuleIdentifiers.RDS_SNAPSHOTS_PUBLIC_PROHIBITED)
config.ManagedRule(self, "BancoPrivado", identifier=config.ManagedRuleIdentifiers.RDS_INSTANCE_PUBLIC_ACCESS_CHECK)
accessanalyzer.CfnAnalyzer(self, "AcessoExterno", type="ACCOUNT")
```

### 5.8 Observabilidade

**1. O que é.** Três tipos de sinal: o *log* diz o que aconteceu, a *métrica* diz quanto e quão rápido, e o *rastro* mostra o caminho de uma requisição entre serviços. Um *log estruturado* é uma linha JSON por evento, com campos fixos, em vez de uma frase. O *OpenTelemetry* é o padrão aberto para gerar os três.

**2. Estado atual no código.** O log é texto livre (`api/app/main.py:17`) e fica no disco da EC2, dentro do Docker. Não há métrica nem alarme, além do orçamento. Uma falha do motor é uma linha de exceção que ninguém lê (`api/app/main.py:35`). Lido.

**3. Por que essa decisão.**

- Log em JSON com campos fixos: `evento`, `cliente`, `regra`, `duracao_ms`.
- Métricas extraídas do próprio log por filtros, sem biblioteca nova.
- Alarmes para tudo que hoje falha em silêncio: motor parado, ciclo com erro, fila atrasada, mensagens na fila morta, checkpoint de custódia atrasado, taxa de falha de parse por fonte.
- Rastros com OpenTelemetry quando houver mais de um serviço.
- Nunca registrar segredo nem o conteúdo de consultas dos clientes.

O alarme de motor parado tem um detalhe: a falta de dados precisa contar como falha. Um alarme comum ficaria quieto exatamente quando o motor morre.

O que se perde: o CloudWatch cobra por volume de log e por métrica. No laboratório, retenção de 7 dias e poucos alarmes.

**4. O que agrega na defesa de bancos de dados.** O defensor avisa quando ele mesmo deixa de enxergar. Um SOC cego e silencioso é pior que nenhum, porque dá a sensação de cobertura.

**5. Como encaixa na AWS (CDK).** Sintetizado sem erros:

```python
batimento = logs.MetricFilter(self, "Batimento", log_group=grupo, metric_namespace="Iosephus",
                              metric_name="CiclosConcluidos", metric_value="1",
                              filter_pattern=logs.FilterPattern.string_value("$.evento", "=", "ciclo_concluido"))
batimento.metric(statistic="Sum", period=Duration.minutes(5)).create_alarm(
    self, "MotorParado", threshold=1, evaluation_periods=2,
    comparison_operator=cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
    treat_missing_data=cloudwatch.TreatMissingData.BREACHING).add_alarm_action(acoes.SnsAction(avisos))
```

### 5.9 Laboratório e produção, lado a lado

**1. O que é.** A mesma arquitetura em dois tamanhos. O laboratório existe para aprender cada conceito gastando pouco. A produção paga por resiliência e isolamento.

**2. Estado atual no código.** O stack é só o laboratório, estimado no README em cerca de US$ 17,50 por mês, com orçamento de US$ 20 (`infra/cdk.json`). Lido.

**3. Por que essa decisão.** Os valores são aproximações de `us-east-1`.

| Peça | Laboratório | Produção | O que a produção compra |
|---|---|---|---|
| Computação | 1 EC2 `t4g.small` com Compose, cerca de US$ 12 | Fargate: 2 tarefas de API e 1 de motor, cerca de US$ 25 a 30, mais ALB, cerca de US$ 20 | Sobrevive à queda de uma máquina ou zona |
| MySQL | Container na EC2 | RDS em duas zonas, cerca de US$ 50 a 100 | Backup, réplica e recuperação pontual |
| MongoDB | Container na EC2 | Atlas ou DocumentDB, a partir de cerca de US$ 60 | O mesmo, para os eventos quentes |
| Fila | SQS, perto de zero | Kinesis sob demanda, cerca de US$ 30 por stream, mais o volume | Ordem e releitura do passado |
| Arquivo | S3 com Object Lock em Governance de 1 dia, centavos | Compliance de 180 dias, em conta separada | Imutabilidade que nem o administrador desfaz |
| Assinatura | 1 chave KMS, cerca de US$ 1 | A mesma, mais uma chave por cliente | Apagamento por destruição de chave |
| Segredos | 2 ou 3 segredos, cerca de US$ 1 | Todos, com rotação | Vazamento com prazo de validade |
| Rede | Sub-rede pública sem entrada, endpoint de gateway do S3 | Sub-redes isoladas, endpoints de interface, cerca de US$ 115, e WAF, cerca de US$ 10 | Sem caminho direto para a internet |
| Plano de controle | 1 trilha e regras do EventBridge, centavos | Trilha da organização e eventos de dados nas tabelas sensíveis | Cobertura de todas as contas |
| Detecção gerenciada | 30 dias de teste do GuardDuty e do Security Hub | Ligados em todas as contas | Linha de base pronta |
| Observabilidade | Logs por 7 dias e 3 alarmes, cerca de US$ 1 a 3 | 30 dias ou mais, painéis e rastros | Diagnóstico |
| Backup | Diário do volume, centavos | Cofre com trava e cópia em outra região | Backup que o atacante não apaga |
| **Total** | **Cerca de US$ 20 a 25 por mês** | **Da ordem de US$ 350 a 600 por mês, antes do volume** | |

Três recomendações para o laboratório:

- Use bancos em container como alvos monitorados, no seu computador ou numa EC2 um tamanho acima. Escolha imagens que auditam:
  - PostgreSQL com a extensão `pgaudit`. A imagem oficial não a traz, mas um Dockerfile de duas linhas instala o pacote `postgresql-<versão>-pgaudit`.
  - MariaDB ou Percona Server no lugar do MySQL Community, porque trazem plugin de auditoria.
  - Percona Server for MongoDB no lugar do MongoDB Community.

  Isso basta para toda a Fase 2 do plano de dados.
- Para o plano de controle, crie um RDS `db.t4g.micro`, faça os exercícios e apague no mesmo dia. Um RDS parado religa sozinho depois de 7 dias.
- Mantenha o freio de orçamento no laboratório. Ele só não pode ir para a produção.

Em produção, a separação que mais importa é por conta: uma para as cargas, uma para as ferramentas de segurança, onde roda o Iosephus, e uma só para o arquivo de logs. Quem compromete uma não alcança as outras.

**4. O que agrega na defesa de bancos de dados.** Você aprende e demonstra todos os conceitos por cerca de vinte dólares, e sabe exatamente o que cada dólar a mais de produção compra.

**5. Como encaixa na AWS (CDK).** O contexto `modo` escolhe entre os dois tamanhos no mesmo código. O exemplo mais claro é a retenção do Object Lock em 3.6.

## Pilar 6. Blindagem do próprio Iosephus

Quem opera o Iosephus enxerga os logs e as evidências de todos os clientes. Isso faz dele um alvo melhor que qualquer banco que ele protege. Este pilar trata das falhas do próprio defensor.

### 6.1 Sessões que podem ser revogadas

**1. O que é.** Um JWT é um token assinado que o servidor confere sem consultar nada. A contrapartida: ele vale até expirar. Revogar exige que o servidor guarde alguma informação. Três peças resolvem: um identificador por token (`jti`), um número de versão por usuário e uma lista de sessões.

**2. Estado atual no código.**

- O token tem só `sub` e `exp` (`api/app/auth.py:176`) e dura 8 horas (`api/app/config.py:45`).
- Um token emitido antes da troca de senha continuou respondendo 200. Não há rota de logout, e o botão "Sair" só apaga o token do navegador (`api/app/static/app.js:67`). Executado.
- O token fica em `sessionStorage` (`api/app/static/app.js:9`), onde qualquer script da página consegue lê-lo. A CSP restrita que você configurou reduz bastante esse risco, mas não o elimina.
- A assinatura é HS256 com segredo compartilhado. Quem ler o `.env` emite token de qualquer usuário, inclusive do ADMIN. Lido.

Dois pontos bons: o algoritmo é fixado na verificação (`api/app/auth.py:75`), e `_carregar` consulta o usuário a cada requisição (`api/app/auth.py:51`), então desativar um usuário já corta o acesso dele.

**3. Por que essa decisão.** Como o servidor já vai ao MySQL em toda requisição, revogar custa uma coluna:

```sql
ALTER TABLE usuarios ADD COLUMN token_versao INT UNSIGNED NOT NULL DEFAULT 0;
CREATE TABLE sessoes (
  jti         CHAR(32) PRIMARY KEY,
  usuario_id  INT UNSIGNED NOT NULL,
  criada_em   DATETIME NOT NULL,
  expira_em   DATETIME NOT NULL,
  revogada_em DATETIME,
  ip          VARCHAR(45),
  FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
);
```

```python
dados = jwt.decode(token, segredo, algorithms=["HS256"], audience="iosephus-painel", issuer="iosephus",
                   options={"require": ["exp", "iat", "sub", "jti", "ver"]})
# em _carregar: recusar se dados["ver"] != usuario.token_versao ou se a sessão jti estiver revogada
```

- Trocar a senha e "sair de todos os dispositivos" somam 1 em `token_versao`. Todo token antigo morre na hora.
- Logout marca a sessão como revogada.
- O token passa a viajar num cookie `HttpOnly; Secure; SameSite=Strict`. Script nenhum o lê.
- Vida curta, de 15 a 30 minutos, com renovação.

O que se perde: o JWT deixa de ser "sem estado", mas aqui ele já não era. O cookie exige conferir a origem das requisições que alteram dados, para evitar que outro site as dispare em nome do usuário.

**4. O que agrega na defesa de bancos de dados.** Um token roubado de um analista hoje dá 8 horas de acesso às evidências de todos os clientes, sem remédio. Passa a dar minutos, e pode ser cortado na hora.

**5. Como encaixa na AWS (CDK).** Duas alternativas gerenciadas. O Amazon Cognito cuida de login, MFA e revogação, e o ALB autentica antes de a requisição chegar à API. Ou a API assina os tokens com uma chave assimétrica do KMS, e os serviços que só verificam não conseguem emitir. A troca é menos código de autenticação seu por mais dependência do serviço.

### 6.2 MFA de verdade

**1. O que é.** Um segundo fator é algo além da senha. No TOTP, o servidor e o aplicativo do usuário guardam o mesmo segredo e, com o relógio, calculam o mesmo código de seis dígitos a cada 30 segundos. Uma *passkey* é um par de chaves preso ao endereço do site, e por isso não é enganada por uma página falsa.

**2. Estado atual no código.** A coluna `mfa_habilitado` existe (`db/mysql/01_schema.sql:52`) e vale `TRUE` para três usuários no seed (`db/mysql/03_seed_demo.sql:24`). A consulta do login não a lê (`api/app/auth.py:157`), e não há coluna para o segredo. Um usuário com `mfa_habilitado = 1` entrou só com a senha. Executado. O README registra isso como pendência.

**3. Por que essa decisão.**

- Login em dois passos. Senha correta devolve um token temporário, de 2 minutos, que só serve para a rota do segundo passo. Código correto devolve a sessão.
- O segredo do TOTP fica cifrado no banco. Em texto puro, quem lê a tabela clona o autenticador de todo mundo.
- Guarde o último passo de tempo aceito, para um código não valer duas vezes.
- Limite de tentativas também no segundo passo.
- Obrigatório por perfil, para ADMIN e analistas, e não por escolha do usuário.
- Pedir o código de novo antes de ações sensíveis: encerrar incidente, aprovar contenção, exportar evidência.

O que se perde: a recuperação de conta vira o elo fraco. Quem pode redefinir o MFA de alguém precisa ser um processo com duas pessoas. E o TOTP ainda cai em phishing feito em tempo real, por isso as passkeys vêm depois.

**4. O que agrega na defesa de bancos de dados.** A senha vazada de um analista deixa de abrir as evidências de todos os clientes.

**5. Como encaixa na AWS (CDK).** O segredo do TOTP é cifrado com uma chave simétrica do KMS, usando o identificador do usuário como contexto de criptografia. O Cognito entrega TOTP e passkeys prontos, se você optar por ele em 6.1.

### 6.3 Limite de tentativas compartilhado e o IP verdadeiro do cliente

**1. O que é.** Um limitador precisa de um contador que todos os processos enxerguem, e de uma operação *atômica*: somar e ler numa instrução só, sem que outro processo entre no meio.

**2. Estado atual no código.**

- O contador é um dicionário na memória de cada processo (`api/app/limites.py:12`, `api/app/auth.py:24`). Com 2 workers, 10 senhas erradas chegaram ao Argon2 antes do bloqueio. Reiniciar a API zerou tudo. Executado.
- O IP vem de `request.client.host` (`api/app/auth.py:147`). O `uvicorn --proxy-headers` (`api/Dockerfile:18`) só aceita o cabeçalho `X-Forwarded-For` quando a conexão vem de `127.0.0.1`. Para quem conecta de fora do container, isso nunca acontece: o log de acesso da API em container registrou toda conexão vinda do host com o IP do gateway da rede do compose (`172.18.0.1`). Executado.
- Consequência: pelo túnel SSM, todos os usuários têm o mesmo IP. O limite "por IP", de 20 falhas, passa a valer para todos juntos. Vinte erros de qualquer pessoa bloqueiam o login de todo mundo por 15 minutos. Atrás de um ALB será igual.
- O conserto ingênuo é pior. Com `--forwarded-allow-ips='*'`, o cabeçalho passa a ser forjável. Num teste com o par confiável, nove tentativas, cada uma com um `X-Forwarded-For` diferente, passaram todas por um limite de cinco. Executado.

**3. Por que essa decisão.**

- Contador compartilhado. No laboratório, o próprio MongoDB serve, numa coleção separada das evidências:

```python
from pymongo import ReturnDocument

def consumir(chave: str, maximo: int, janela_s: int) -> bool:
    agora = datetime.now(timezone.utc)
    doc = limites.find_one_and_update(
        {"_id": chave},
        {"$inc": {"n": 1}, "$setOnInsert": {"expira_em": agora + timedelta(seconds=janela_s)}},
        upsert=True, return_document=ReturnDocument.AFTER)
    return doc["n"] <= maximo

# uma vez: limites.create_index("expira_em", expireAfterSeconds=0)
```

Testei com quatro processos fazendo 40 tentativas cada, com limite de 5: exatamente 5 passaram, somando todos, sem nenhum erro de concorrência.

- Declare os proxies confiáveis pela faixa de endereços da rede (`FORWARDED_ALLOW_IPS`), nunca com `*`.
- Agrupe IPv6 por `/64`. Um único assinante recebe um bloco inteiro de endereços e pode usar um diferente a cada tentativa.
- Para o limite por conta, use atraso crescente em vez de bloqueio rígido. Bloqueio rígido vira arma: qualquer um tranca a conta de um analista.
- Na borda, uma regra de taxa do WAF só para a rota de login.

O que se perde: uma ida ao banco a cada tentativa de login, o que é irrelevante perto do custo do Argon2. A janela fixa deste exemplo é mais simples que a deslizante atual. E, como o TTL do MongoDB roda a cada minuto, o bloqueio pode durar até um minuto além da janela.

**4. O que agrega na defesa de bancos de dados.** A força bruta contra o painel, que é a porta para as evidências, deixa de ficar mais fácil a cada réplica que você acrescenta.

**5. Como encaixa na AWS (CDK).** Em produção, o contador vai para o DynamoDB, com `UpdateItem` atômico e expiração por item, ou para o ElastiCache. A regra do WAF, sintetizada sem erros:

```python
wafv2.CfnWebACL.RuleProperty(
    name="LimiteNoLogin", priority=1, action=wafv2.CfnWebACL.RuleActionProperty(block={}),
    visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
        cloud_watch_metrics_enabled=True, metric_name="login", sampled_requests_enabled=True),
    statement=wafv2.CfnWebACL.StatementProperty(rate_based_statement=wafv2.CfnWebACL.RateBasedStatementProperty(
        limit=100, aggregate_key_type="IP", evaluation_window_sec=300,
        scope_down_statement=wafv2.CfnWebACL.StatementProperty(byte_match_statement=wafv2.CfnWebACL.ByteMatchStatementProperty(
            field_to_match=wafv2.CfnWebACL.FieldToMatchProperty(uri_path={}),
            positional_constraint="STARTS_WITH", search_string="/api/auth/login",
            text_transformations=[wafv2.CfnWebACL.TextTransformationProperty(priority=0, type="NONE")])))))
```

### 6.4 Motor fora da API, com um líder só

**1. O que é.** Duas ideias diferentes, e as duas são necessárias:

- **Exclusão mútua**: garantir que só um processo execute.
- **Idempotência**: garantir que, se dois executarem mesmo assim, o resultado seja o de um.

Uma *trava de liderança* é o mecanismo da primeira: quem a segura é o líder, e os outros esperam.

**2. Estado atual no código.** Cada processo da API cria a própria thread do motor (`api/app/main.py:43`). Nada impede dois de rodarem juntos. Hoje funciona porque o `Dockerfile` sobe um processo só. A única barreira é um comentário: "uma réplica da API basta no MVP" (`api/app/main.py:23`). Executado (M4).

**3. Por que essa decisão.**

- O motor vira um comando próprio, `python -m app.worker`, e um serviço próprio no Compose, com a mesma imagem. A API sobe com `WORKER_ATIVO=false`.
- A liderança usa uma trava nomeada do MySQL:

```python
conexao = engine_sem_pool.connect()                  # dedicada: a trava pertence à sessão do MySQL
if conexao.execute(text("SELECT GET_LOCK('iosephus_motor', 0)")).scalar() != 1:
    return                                           # outro processo é o líder
# a cada ciclo, confirmar que ainda é o líder:
#   SELECT IS_USED_LOCK('iosephus_motor') = CONNECTION_ID()
```

Testei no MySQL 8.4.13: o primeiro processo recebe 1, o segundo recebe 0, e o segundo passa a receber 1 quando a sessão do primeiro termina.

- Uma armadilha apareceu no teste. Com o pool de conexões do SQLAlchemy, `close()` devolve a conexão ao pool e a trava continua presa. Use uma conexão fora do pool (`poolclass=NullPool`).
- Mantenha a chave única de 2.2 mesmo com um líder. Durante um deploy ou uma falha de rede, dois líderes podem coexistir por instantes.

A regra geral por trás disso: em sistemas distribuídos, "exatamente uma vez" se constrói com "pelo menos uma vez" mais idempotência.

O que se perde: mais um processo para operar, e um worker que precisa perceber quando perde a conexão que segurava a trava.

**4. O que agrega na defesa de bancos de dados.** Escalar a API deixa de duplicar incidentes, e a queda da API deixa de parar a detecção.

**5. Como encaixa na AWS (CDK).** É o serviço Fargate do motor em 5.6, com uma tarefa e implantação que para a antiga antes de subir a nova.

### 6.5 Credenciais de coletor com ciclo de vida

**1. O que é.** Tratar a chave de API como uma credencial que nasce, é usada, é trocada e é revogada, com cada uso atribuível a ela.

**2. Estado atual no código.**

- As chaves vivem em variáveis de ambiente, em texto puro (`api/app/config.py:42`), atrás de um `lru_cache` (`api/app/config.py:78`). Trocar uma chave é editar o `.env` e reiniciar a API.
- A `INGEST_API_KEY` do provedor vale para qualquer cliente.
- O evento não registra qual chave o entregou. O campo `fonte.coletor` é declarado pelo próprio coletor (`api/app/ingestao.py:22`).
- Não há validade, registro de último uso nem limite por chave. Lido.

Um ponto bom: a comparação é feita em tempo constante contra todas as chaves (`api/app/auth.py:101`).

**3. Por que essa decisão.**

- Uma tabela `coletores` com: cliente, nome, prefixo, hash da chave, datas de criação, expiração, revogação e último uso, e as fontes permitidas.
- A chave tem o formato `ios_<id>_<segredo>`. O banco guarda só o SHA-256 do segredo.
- Um cache de 30 a 60 segundos. A revogação vale em até um minuto, sem reiniciar nada.
- Durante a troca, duas chaves valem para o mesmo coletor. Isso é rotação sem interrupção.
- O `coletor_id` é gravado em cada evento e entra no hash canônico (3.2).
- Limite de taxa e cota por coletor.
- A chave do provedor é aposentada.

Por que SHA-256 aqui, e Argon2 nas senhas: a chave é um número aleatório de 256 bits, e não existe dicionário para testar contra ela. O Argon2 é lento de propósito, para proteger senhas fracas. Rodá-lo a cada requisição de ingestão seria um jeito fácil de derrubar a API. O semáforo que você pôs no login existe por esse motivo.

O que se perde: uma consulta por requisição, amortecida pelo cache, e a necessidade de uma tela ou de comandos na CLI para gerir as chaves.

**4. O que agrega na defesa de bancos de dados.** Quando uma chave vaza, você sabe quais eventos ela entregou, revoga em um minuto e o resto continua funcionando. Na custódia, a pergunta "quem entregou este log?" passa a ter resposta.

**5. Como encaixa na AWS (CDK).** Para fontes dentro da AWS, o melhor é não haver chave. As funções normalizadoras escrevem na fila com a role delas, e coletores em EC2 ou ECS assinam as requisições com a própria identidade IAM, num API Gateway com autorização IAM. Só os coletores de fora da AWS usam chave, guardada no Secrets Manager do lado deles.

### 6.6 Auditoria de si mesmo e saúde verdadeira

**1. O que é.** Os eventos de segurança do próprio defensor (logins, acessos negados) são telemetria como qualquer outra. E um verificador de saúde tem duas perguntas distintas: o processo está vivo? Ele consegue atender?

**2. Estado atual no código.**

- Não há registro de login, de falha de login nem de acesso negado. Lido.
- `/api/saude` responde 200 com o MongoDB parado, e não diz nada sobre o motor (`api/app/main.py:74`). Como o `HEALTHCHECK` do container só olha o código HTTP, ele nunca falha. Executado.
- O MongoDB e o MySQL do compose são edições Community, sem auditoria. O que um root fizer nos bancos do Iosephus não deixa rastro. Executado para o MongoDB (`modules: []`).
- `/api/docs` e `/api/openapi.json` respondem sem login (`api/app/main.py:50`). Executado.

**3. Por que essa decisão.**

- Os eventos próprios (login, falha, 403, 404 entre clientes, chave inválida, mudança de regra, leitura de evidência) entram no pipeline como fonte `iosephus`, na classe de autenticação. As mesmas regras de força bruta passam a proteger o painel.
- Uma cópia desses eventos segue por um caminho que não depende do Iosephus, e os alarmes sobre ele ficam fora dele. Um Iosephus comprometido não pode ser o único a saber disso.
- Duas rotas no lugar de uma: `/api/vivo`, que responde 200 se o processo responde, e `/api/pronto`, que responde 503 se algum banco falhar. O batimento do motor é o alarme de 5.8.
- A documentação da API é desligada por configuração fora do laboratório.

O que se perde: é preciso evitar o laço em que um evento próprio gera um alerta que gera outro evento. Eventos da fonte `iosephus` não geram eventos derivados.

**4. O que agrega na defesa de bancos de dados.** Uma tentativa de invadir o defensor vira incidente, em vez de silêncio.

**5. Como encaixa na AWS (CDK).** O ALB usa `/api/pronto` como verificação de saúde (`api.target_group.configure_health_check(path="/api/pronto")`, sintetizado). Em produção, os bancos do Iosephus são do RDS, com o log de auditoria publicado, e viram fontes monitoradas pelo próprio Iosephus.

### 6.7 CI com MongoDB real e cadeia de suprimentos

**1. O que é.** Testar contra o que roda em produção, e não contra uma imitação. E cuidar da *cadeia de suprimentos*: tudo que entra no seu build sem ter sido escrito por você, como actions, imagens-base e pacotes.

**2. Estado atual no código.** Os testes usam `mongomock` (`api/tests/test_fluxo.py:49`). Com isso, o `$jsonSchema`, o TTL, a role e os índices nunca são exercitados, e foi por essa fresta que a falha C1 passou. Rodei a suíte contra o MongoDB 8.0 real, sem alterar os testes, trocando só o cliente:

| Como | Resultado |
|---|---|
| Com a credencial `app_soc` | 8 erros: `not authorized ... insert: "indicadores_ameaca"`. A preparação do teste precisa de um privilégio que a aplicação não tem |
| Com root, banco como o `01_init.js` deixa | 8 erros: `E11000 duplicate key`. A fixture insere um indicador que o script de init já semeou, e o índice único, que o `mongomock` não tem, recusa |
| Com root, sem o indicador semeado | 23 passam |

Além disso, o CI não constrói a imagem Docker: o primeiro `docker build` de verdade acontece na máquina de produção. As dependências são faixas (`fastapi==0.165.*`, `cryptography>=43`). Não há auditoria de dependências, análise estática nem síntese do CDK. Lido.

Os pontos bons, conferidos: actions fixadas por SHA, token com permissão só de leitura e `persist-credentials: false`.

**3. Por que essa decisão.**

- Suba os bancos no CI com o próprio Compose. São as mesmas imagens e os mesmos scripts de inicialização da produção. Um arquivo de sobreposição publica as portas em `127.0.0.1` só no CI.
- A fixture passa a ter dois clientes: um root para preparar e conferir, e o `app_soc` para a aplicação. O indicador é gravado com `upsert`.
- Testes que só o banco real valida: o `$jsonSchema` recusa documento inválido, a role não consegue `delete`, `drop` nem `update` em evento, o TTL remove o que venceu e mantém o resto, o índice único barra o alerta duplicado.
- Construir a imagem e subir a pilha inteira como teste de fumaça.
- `pip-audit`, dependências com hash (`pip-compile --generate-hashes`), imagens-base por resumo criptográfico, e Dependabot para atualizar tudo isso.
- `ruff`, uma análise estática (`bandit` ou CodeQL) e uma varredura de segredos (`gitleaks`).
- Para `infra/`: síntese, `cdk-nag` e os testes de 5.2.

```yaml
# docker-compose.ci.yml
services:
  mysql:
    ports: ["127.0.0.1:3306:3306"]
  mongo:
    ports: ["127.0.0.1:27017:27017"]
    command: ["--wiredTigerCacheSizeGB", "0.25", "--setParameter", "ttlMonitorSleepSecs=1"]
```

```yaml
# trecho de .github/workflows/testes.yml
      - name: Bancos reais, com as imagens e os scripts de init da produção
        run: |
          ./scripts/gerar_env.sh > .env
          docker compose -f docker-compose.yml -f docker-compose.ci.yml up -d --wait mysql mongo
      - name: Testes
        working-directory: api
        run: |
          set -a; . ../.env; set +a
          export MYSQL_URL="mysql+pymysql://app_soc:${MYSQL_APP_PASSWORD}@127.0.0.1:3306/iosephus?charset=utf8mb4"
          export MONGO_URL="mongodb://app_soc:${MONGO_APP_PASSWORD}@127.0.0.1:27017/iosephus?authSource=iosephus"
          export MONGO_ROOT_URL="mongodb://root:${MONGO_ROOT_PASSWORD}@127.0.0.1:27017/?authSource=admin"
          pip install -r requirements-dev.txt
          IOSEPHUS_TESTE_MYSQL=1 pytest -q
      - name: A imagem constrói e a pilha sobe
        run: |
          docker compose -f docker-compose.yml -f docker-compose.ci.yml up -d --build --wait api
          curl -fsS http://127.0.0.1:8000/api/saude
```

O parâmetro `ttlMonitorSleepSecs=1` faz o MongoDB conferir os vencimentos a cada segundo, e não a cada minuto. Com ele, um teste de TTL leva segundos. Confirmei que funciona no 8.0. O workflow em si não foi executado no GitHub Actions. Rodei o equivalente à mão: os bancos do seu Compose, a suíte contra eles e a pilha inteira de pé com a imagem construída.

O que se perde: o CI fica mais lento, pelo tempo de subir os bancos, e os hashes de dependência dão trabalho a cada atualização.

**4. O que agrega na defesa de bancos de dados.** A próxima falha do tipo C1 é barrada no pull request. Um sistema que promete imutabilidade precisa de um teste que tente violá-la a cada commit.

**5. Como encaixa na AWS (CDK).** O deploy sai do seu computador e vai para o CI, sem chave de longa duração guardada no GitHub. O GitHub Actions troca um token próprio por credenciais temporárias, e a role só aceita o seu repositório e a sua branch. Sintetizado sem erros:

```python
github = iam.OpenIdConnectProvider(self, "GitHub", url="https://token.actions.githubusercontent.com",
                                   client_ids=["sts.amazonaws.com"])
iam.Role(self, "PapelDeDeploy", assumed_by=iam.WebIdentityPrincipal(
    github.open_id_connect_provider_arn,
    conditions={"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
                "StringLike": {"token.actions.githubusercontent.com:sub":
                               "repo:joaoheliodev/Iosephus:ref:refs/heads/main"}}))
```

## Roadmap em quatro fases

A ordem segue três regras. Elas valem mais que qualquer item isolado:

- Nenhuma regra nova antes de o motor estar consertado. Toda regra herdaria os defeitos de M1 a M6.
- Nenhuma ação automática antes das travas, e nenhuma trava antes de a detecção ter a taxa de acerto medida.
- Produção por último. Cada peça de produção troca dinheiro por resiliência, e só compensa quando a lógica já está certa.

```mermaid
flowchart TD
    subgraph F1["Fase 1. Fundação"]
        A1["Proteger os dados<br>do laboratório"]
        A2["CI com MongoDB real<br>e build da imagem"]
        A3["Fechar os furos<br>de integridade"]
        A4["Consertar o motor"]
        A5["Motor fora da API<br>e saúde verdadeira"]
        A6["Sessões, MFA<br>e limitador"]
        A7["Credenciais de coletor<br>e idempotência"]
        A8["Schema canônico<br>e primeiro parser"]
    end
    subgraph F2["Fase 2. Detecção de banco"]
        B1["Primitivas<br>e mais parsers"]
        B2["Regras do<br>plano de dados"]
        B3["Ingestão AWS<br>e plano de controle"]
        B4["Observabilidade<br>e avisos"]
    end
    subgraph F3["Fase 3. Custódia e linha de base"]
        C1["Lotes, Merkle<br>e verificador"]
        C2["Assinatura KMS"]
        C3["Arquivo com<br>Object Lock"]
        C4["Linha de base"]
    end
    subgraph F4["Fase 4. Resposta e produção"]
        D1["Playbooks<br>em simulação"]
        D2["Travas"]
        D3["Ações reais"]
        D4["Arquitetura<br>de produção"]
    end
    A2 --> A3
    A2 --> A4
    A2 --> A6
    A2 --> A7
    A4 --> A5
    A4 --> A8
    A7 --> A8
    A8 --> B1
    B1 --> B2
    B1 --> B3
    B2 --> B4
    B3 --> B4
    A3 --> C1
    C1 --> C2
    C2 --> C3
    B2 --> C4
    B4 --> D1
    C3 --> D1
    D1 --> D2
    D2 --> D3
    D3 --> D4
```

### Por onde começar amanhã

Quatro mudanças pequenas, que fecham os piores achados e não dependem de mais nada:

1. Snapshot do volume e imagem fixa (5.1). Fecha I1.
2. Role do MongoDB sem `update` em `eventos` (3.1). Fecha C1 e C3.
3. `$lastN` no lugar de `$push` (2.2). Fecha M6.
4. Chave única de deduplicação nos alertas (2.2). Fecha M4.

### Fase 1. Fundação: blindar o núcleo e ler o primeiro banco

| Ordem | O que fazer | Seções | Depende de |
|---|---|---|---|
| 1 | Proteger os dados do laboratório: snapshot, imagem fixa, volume separado, backup | 5.1 | Nada |
| 2 | CI com MongoDB real, build da imagem e auditoria de dependências | 6.7 | Nada |
| 3 | Integridade: role sem `update`, coleção `evidencias`, hash canônico, gatilhos, contas separadas | 3.1, 3.2, 3.3 | 2 |
| 4 | Motor: gatilho por chegada, checkpoint, `$lastN`, chave única, isolamento por regra, SLA padrão | 2.1, 2.2 | 2 |
| 5 | Motor como processo próprio com líder único; rotas de saúde separadas | 6.4, 6.6 | 4 |
| 6 | Sessões revogáveis, MFA e limitador compartilhado | 6.1, 6.2, 6.3 | 2 |
| 7 | Credenciais de coletor em tabela; idempotência de lote; validação de relógio | 6.5, 1.5 | 2 |
| 8 | Schema canônico, registro de parsers e o primeiro parser (PostgreSQL com `pgaudit`, em container); regra 15 reescrita sobre a classe de autenticação | 1.1, 1.2 | 4 e 7 |

**Pronta quando:**

- Os comandos de integridade do Apêndice A (C1, C2 e C4 a C6) deixam de funcionar, e cada um virou um teste no CI.
- Os cenários de atraso, ordem invertida, reenvio e dois motores passam como testes permanentes.
- O CI sobe MongoDB e MySQL reais e constrói a imagem.
- A regra 15 dispara com log real de PostgreSQL e continua disparando com o simulador de RDP.

**O que estudar:** privilégio mínimo no MySQL e no MongoDB, transações e travas de linha, condição de corrida e idempotência, funções de hash, TOTP (RFC 6238), testes de integração com containers.

### Fase 2. Detecção de banco de dados, nos dois planos

| Ordem | O que fazer | Seções | Depende de |
|---|---|---|---|
| 1 | Primitivas declarativas e validação de regras ao salvar | 2.3 | Fase 1, item 8 |
| 2 | Parsers de MySQL e de MongoDB, cada um com amostras reais | 1.2 | 1 |
| 3 | Regras determinísticas do plano de dados, começando por auditoria, privilégio e schema | 2.4 | 1 |
| 4 | Um cenário positivo e um negativo por regra, no CI | 2.8 | 3 |
| 5 | Stack de detecção em modo laboratório: SQS, trilha, regra do EventBridge, normalizador Lambda | 1.3, 5.2, 5.3 | 1 |
| 6 | Regras do plano de controle, exercitadas com um RDS criado e apagado no mesmo dia | 2.6 | 5 |
| 7 | Logs de um RDS PostgreSQL pelo CloudWatch | 1.4 | 5 |
| 8 | Injeção de SQL pelo comportamento | 2.5 | 2 e 3 |
| 9 | Logs estruturados, alarmes e avisos por SNS | 5.8, 4.1 | 5 |

**Pronta quando:**

- Cada linha implementada das tabelas de 2.4 e 2.6 tem um simulador e um teste.
- Um snapshot tornado público no laboratório vira incidente em menos de um minuto.
- Parar o worker dispara o alarme de motor parado.

**O que estudar:** tempo de evento e tempo de chegada (a base de processamento de streams), CloudTrail e EventBridge, políticas IAM, o formato de auditoria de três bancos, MITRE ATT&CK.

> **Andamento da Fase 2 (19/12/2026):** já estão implementados o leitor de auditoria do MySQL/MariaDB (`mysql-audit`) e o do celular do AgroGestor (`agrogestor-campo`), as primitivas declarativas `evento_unico` e `limiar_por_ip` com as regras 20 a 26 (`db/mysql/04_regras_banco_de_dados.sql`), o `id_origem` para ingestão idempotente entre lotes e o coletor do CloudWatch Logs (`api/app/coletor_cloudwatch.py`, com permissão opcional `coletor_grupos_logs` no CDK). Guia de ligação: [`docs/integracoes/systemagro.md`](integracoes/systemagro.md) (era `agrogestor.md`). Faltam: parser de MongoDB, CloudTrail pelo EventBridge, detecção de injeção de SQL por comportamento e os alarmes/avisos por SNS.

### Fase 3. Custódia forense e linha de base

| Ordem | O que fazer | Seções | Depende de |
|---|---|---|---|
| 1 | Numeração por cliente, lotes, árvore de Merkle, checkpoints e o comando verificador | 3.4, 3.7 | Fase 1, item 3 |
| 2 | Assinatura dos checkpoints com KMS e conferência fora da AWS | 3.5 | 1 |
| 3 | Arquivo no S3 com Object Lock em Governance; Legal Hold no lugar de `preservado` | 3.6 | 2 |
| 4 | Registro de acesso à evidência e pacote exportável | 3.7 | 1 |
| 5 | Linha de base em modo silencioso: primeira vez, desvio de volume, modelo de consulta | 2.7 | Fase 2, com semanas de dados |
| 6 | GuardDuty como fonte e achados no Security Hub | 5.7 | Fase 2, item 5 |

**Pronta quando:**

- Alterar um byte de um evento antigo no MongoDB faz o verificador acusar em até um dia.
- Uma pessoa de fora confere um pacote de evidência tendo só a chave pública.
- Apagar um objeto do arquivo é negado.

**O que estudar:** árvores de Merkle e Certificate Transparency (RFC 6962), o conceito de assinatura digital, mediana e desvio absoluto mediano, retenção de dados e LGPD.

Só passe o Object Lock para o modo Compliance depois de um mês em Governance sem precisar apagar nada à mão.

### Fase 4. Resposta automática e arquitetura de produção

| Ordem | O que fazer | Seções | Depende de |
|---|---|---|---|
| 1 | Barramento de achados e playbooks em modo simulação | 4.1 | Fases 2 e 3 |
| 2 | Travas: lista de proteção, limites, disjuntor, chave geral, registro | 4.5 | 1 |
| 3 | Ações automáticas de raio baixo: snapshot público, regra aberta, IP no WAF | 4.2, 4.4 | 2 |
| 4 | Ações com aprovação humana: sessão, conta, segredo, sessões IAM, quarentena | 4.3, 4.4 | 3 |
| 5 | Arquitetura de produção: contas separadas, Fargate, ALB com TLS e WAF, Kinesis e Firehose, bancos gerenciados, endpoints, rotação de segredos, Object Lock em Compliance, deploy por OIDC | 5.3 a 5.9 | 4 |

**Pronta quando:**

- Cada playbook rodou semanas em simulação, com a taxa de acerto registrada.
- Cada ação passou por um exercício de ida e volta: aplicar e desfazer.
- Desligar a chave geral faz tudo voltar à simulação.
- A perda de uma zona não interrompe a detecção.

**O que estudar:** máquinas de estado, políticas IAM com condições, modos de falha de automação, redes na AWS (sub-redes, rotas e endpoints).

## Apêndice A. Como reproduzir os achados

Rode só no seu ambiente local, na raiz do repositório. Os comandos alteram os dados de demonstração, e `docker compose down -v` zera tudo depois. Antes, suba a pilha, defina a senha de um analista e rode o simulador, como no README.

Executei todos os comandos abaixo nesta forma, contra a pilha do seu `docker-compose.yml` com a API em container. As senhas das contas da aplicação são lidas dentro dos containers, que já as recebem do compose. Assim elas não passam pela linha de comando do seu computador, o mesmo cuidado que o seu healthcheck do MySQL toma.

**C1. Apagar uma evidência sem permissão de `delete`**

```bash
docker compose exec -T mongo sh -c 'mongosh "mongodb://app_soc:$MONGO_APP_PASSWORD@localhost/iosephus?authSource=iosephus" --quiet --eval "$(cat)"' <<'JS'
const alvo = db.eventos.findOne({preservado: true})._id;
try { db.eventos.deleteOne({_id: alvo}) } catch (e) { print("delete:", e.codeName) }
printjson(db.eventos.updateOne({_id: alvo}, {$set: {preservado: false, recebido_em: new Date("2000-01-01")}}));
sleep(70000);
print("ainda existe:", db.eventos.countDocuments({_id: alvo}));
JS
```

Esperado hoje: `delete: Unauthorized`, depois `modifiedCount: 1` e, passados 70 segundos, `ainda existe: 0`. No painel, a evidência aparece como `AUSENTE`. Depois da correção de 3.1, o `updateOne` também deve ser negado.

**C2. Alterar o que o analista lê sem quebrar o selo**

```bash
docker compose exec -T mongo sh -c 'mongosh "mongodb://app_soc:$MONGO_APP_PASSWORD@localhost/iosephus?authSource=iosephus" --quiet --eval "$(cat)"' <<'JS'
printjson(db.eventos.updateOne({preservado: true, "dados.evento_id": 4624}, {$set: {"rede.ip_origem": "198.51.100.77"}}));
JS
```

Esperado hoje: no detalhe do incidente, o logon bem-sucedido aparece com o IP `198.51.100.77` e o selo `INTEGRA`.

**C4, C5 e C6. O que a conta da API consegue no MySQL**

```bash
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_APP_PASSWORD" mysql -uapp_soc iosephus' <<'SQL'
INSERT INTO incidente_historico (incidente_id, usuario_id, status_anterior, status_novo, comentario, registrado_em)
SELECT MIN(id), 6, 'ABERTO', 'EM_ANALISE', 'forjado', '2020-01-01' FROM incidentes;
UPDATE incidentes SET severidade = 'BAIXA', organizacao_id = 1 ORDER BY id LIMIT 1;
UPDATE usuarios SET senha_hash = '!' WHERE email = 'admin@iosephus.local';
SQL
```

Esperado hoje: os três comandos são aceitos sem erro. O histórico ganha uma linha de 2020 em nome de outro analista, e o incidente muda de cliente e de severidade. O terceiro comando grava um hash inválido de propósito, só para mostrar que a coluna é gravável por essa conta. Com um hash Argon2 de verdade, o atacante entraria como ADMIN. Depois das correções de 3.3, os três devem ser negados ou neutralizados.

**S1 e S2. Token antigo e MFA**

Rode os três em sequência, no mesmo terminal. No primeiro, troque `SUA-SENHA` pela senha atual do `analista2`. O segundo pede uma senha nova.

```bash
TOKEN=$(curl -s -H 'Content-Type: application/json' -d '{"email":"analista2@iosephus.local","senha":"SUA-SENHA"}' http://127.0.0.1:8000/api/auth/login | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
```

```bash
docker compose exec api python -m app.cli definir-senha analista2@iosephus.local
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/api/auth/eu
```

Esperado hoje: o primeiro funciona só com a senha, embora `analista2` tenha `mfa_habilitado = TRUE`. O terceiro, depois da troca de senha, ainda devolve `200`.

**M1. Ataque entregue com atraso**

O primeiro comando cria uma cópia do simulador com 25 minutos de atraso. O arquivo do repositório não muda.

```bash
sed 's/timedelta(minutes=9, seconds=30)/timedelta(minutes=25)/' scripts/simular_ataque.py > /tmp/simular_atrasado.py
```

```bash
INGEST_API_KEY=$(grep INGEST_API_KEY .env | cut -d= -f2) python3 /tmp/simular_atrasado.py
```

Esperado hoje: os 45 eventos são aceitos e, mesmo depois de um minuto, nenhum incidente novo aparece.

**I1. A imagem que muda a cada atualização**

Com o ambiente Python de `infra/` ativado, como no README:

```bash
cd infra && npx aws-cdk@2 synth | grep -A3 "ImageId"
```

Esperado hoje: `ImageId` aparece como `Ref: SsmParameterValue…`, uma referência ao parâmetro, e não um ID `ami-…` fixo.

**Os que não cabem num comando**

- **M4 (dois motores)**: rode `docker compose exec api python -m app.cli correlacionar` em dois terminais ao mesmo tempo, logo depois do simulador. À mão é difícil acertar o mesmo instante, então pode levar várias tentativas. Nos meus testes, com os dois processos sincronizados por script, duplicou em 12 de 12.
- **M6 (ataque barulhento)**: exige inserir cerca de 900 mil eventos de falha para o mesmo IP e ativo dentro da janela.
- **S3 (limite por processo)**: rode a API com `uvicorn --workers 2`, por exemplo trocando o comando do serviço num arquivo de sobreposição do compose, e envie senhas erradas em conexões separadas.

## Apêndice B. Fontes

Documentação consultada para os pontos marcados como "Documentação":

- [CDK: `MachineImage` e o aviso sobre substituição de instância](https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_ec2.MachineImage.html)
- [CloudFormation: tipos de parâmetro do Systems Manager](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/systems-manager-parameter-types.html)
- [RDS: Database Activity Streams](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/DBActivityStreams.html) e [Aurora: Database Activity Streams](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/DBActivityStreams.html)
- [RDS: auditoria com `pgaudit`](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.PostgreSQL.CommonDBATasks.pgaudit.auditing.html)
- [MongoDB: mensagens de auditoria em OCSF](https://www.mongodb.com/docs/manual/reference/audit-message/ocsf/) e [configuração de auditoria](https://www.mongodb.com/docs/manual/tutorial/configure-auditing/)
- [MongoDB: acumulador `$lastN`](https://www.mongodb.com/docs/v7.0/reference/operator/aggregation/lastN/)
- [OCSF: Datastore Activity (espelho da Tenzir)](https://docs.tenzir.com/reference/ocsf/1-3-0/classes/datastore_activity) e [User Access Management](https://docs.tenzir.com/reference/ocsf/1-7-0/classes/user_access). O site oficial é `schema.ocsf.io`, que não consegui abrir durante a auditoria.
- [EventBridge: eventos entregues pelo CloudTrail](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html) e [eventos somente leitura](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail-management.html)
- [S3: Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
- [KMS: API `Sign`](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html)
- [EC2: rastreamento de conexões em Security Groups](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html)
- [IAM: revogar credenciais temporárias de uma role](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)
- [Security Hub: `BatchImportFindings`](https://docs.aws.amazon.com/securityhub/latest/userguide/finding-update-batchimportfindings.html) e [integração com produtos próprios](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-custom-providers.html)
- [GuardDuty: RDS Protection](https://docs.aws.amazon.com/guardduty/latest/ug/rds-protection.html)
- [Incident Manager: mudança de disponibilidade](https://docs.aws.amazon.com/incident-manager/latest/userguide/incident-manager-availability-change.html)
- [Fim do Amazon QLDB (InfoQ)](https://www.infoq.com/news/2024/07/aws-kill-qldb)
- [MITRE ATT&CK: T1213.006, Databases](https://attack.mitre.org/techniques/T1213/006/)
- [Correlações do Sigma (documentação da Sekoia)](https://docs.sekoia.io/xdr/features/detect/sigma)
