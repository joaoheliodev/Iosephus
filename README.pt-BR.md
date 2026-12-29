<div align="center">

# IOSEPHVS · *custos datorum*

**MVP de SOC-as-a-Service para pequenas empresas e prefeituras**

Recebe logs de segurança, correlaciona ataques, abre incidentes com prazo de SLA e mantém cadeia de custódia criptográfica das evidências digitais.

🌐 [English](./README.md) · **Português (Brasil)**

[![Testes CI](https://github.com/joaoheliodev/Iosephus/actions/workflows/testes.yml/badge.svg)](https://github.com/joaoheliodev/Iosephus/actions/workflows/testes.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.165-009688?logo=fastapi&logoColor=white)
![MySQL 8.4](https://img.shields.io/badge/MySQL-8.4-4479A1?logo=mysql&logoColor=white)
![MongoDB 8.0](https://img.shields.io/badge/MongoDB-8.0-47A248?logo=mongodb&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![AWS CDK](https://img.shields.io/badge/AWS_CDK-v2-FF9900?logo=amazonaws&logoColor=white)

</div>

---

## Sumário

- [Arquitetura e Princípio Central](#arquitetura-e-princípio-central)
- [O que o MVP faz](#o-que-o-mvp-faz)
- [Cadeia de Custódia](#cadeia-de-custódia)
- [Segurança e Conformidade](#segurança-e-conformidade)
- [Rodar na sua máquina](#rodar-na-sua-máquina)
- [Cenário de Demonstração: Vale Verde](#cenário-de-demonstração-vale-verde)
- [Enviar logs de verdade](#enviar-logs-de-verdade)
- [Coletor do CloudWatch Logs](#coletor-do-cloudwatch-logs)
- [Visão Geral da API](#visão-geral-da-api)
- [CLI de Administração](#cli-de-administração)
- [Atualizar de uma versão anterior](#atualizar-de-uma-versão-anterior)
- [Subir na AWS (CDK)](#subir-na-aws-cdk)
- [Testes e CI](#testes-e-ci)
- [Estrutura do Projeto](#estrutura-do-projeto)
- [Próximos Passos](#próximos-passos)

---

## Arquitetura e Princípio Central

O Iosephus parte de um princípio claro de persistência poliglota:

> **MongoDB guarda o fato bruto; MySQL guarda a decisão.**
> Os dois bancos se ligam exclusivamente por `ObjectId` + hash `SHA-256`, nunca por chave estrangeira entre bancos.

```mermaid
flowchart LR
    C["Coletores\nWindows · PostgreSQL · MySQL · SystemAgro\nCloudWatch Logs · Simulador"] -->|"POST /api/eventos\nchave própria por coletor"| API["API FastAPI\nconta ios_api"]
    API -->|"SHA-256 do evento inteiro\n+ corpo OCSF derivado"| MONGO[("MongoDB 8.0\neventos (TTL 180 d) · alertas\nevidencias (só acréscimo)")]
    MOTOR["Motor (worker)\nconta ios_motor\num líder por vez"] -->|"lê o corpo OCSF\na cada 30 s"| MONGO
    MOTOR -->|"1. copia a evidência"| MONGO
    MOTOR -->|"2. COMMIT: incidente, SLA,\nObjectId + hash, histórico"| MYSQL[("MySQL 8.4\nincidentes · SLA · ativos\nhistórico encadeado")]
    ADMIN["CLI de administração\nconta ios_admin"] -->|"senhas, MFA, chaves de coletor"| MYSQL
    MYSQL --> DASH["Dashboard SOC\nsenha + código TOTP"]
    MONGO -.->|"recalcula os hashes\nao abrir o incidente"| DASH
```

São três processos com a mesma imagem: a **API** (ingestão e dashboard), o **motor** (correlação, promoção e reconciliação) e a **CLI de administração**, que só roda quando chamada. Cada um entra nos bancos com a **própria conta**, e cada conta só pode o que o processo precisa:

| Conta | MySQL | MongoDB |
|---|---|---|
| `ios_api` | Lê o cadastro; muda só status, analista e datas do incidente (`GRANT` por coluna); acrescenta ao histórico; abre e revoga sessões | Insere eventos; lê alertas e evidências; nada de `update` em evidência |
| `ios_motor` | Cria incidentes, vínculos de evidência e histórico; não lê usuários | Lê eventos; cria alertas; **só acrescenta** em `evidencias` |
| `ios_admin` | Troca senha e MFA; cria e revoga coletores | Não tem acesso |

Nenhuma das três tem `DELETE`. Se a API for invadida, o atacante não consegue trocar a senha de ninguém, criar incidente falso nem apagar uma evidência.

### Garantia de Consistência entre Bancos

Quando um alerta vira incidente, o motor segue uma ordem fixa:

1. **Cópia da evidência (MongoDB)**: os eventos do alerta são copiados para `evidencias`, uma coleção sem TTL onde nem o motor pode alterar ou apagar nada. O índice único por evento faz a cópia valer uma vez só.
2. **Transação no MySQL (`COMMIT`)**: grava o incidente com os prazos de `politicas_sla`, o ativo atacado, o `ObjectId` + `SHA-256` de cada evidência e a primeira linha do histórico. A tabela `incidente_alerta` impede que o mesmo alerta gere dois incidentes, mesmo com dois motores ao mesmo tempo.
3. **Pós-commit**: o alerta é marcado como `PROMOVIDO`.

Se o processo cair entre os passos, a **reconciliação** (a cada 5 min) termina o que ficou pela metade. Todos os passos podem ser repetidos sem efeito duplicado.

---

## O que o MVP faz

- **Ingestão de logs (`POST /api/eventos`)**
  - Cada coletor tem a **própria chave** (`ios_<id>_<segredo>`), criada pela CLI e presa a uma organização: tentar gravar em outra dá `403`. O banco guarda só o SHA-256 da chave; revogar vale em até 30 s.
  - Lotes de 1 a 1.000 eventos, até 10 MB. Com `lote_id`, um **reenvio depois de timeout não duplica nada**: o mesmo lote e a mesma posição geram o mesmo `evento_uid`, que é único no banco.
  - **Relógio conferido**: a data do evento precisa estar entre 180 dias atrás e 5 minutos no futuro (`422` fora disso). IPs são validados, e um `ativo_id` de outra organização é recusado.
  - Calcula o hash do evento na chegada e o **normaliza para OCSF** (Open Cybersecurity Schema Framework) quando o formato é conhecido: o motor lê esse corpo comum, não o log de cada produto.

- **Motor de correlação (processo `motor`)**
  - Processo próprio. Pode haver mais de um de pé: uma trava no MySQL (`GET_LOCK`) garante que **só um** roda os ciclos, e o reserva assume em até 30 s se o líder cair. `/api/saude` mostra o último ciclo.
  - Busca pelo **horário de chegada** (com um checkpoint e 2 min de sobreposição), mas mede a janela pelo **horário do evento**: log atrasado, fora de ordem ou reenviado continua sendo detectado.
  - **Regra 15** (`forca_bruta_com_sucesso`, MITRE ATT&CK `T1110.001`): 20 ou mais falhas de login seguidas de um login bem-sucedido, do mesmo IP contra o mesmo ativo, em 10 minutos. Como lê o corpo OCSF (classe Authentication 3002), a mesma regra pega **RDP no Windows** (eventos 4625/4624), **senha errada no PostgreSQL ou no MySQL** (`mysql-audit`) e **logins do celular do SystemAgro** (`systemagro-campo`, apelido `agrogestor-campo`).
  - **Dois tipos declarativos** cobrem bancos de dados e o SystemAgro (`db/mysql/04_regras_banco_de_dados.sql`, regras 20–26 e 31, com a 26 desligada; `db/mysql/05_regras_equipe_e_folha.sql`, regras 27–30; e `db/mysql/06_regras_login.sql`, regras 32–33):
    - `evento_unico`: abre um alerta por evento que passa num `filtro` declarativo (`classe_ocsf`, `atividades`, `status`, `formatos`, `campos`), como `GRANT`/`REVOKE`, mudança de conta, `DROP`/`TRUNCATE` (inclusive dentro de comentário executável `/*! */`), estrutura alterada ou copiada, conta/PIN alterado ou conta bloqueada no SystemAgro. Eventos repetidos do mesmo IP contra o mesmo ativo caem no incidente já aberto.
    - `limiar_por_ip`: conta `N` eventos do mesmo IP contra o mesmo ativo em `janela_min` minutos (por exemplo, senhas erradas sem acerto ou login vindo de fora da lista CIDR `ip_fora_de`).
  - **IPv6 conta por rede `/64`** nas três condições: cada casa ou celular recebe uma `/64` inteira, e trocar de IP dentro dela a cada tentativa não esconde o ataque. A exceção é a regra com `ip_fora_de`, em que cada IP conta sozinho.
  - Deduplicação atômica (chave única por ataque e janela); ataques seguidos contra o mesmo alvo entram **no incidente que já está aberto**. Uma regra com defeito é isolada e não para as outras.
  - Enriquece com `indicadores_ameaca` (IoCs): IP malicioso conhecido eleva a severidade para `CRITICA`.

- **Gestão de incidentes e SLA**
  - Prazos de resposta e resolução vêm da política do cliente; sem ela, da política do provedor, com uma nota no histórico. O alerta só fica parado (`SEM_SLA`) se nenhuma das duas existir.
  - Cruza o ativo atacado com vulnerabilidades abertas de severidade alta ou crítica.
  - Ciclo de vida **NIST SP 800-61** só para frente: `ABERTO` → `EM_ANALISE` → `CONTIDO` → `ERRADICADO` → `RECUPERADO` → `ENCERRADO`. Um gatilho no MySQL garante isso mesmo para quem tem root no banco.
  - "Assumir" usa concorrência otimista: dois analistas ao mesmo tempo, o segundo recebe `409`.

- **Dashboard SOC (HTML, CSS e JavaScript puro)**
  - Login em dois passos: senha e depois o código de 6 dígitos do aplicativo autenticador.
  - Fila ordenada pelo prazo do SLA e KPIs (*Abertos*, *Críticos*, *Sem analista*, *SLA estourado*), atualizados a cada 30 s.
  - Ao abrir um incidente, confere cada evidência (`INTEGRA`, `ADULTERADA` ou `AUSENTE`) e a corrente do histórico (`CADEIA ÍNTEGRA` ou `CADEIA QUEBRADA`).
  - Aba **Projetos** (`/#projetos`): quem está conectado, o que cada um envia e de onde, o último evento de cada fonte e os incidentes abertos. Um coletor que parou aparece como *Sem sinal* em 5 min, em vez de se esconder atrás de uma fila vazia.
  - O token dura 30 min e é renovado sozinho enquanto o painel está aberto, até o teto de 8 h. **Sair revoga a sessão no servidor.**

---

## Cadeia de Custódia

"Cadeia de custódia" é poder provar que a evidência mostrada hoje é a mesma que chegou. O Iosephus faz isso em três camadas:

1. **Selo do evento.** Na chegada, a API calcula o SHA-256 de uma forma canônica do **evento inteiro**: organização, coletor, lote, ativo, fonte, horários, severidade, rede, dados e o log bruto (`app/dominio.py`, `CAMPOS_DO_HASH`). Selar só o log bruto não bastaria: alguém poderia trocar o IP de origem que o analista lê sem quebrar nada. O corpo OCSF fica de fora de propósito; se um parser melhorar, dá para refazê-lo sem invalidar o selo.
2. **Cópia de evidência.** Na promoção, o evento é copiado para `evidencias`, e o MySQL guarda o `ObjectId` e o hash. Ao abrir o incidente, o painel recalcula o hash da cópia e compara com o do MySQL. Alterar a cópia no MongoDB, mesmo como root, aparece como `ADULTERADA`.
3. **Histórico encadeado.** Um gatilho no MySQL (`historico_encadeia`) grava, em cada linha da auditoria, o hash da linha anterior e o hash dela mesma, como uma corrente. Reescrever ou apagar uma linha do meio quebra a corrente, e o painel mostra `CADEIA QUEBRADA`.

**O que ainda não cobre:** quem tiver root nos **dois** bancos pode recalcular todos os hashes e reescrever a corrente inteira, ou apagar as últimas linhas. A resposta é ancorar a corrente fora do servidor, com checkpoints assinados no AWS KMS e cópia em S3 Object Lock. Isso é a Fase 3 do [plano de evolução](docs/auditoria-e-evolucao.md).

---

## Segurança e Conformidade

| Camada | Implementação |
|---|---|
| **Segredos fail-closed** | A API não sobe sem `JWT_SECRET` (32+ caracteres) e `MFA_CHAVE` (chave Fernet válida). API e motor conferem a versão do schema ao subir e recusam banco de outra versão. `hide_input_in_errors=True` evita segredo em log. |
| **Login** | Senhas com **Argon2id** e verificação com hash falso em tempo constante (inclusive para conta sem senha); **segundo fator TOTP** (RFC 6238) obrigatório por padrão, com o segredo cifrado no banco (Fernet) e cada código valendo uma vez só; teto de 4 verificações Argon2 simultâneas (`503`) contra exaustão de RAM; contas `SERVICO` bloqueadas no dashboard. |
| **Limite de tentativas** | 5 erros por IP + e-mail e 20 por IP público em 15 min (`429` + `Retry-After`); 5 códigos TOTP errados por conta. Os contadores ficam no MongoDB e valem **entre processos e reinícios**. IPv6 é agrupado por /64. `X-Forwarded-For` só é aceito de `FORWARDED_ALLOW_IPS`. |
| **Sessões revogáveis** | Cada token aponta para uma linha de `sessoes` (`jti`) e carrega `aud`, `iss` e a versão da conta. Sair revoga a sessão; trocar a senha, mexer no MFA ou `sessoes-encerrar` derrubam **todas** as sessões da conta. |
| **Coletores** | Uma chave por coletor, só o hash guardado, comparação em tempo constante, validade opcional, registro de último uso e limite de 600 requisições/min por coletor. |
| **RBAC e multi-tenancy** | 5 perfis (`ADMIN`, `ANALISTA_N1`, `ANALISTA_N2`, `GESTOR_CLIENTE`, `SERVICO`) com permissões granulares. Coletor preso à organização e checagem de dono do `ativo_id`; incidente de outro cliente responde `404`. |
| **Privilégio mínimo** | Uma conta por processo em cada banco (tabela acima), `GRANT` por coluna, papéis customizados no MongoDB, nenhum `DELETE`. Gatilhos impedem voltar status, mudar o cliente ou a data de abertura de um incidente. |
| **Web** | Limite de corpo (`413` acima de 64 KB, ou 10 MB em `/api/eventos`, inclusive em chunks); renderização só por `textContent`; `Content-Security-Policy`; `Cache-Control: no-store` em `/api/*`; `X-Frame-Options: DENY`; `nosniff`; `Referrer-Policy: no-referrer`; `/api/docs` desligado por padrão. |
| **Containers e infra** | Processos sem root (`uid 10001`); bancos sem porta no host; healthchecks de verdade (`/api/pronto` consulta os bancos; o motor publica batimento). Na AWS: AMI fixa, proteção contra término, backup diário, VPC Flow Logs e IAM mínimo (detalhes em [Subir na AWS](#subir-na-aws-cdk)). |
| **Preparação para LGPD** | O schema modela `pequeno_porte_lgpd` (prazos em dobro da ANPD), `ciencia_dados_pessoais_em`, `comunicado_anpd_em` e CNPJ alfanumérico (`CHAR(14)`). |

---

## Rodar na sua máquina

**Pré-requisitos:** Docker com o plugin Compose, e Python 3.9+ para o simulador.

```bash
# 1. Segredos aleatórios (.env legível só por você)
./scripts/gerar_env.sh > .env && chmod 600 .env

# 2. Constrói as imagens (API, motor e CLI de administração) e sobe tudo.
#    Na primeira vez, os bancos criam schema, contas e dados de demonstração.
docker compose --profile admin build
docker compose up -d --wait

# 3. Senha de um analista de demonstração (mínimo de 12 caracteres)
docker compose run --rm admin definir-senha analista2@iosephus.local

# 4. Segundo fator: mostra o segredo uma única vez
docker compose run --rm admin mfa-ativar analista2@iosephus.local

# 5. Chave de um coletor da Prefeitura de Vale Verde (organização 7) e o ataque simulado.
#    O -T tira o terminal interativo, para a chave sair limpa no $(...)
export COLETOR_CHAVE=$(docker compose run --rm -T admin coletor-criar 7 simulador)
python3 scripts/simular_ataque.py
```

No passo 4, abra o aplicativo autenticador (Google Authenticator, Microsoft Authenticator, Aegis, 1Password...), escolha **inserir chave manualmente** e digite o segredo mostrado. Se preferir QR code, a primeira linha (`otpauth://...`) vira um em qualquer gerador, por exemplo `qrencode -t ansiutf8 'otpauth://...'`.

Abra **http://127.0.0.1:8000**, entre como `analista2@iosephus.local` e digite o código do aplicativo. O incidente aparece em até 30 segundos.

> **Sem aplicativo autenticador à mão?** Só para demonstração local: acrescente `MFA_OBRIGATORIO=false` ao `.env` e rode `docker compose up -d` de novo. O login passa a pedir só a senha, mas contas que já cadastraram MFA continuam pedindo o código.

A documentação interativa da API fica desligada por padrão. Para ligar no laboratório, acrescente `API_DOCS=true` ao `.env` e abra **http://127.0.0.1:8000/api/docs**.

### Usuários de Demonstração

Todos começam **sem senha válida** (`senha_hash = '!'`) até que a senha seja definida pela CLI. Com o MFA obrigatório, também precisam de `mfa-ativar` antes do primeiro login.

| E-mail | Perfil | Pode |
|---|---|---|
| `admin@iosephus.local` | `ADMIN` | Tudo (gerenciar usuários, regras e incidentes) |
| `analista2@iosephus.local`, `analista3@iosephus.local` | `ANALISTA_N2` | Assumir, mudar status, anexar evidências e editar regras |
| `ti@valeverde.example` | `GESTOR_CLIENTE` | Apenas visualizar incidentes da *Prefeitura de Vale Verde* |
| `motor@iosephus.local` | `SERVICO` | Conta interna de automação (bloqueada no dashboard) |

### Acesso aos Bancos e Limpeza

```bash
# Entrar no MySQL como root (senha: MYSQL_ROOT_PASSWORD do .env)
docker compose exec mysql mysql -uroot -p iosephus

# Entrar no MongoDB como root (senha: MONGO_ROOT_PASSWORD do .env)
docker compose exec mongo mongosh -u root -p --authenticationDatabase admin iosephus

# Apagar containers e volumes (todos os dados)
docker compose down -v
```

### Cópia de Segurança

```bash
./scripts/copiar_dados.sh                       # os dois bancos num arquivo só, com o painel ligado
./scripts/voltar_dados.sh --ensaio ARQUIVO      # prova a cópia num projeto Docker à parte
./scripts/voltar_dados.sh ARQUIVO               # troca os dados do painel pelos da cópia
```

O que vai na cópia, o que guardar à parte (o `.env`) e como agendar: [docs/copia-de-seguranca.md](docs/copia-de-seguranca.md).

---

## Cenário de Demonstração: Vale Verde

O script `scripts/simular_ataque.py` reproduz um incidente na **Prefeitura de Vale Verde** (`organizacao_id = 7`), enviando **45 eventos** em um lote:

1. **Reconhecimento e exposição**: o IDS Suricata registra uma varredura de SSH (`sid: 2001219`), e o firewall pfSense registra tráfego pelo NAT `3389 → SRV-ARQUIVOS` vindo de `203.0.113.45` (faixa de documentação RFC 5737).
2. **Força bruta**: 37 falhas de logon RDP no Windows (evento `4625`) contra `SRV-ARQUIVOS` (`10.20.0.15`), uma a cada 15 segundos.
3. **Ruído legítimo**: 5 erros de senha da funcionária `joana.silva`, vindos de `10.20.0.88` (o motor ignora).
4. **Comprometimento**: 1 logon RDP bem-sucedido (evento `4624`) do atacante como `administrador`.

Em até 30 segundos, o motor:
- Correlaciona os 38 eventos de ataque pela **Regra 15 (`T1110.001`)** e descarta o ruído.
- Encontra `203.0.113.45` no **IoC do AbuseIPDB** (`rdp-bruteforce`, `botnet`, confiança 90) e confirma a severidade `CRITICA`.
- Promove o alerta a incidente com **SLA de 15 min para resposta e 240 min para resolução**.
- Destaca a vulnerabilidade aberta **CVE-2019-0708 (BlueKeep, CVSS 9.8)** no `SRV-ARQUIVOS`.
- Copia as 38 evidências para `evidencias`, onde o painel as confere a cada abertura.

---

## Enviar logs de verdade

O campo `fonte.formato` escolhe o parser que traduz o log para OCSF:

| `formato` | De onde vem | Vira (classe OCSF) |
|---|---|---|
| `windows-security` | XML dos eventos 4624 e 4625 do log de Segurança | Authentication `3002` (sucesso ou falha) |
| `postgresql` | Linha de log do RDS/Aurora, ou de um PostgreSQL com `log_line_prefix = '%t:%r:%u@%d:[%p]:'` e `log_connections = on`; com e sem `pgaudit` | `3002` para login; `6005` para consulta e escrita; `3005` para `GRANT`/`REVOKE`; `3001` para papéis |
| `mysql-audit` | Linhas CSV do plugin de auditoria do MariaDB (`server_audit` / RDS para MySQL `MARIADB_AUDIT_PLUGIN` exportado como `audit`) | `3002` para login; `6005` para consultas DDL/DML; `3005` para `GRANT`/`REVOKE`; `3001` para usuários e papéis |
| `systemagro-campo` (apelido `agrogestor-campo`) | Uma linha JSON por evento do log de segurança do celular do SystemAgro (`logs/seguranca.log`) | `3002` para login e reconfirmação de senha (`login_ok`, `login_falhou`, `senha_confirmada`); `3001` para mudanças de conta (`conta_criada`, `conta_reativada`, `pin_trocado`, `conta_desativada`, `usuario_bloqueado`) |

Cada evento também aceita o campo opcional `id_origem` (por exemplo, o `eventId` do CloudWatch Logs): o mesmo `id_origem` do mesmo coletor nunca entra duas vezes, mesmo em outro lote, permitindo releitura com sobreposição sem duplicar eventos.

Um evento de PostgreSQL, como um coletor enviaria:

```json
{
  "lote_id": "pg-loja-000123",
  "eventos": [{
    "organizacao_id": 7,
    "ocorrido_em": "2026-11-30T00:24:31Z",
    "fonte": {"tipo": "banco_dados", "produto": "PostgreSQL 17", "formato": "postgresql"},
    "bruto": "2026-11-30 00:24:31 UTC:172.19.0.3(44588):postgres@loja:[89]:FATAL:  password authentication failed for user \"postgres\""
  }]
}
```

A resposta diz quantos entraram e quantos já existiam: `{"recebidos": 1, "duplicados": 0, "lote_id": "pg-loja-000123"}`. Linhas que o parser não reconhece (um `DETAIL`, por exemplo) entram só com o log bruto e não atrapalham as regras.

A regra 15 foi conferida contra um **PostgreSQL 17 de verdade**: 25 senhas erradas seguidas da certa, por script, e as 103 linhas do log enviadas sem filtro. Esse teste revelou que, com a hora em segundos, as últimas falhas caem no mesmo segundo do login bem-sucedido; o motor agora as conta.

---

## Coletor do CloudWatch Logs

O serviço opcional `coletor-cloudwatch` (`docker-compose.yml`, ligado com `COMPOSE_PROFILES=coletor`) busca os grupos do AWS CloudWatch Logs listados em `coletores/fontes.json` (modelo em `coletores/fontes.exemplo.json`), envia para `POST /api/eventos` com uma chave de coletor (`coletor-criar`) e guarda até onde leu no volume Docker `coletor-estado`. Quando lê todas as fontes, avisa em `POST /api/sinal`, mesmo sem log novo: é o que mantém o projeto como *Conectado* no painel. Não guarda senha de banco, não abre porta e usa o papel IAM da EC2 pelo IMDSv2 — dando só leitura (`logs:FilterLogEvents`) nos grupos informados via `-c coletor_grupos_logs=ARN1,ARN2` no CDK.

Passo a passo completo para ligar o **SystemAgro** (RDS MySQL + log de segurança do celular): [`docs/integracoes/systemagro.md`](docs/integracoes/systemagro.md).

---

## Visão Geral da API

| Método | Endpoint | Autenticação | Descrição |
|---|---|---|---|
| `GET` | `/api/vivo` | Público | O processo responde (para o orquestrador reiniciar se travar) |
| `GET` | `/api/pronto` | Público | MySQL e MongoDB respondem (`503` se não) |
| `GET` | `/api/saude` | Público | Estado dos bancos e do último ciclo do motor |
| `POST` | `/api/auth/login` | Público (com limite) | Confere a senha; devolve o `desafio` do segundo fator (ou o token, se o MFA não for exigido) |
| `POST` | `/api/auth/mfa` | Desafio + código | Confere o código TOTP e abre a sessão |
| `POST` | `/api/auth/renovar` | Bearer JWT | Token novo para a mesma sessão, até o teto de 8 h |
| `POST` | `/api/auth/sair` | Bearer JWT | Revoga a sessão no servidor |
| `GET` | `/api/auth/eu` | Bearer JWT | Dados e permissões do usuário logado |
| `POST` | `/api/eventos` | `X-API-Key` (chave do coletor) | Lote de 1 a 1.000 eventos; `lote_id` torna o reenvio seguro |
| `POST` | `/api/sinal` | `X-API-Key` (chave do coletor) | O coletor está vivo, mesmo sem evento novo |
| `GET` | `/api/projetos` | Bearer JWT (`incidente.ler`) | Projetos conectados: situação e último contato do coletor, fontes e incidentes abertos |
| `GET` | `/api/incidentes` | Bearer JWT (`incidente.ler`) | Incidentes ordenados por SLA (`?abertos=true\|false`) |
| `GET` | `/api/incidentes/resumo` | Bearer JWT (`incidente.ler`) | Contadores do dashboard |
| `GET` | `/api/incidentes/{id}` | Bearer JWT (`incidente.ler`) | Detalhe, ativos, CVEs abertas, evidências conferidas, histórico e integridade da corrente |
| `POST` | `/api/incidentes/{id}/assumir` | Bearer JWT (`incidente.alterar_status`) | Assume incidente aberto (trava otimista) |
| `POST` | `/api/incidentes/{id}/status` | Bearer JWT (`incidente.alterar_status`) | Avança o status NIST com comentário obrigatório |

---

## CLI de Administração

A CLI roda no serviço `admin`, o único que recebe a conta `ios_admin` (a que troca senhas e cria chaves):

```bash
docker compose run --rm admin definir-senha EMAIL            # Argon2id, mín. 12 caracteres; derruba as sessões da conta
docker compose run --rm admin mfa-ativar EMAIL               # cadastra ou troca o segundo fator; mostra o segredo uma vez
docker compose run --rm admin mfa-desativar EMAIL
docker compose run --rm admin sessoes-encerrar EMAIL         # derruba todas as sessões abertas da conta
docker compose run --rm -T admin coletor-criar ORG NOME [DIAS]   # imprime a chave uma vez, sozinha na saída padrão
docker compose run --rm admin coletor-revogar ID             # a API recusa a chave em até 30 s
docker compose run --rm admin coletor-listar [ORG]           # situação e último uso de cada chave
```

Os ciclos do motor também podem ser disparados na hora, de dentro do container dele:

```bash
docker compose exec motor python -m app.cli correlacionar
docker compose exec motor python -m app.cli reconciliar
```

E a cadeia de provas inteira (histórico e evidências de todos os incidentes) pode ser refeita de uma vez:

```bash
docker compose exec api python -m app.cli conferir
```

---

## Atualizar de uma versão anterior

Esta versão muda o schema dos dois bancos: contas por processo, coleção `evidencias`, gatilhos, sessões e coletores. **Os dados de demonstração não migram.** A API e o motor conferem a versão do schema ao subir e recusam um banco antigo, com uma mensagem que aponta para esta seção.

**Na sua máquina**, recrie os volumes e o `.env` (o antigo não tem as variáveis novas):

```bash
docker compose down -v
./scripts/gerar_env.sh > .env && chmod 600 .env
docker compose --profile admin build
docker compose up -d --wait
```

Depois, refaça os passos 3 a 5 de [Rodar na sua máquina](#rodar-na-sua-máquina). A `INGEST_API_KEY` deixou de existir: cada coletor recebe a própria chave com `coletor-criar`.

**Na AWS**, um laboratório criado com a versão anterior precisa ser recriado. O script de atualização da instância antiga foi gravado no primeiro boot e não sabe criar as contas novas. Apague o stack pelo CloudFormation, na mesma região do deploy (o stack antigo não tem proteção contra término):

```bash
aws cloudformation delete-stack --stack-name Iosephus
aws cloudformation wait stack-delete-complete --stack-name Iosephus
```

Depois, faça o deploy como em [Subir na AWS](#subir-na-aws-cdk).

---

## Subir na AWS (CDK)

Toda a stack roda numa única EC2 **`t4g.small`** (ARM64, 2 GB de RAM + 2 GB de swap) com Docker Compose, provisionada pelo AWS CDK v2 em Python (`infra/`).

- **Nenhum segredo no Git nem no CDK**: o código sobe como asset no S3 (funciona com repositório privado). A instância baixa o pacote, valida os hashes SHA-256 do Docker Compose e do Buildx e gera o próprio `.env` (`install -m 600`).
- **Fechada por padrão**: nenhuma porta aberta para a internet. Dashboard e terminal pelo **AWS Systems Manager (SSM) Session Manager**: sem SSH, sem chave `.pem`, com disco GP3 criptografado e IMDSv2 obrigatório.
- **Dados protegidos**: a imagem (AMI) é fixa e `user_data_causes_replacement=False`, então um deploy não recria a máquina; a **proteção contra término** impede apagá-la por engano; o **AWS Backup** faz backup diário da instância inteira e guarda por 35 dias. O cofre de backup **continua existindo se o stack for apagado** (`-c backup=false` desliga o backup).
- **Rastro de rede**: VPC Flow Logs registram toda conexão aceita ou recusada no CloudWatch Logs, por 7 dias.
- **IAM mínimo**: a instância lê do bucket de assets só o pacote do próprio deploy.
- **Conferido sem conta AWS**: `infra/tests` sintetiza o stack, verifica as propriedades acima e roda o `cdk-nag` (regras AwsSolutions) no CI.

```bash
cd infra
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Imagem da EC2 (Amazon Linux 2023 ARM64). É fixa de propósito: outra imagem recriaria a máquina e os bancos.
AMI=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-arm64 \
        --query Parameter.Value --output text)

npx aws-cdk@2 bootstrap                                   # só na primeira vez por conta/região
npx aws-cdk@2 deploy -c ami_id=$AMI -c email_alerta=SEU@EMAIL
```

Depois do primeiro deploy, grave o valor de `$AMI` em `"ami_id"` no `infra/cdk.json` e faça commit: os próximos deploys precisam da mesma imagem. Sem `ami_id`, o CDK se recusa a sintetizar e explica como obter o valor.

O deploy imprime os comandos prontos de operação:

| Saída | Para quê |
|---|---|
| `TunelDashboard` | Abre o dashboard em `http://localhost:8000` por túnel SSM, sem expor porta |
| `Terminal` | Abre um shell na instância pelo SSM Session Manager |
| `Atualizar` | Depois de um novo `cdk deploy`, instala o código novo sem perder os dados |
| `Ligar` / `Desligar` | Economizar quando a instância não estiver em uso |

> **Observação:** `TunelDashboard` e `Terminal` exigem o [`session-manager-plugin`](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).

No primeiro deploy, pelo `Terminal`, defina a senha e o MFA de um analista e crie a chave do coletor de cada cliente:

```bash
sudo -i
cd /opt/iosephus/app
docker compose run --rm admin definir-senha analista2@iosephus.local
docker compose run --rm admin mfa-ativar analista2@iosephus.local
docker compose run --rm -T admin coletor-criar 7 agente-srv-arquivos    # entregue esta chave ao coletor do cliente
```

Para liberar a porta HTTP 80 só para o seu IP (prefira o túnel SSM; para produção, coloque domínio e TLS na frente da API):

```bash
npx aws-cdk@2 deploy -c ami_id=$AMI -c email_alerta=SEU@EMAIL -c acesso_cidr=$(curl -s https://checkip.amazonaws.com)/32
```

### Remover o laboratório

A proteção contra término também barra o `cdk destroy`. Desligue-a antes, de propósito:

```bash
aws ec2 modify-instance-attribute --instance-id ID-DA-INSTANCIA --no-disable-api-termination   # saída InstanciaId do deploy
npx aws-cdk@2 destroy -c ami_id=$AMI
```

O cofre `iosephus-<id-do-stack>` fica, com os backups, até eles expirarem (35 dias). Enquanto existirem, os snapshots são cobrados; apague os pontos de recuperação no console do AWS Backup se não precisar mais deles.

### Custo Estimado e Freio de Gastos

| Item | ≈ US$/mês (`us-east-1`, ligada 24 h) |
|---|---|
| EC2 `t4g.small` (ARM64) | ~12,30 |
| EBS `gp3` 20 GB (criptografado) | ~1,60 |
| IPv4 público | ~3,60 |
| AWS Backup (snapshots incrementais, 35 dias) | ~0,50 a 1,50 |
| VPC Flow Logs (CloudWatch Logs, 7 dias) | < 0,50 |
| VPC sem NAT Gateway, SSM, S3 do asset | ~0,00 |
| **Total** | **~18 a 20/mês** |

Desligada, a instância custa só o disco e os backups. Com `-c email_alerta=...`, o stack cria uma **Ação de Orçamento (AWS Budgets Action)**: ao atingir **90%** do orçamento `iosephus-20usd`, a AWS desliga a EC2 sozinha (para outro nome, passe `-c orcamento=NOME`; o orçamento precisa existir antes do deploy). Ligada o mês inteiro, a conta encosta nesse limite (US$ 18): desligue quando não estiver usando, ou use um orçamento maior. O faturamento da AWS atualiza com algumas horas de atraso, então isso funciona como freio de segurança, não como teto exato.

---

## Testes e CI

```bash
pip install -r api/requirements-dev.txt

# Suíte da API (164 testes) contra MySQL 8.4 e MongoDB 8.0 de verdade: mesmas imagens, schema,
# GRANTs, roles, $jsonSchema e TTL da produção. Sobe os bancos, testa e apaga tudo no fim.
./scripts/testar.sh
./scripts/testar.sh -k custodia            # argumentos vão para o pytest

# Fumaça: constrói as imagens, sobe a pilha inteira, confere que o ataque simulado vira incidente
# e prova que uma cópia dos dados volta inteira
./scripts/fumaca.sh

# Infraestrutura (12 testes): síntese, propriedades do stack e cdk-nag, sem conta AWS
cd infra && pip install -r requirements-dev.txt && python -m pytest -q
```

Sem Docker, `cd api && python -m pytest` roda só os testes que não precisam de banco; os outros aparecem como *skipped*.

O que a suíte cobre, entre outras coisas:
- **Custódia**: role sem `update` em evidência, evidência adulterada no MongoDB, histórico reescrito como root (corrente quebrada), gatilhos que barram voltar status ou mudar o cliente, `GRANT`s de cada conta (`1142`/`1143`).
- **Motor**: evento atrasado, fora de ordem e reenviado; dois motores ao mesmo tempo; agrupamento no incidente aberto; SLA do provedor; regra com defeito isolada; força bruta no PostgreSQL; falhas no mesmo segundo do sucesso; `evento_unico`, `limiar_por_ip`, `ip_fora_de`, origem IPv6 que troca de IP e regras 20–31.
- **Autenticação**: login em dois passos, código repetido recusado, limite de códigos, Sair, troca de senha derrubando sessões, teto da renovação, tokens forjados, limitador valendo **entre 4 processos**, vetores de teste da RFC 6238.
- **Ingestão**: chave revogada, vencida ou de outra organização, reenvio de lote, deduplicação por `id_origem` entre lotes, relógio fora da faixa, inteiro maior que 64 bits, parsers OCSF (`windows-security`, `postgresql`, `mysql-audit`, `systemagro-campo` / apelido `agrogestor-campo`).
- **Coletor CloudWatch e CDK**: releitura com sobreposição, persistência do estado, tratamento de `422`/`429`, `ignorar_se_contem` e política IAM mínima `logs:FilterLogEvents` (`coletor_grupos_logs`).
- **Projetos**: situação do coletor, sinal de vida, fontes, e cada cliente vendo só o próprio projeto.
- **Worker**: só um líder por vez, e o líder que morre solta a trava.

O GitHub Actions (`.github/workflows/testes.yml`, com actions fixadas por commit) roda dois jobs a cada push e pull request: **api** (`testar.sh`, `pip-audit` nas dependências e `fumaca.sh`) e **infra** (pytest com `cdk-nag` e `pip-audit`). O Dependabot propõe atualizações de dependências, actions e imagem base toda semana.

---

## Estrutura do Projeto

```text
.
├── api/
│   ├── Dockerfile                 # python:3.12-slim, usuário não-root (uid 10001), healthcheck em /api/pronto
│   ├── requirements.txt           # FastAPI 0.165, SQLAlchemy, PyMySQL, PyMongo 4.20, Argon2, PyJWT, cryptography, boto3
│   ├── requirements-dev.txt       # + pytest e httpx
│   ├── app/
│   │   ├── main.py                # Entrada FastAPI: cabeçalhos, limite de corpo, /api/vivo, /api/pronto, /api/saude
│   │   ├── worker.py              # Processo do motor: líder único (GET_LOCK), batimento, ciclos
│   │   ├── config.py              # Pydantic Settings (segredos fail-closed, MFA, limites)
│   │   ├── db.py                  # Conexões, conferência da versão do schema
│   │   ├── dominio.py             # Regras puras: hash canônico, ciclo NIST, integridade, corrente do histórico
│   │   ├── auth.py                # Login, segundo fator, sessões, RBAC, chave de coletor
│   │   ├── mfa.py                 # TOTP (RFC 6238) e cifra do segredo (Fernet)
│   │   ├── limites.py             # Limitador compartilhado (MongoDB) e limite de corpo (413)
│   │   ├── coletores.py           # Chaves de coletor: criar, conferir, revogar, listar
│   │   ├── coletor_cloudwatch.py  # Coletor do CloudWatch Logs (perfil opcional coletor)
│   │   ├── ingestao.py            # POST /api/eventos: validação, idempotência, relógio, hash, OCSF
│   │   ├── normalizacao/          # Parsers para OCSF: windows.py, postgresql.py, mysql_audit.py, systemagro.py
│   │   ├── motor.py               # Correlação, promoção e reconciliação
│   │   ├── incidentes.py          # Fila, KPIs, detalhe com integridade, assumir, mudar status
│   │   ├── projetos.py            # Projetos conectados: situação, fontes e último contato
│   │   ├── cli.py                 # CLI de administração
│   │   └── static/                # Dashboard SOC (HTML/CSS/JS puro, CSP restrita)
│   └── tests/                     # 164 testes: conftest.py sobe as contas de cada processo
├── coletores/
│   └── fontes.exemplo.json        # Exemplo de configuração das fontes do CloudWatch Logs
├── db/
│   ├── mysql/
│   │   ├── 01_schema.sql          # 18 tabelas InnoDB, gatilhos de custódia, versão do schema
│   │   ├── 02_usuarios.sh         # Contas ios_api, ios_motor e ios_admin com GRANT mínimo
│   │   ├── 03_seed_demo.sql       # Prefeitura de Vale Verde: orgs, SLAs, usuários, BlueKeep, Regra 15
│   │   ├── 04_regras_banco_de_dados.sql # Regras 20–26 e 31 (banco de dados e SystemAgro)
│   │   ├── 05_regras_equipe_e_folha.sql # Regras 27–30 (equipe, folha e contas do SystemAgro)
│   │   └── 06_regras_login.sql          # Regras 32–33 (aparelho desconhecido e injeção no login)
│   └── mongo/
│       └── 01_init.js             # Papéis por processo, $jsonSchema, índices, TTL, evidencias, IoC de demonstração
├── infra/
│   ├── app.py                     # Entrada do AWS CDK v2
│   ├── iosephus_infra/stack.py    # VPC sem NAT, EC2 ARM64, SSM, backup, flow logs, freio de gastos
│   └── tests/test_stack.py        # Assertions e cdk-nag
├── scripts/
│   ├── gerar_env.sh               # Gera os segredos (--completar só acrescenta os que faltam)
│   ├── simular_ataque.py          # Cenário Vale Verde, 45 eventos (só biblioteca padrão)
│   ├── testar.sh                  # Suíte contra bancos reais em containers
│   ├── fumaca.sh                  # Pilha inteira + ataque simulado + ensaio da cópia
│   ├── copiar_dados.sh            # Cópia de segurança dos dois bancos, com o painel ligado
│   ├── voltar_dados.sh            # Devolve uma cópia, ou só a testa (--ensaio)
│   └── atualizar_ec2.sh           # Atualização na EC2 (chamado pelo SSM)
├── docs/
│   ├── auditoria-e-evolucao.md    # Auditoria do código e plano de evolução em 4 fases
│   ├── copia-de-seguranca.md      # Copiar, testar e voltar os dados do painel
│   └── integracoes/systemagro.md  # Guia de ligação com o SystemAgro
├── .github/                       # CI (actions fixadas por SHA) e Dependabot
└── docker-compose.yml             # MySQL 8.4 + MongoDB 8.0 + API + motor + CLI (admin) + coletor CloudWatch (coletor)
```

---

## Próximos Passos

A Fase 1 do [plano de evolução](docs/auditoria-e-evolucao.md) (fundação: integridade, motor, autenticação, coletores e o primeiro banco monitorado) está implementada. As próximas:

**Fase 2, detecção de banco de dados nos dois planos** (em andamento):
- [x] Leitor do MySQL (plugin de auditoria do MariaDB) e do log de segurança do SystemAgro.
- [x] Regras de privilégio, conta, esquema e força bruta (`evento_unico`, `limiar_por_ip`, regras 20–31).
- [x] Logs do RDS (e EC2) pelo coletor do CloudWatch Logs.
- [ ] Leitor do MongoDB.
- [ ] CloudTrail pelo EventBridge.
- [ ] Detecção de injeção de SQL pelo comportamento.

Próximas fases:
- [ ] **Fase 3, custódia forense**: lotes em árvore de Merkle, checkpoints assinados com AWS KMS, arquivo em S3 Object Lock, verificador independente e linha de base estatística.
- [ ] **Fase 4, resposta automática e produção**: playbooks em modo simulação, travas de segurança, contenção com aprovação humana, contas separadas, Fargate, TLS com WAF e bancos gerenciados.

Pendências da Fase 1:
- [ ] Volume de dados separado do disco do sistema na EC2 (hoje os bancos ficam no disco raiz, coberto pelo backup diário).
- [ ] Testar o parser de `pgaudit` com um PostgreSQL de verdade (o login já foi testado assim; as linhas de auditoria, só com amostras).
