<div align="center">

# IOSEPHVS · *custos datorum*

**SOC-as-a-Service MVP for small businesses and municipalities**

Ingests security logs, correlates attacks, opens SLA-tracked incidents, and enforces a cryptographic chain of custody for digital evidence.

🌐 **English** · [Português (Brasil)](./README.pt-BR.md)

[![CI Tests](https://github.com/joaoheliodev/Iosephus/actions/workflows/testes.yml/badge.svg)](https://github.com/joaoheliodev/Iosephus/actions/workflows/testes.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.165-009688?logo=fastapi&logoColor=white)
![MySQL 8.4](https://img.shields.io/badge/MySQL-8.4-4479A1?logo=mysql&logoColor=white)
![MongoDB 8.0](https://img.shields.io/badge/MongoDB-8.0-47A248?logo=mongodb&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![AWS CDK](https://img.shields.io/badge/AWS_CDK-v2-FF9900?logo=amazonaws&logoColor=white)

</div>

---

## Table of Contents

- [Architecture & Core Principle](#architecture--core-principle)
- [Key Features](#key-features)
- [Chain of Custody](#chain-of-custody)
- [Security & Compliance Design](#security--compliance-design)
- [Quick Start (Local)](#quick-start-local)
- [Demo Scenario: Vale Verde](#demo-scenario-vale-verde)
- [Sending Real Logs](#sending-real-logs)
- [CloudWatch Logs Collector](#cloudwatch-logs-collector)
- [API Overview](#api-overview)
- [CLI Administration](#cli-administration)
- [Upgrading from a previous version](#upgrading-from-a-previous-version-atualizar-de-uma-versão-anterior)
- [Deploying to AWS (CDK)](#deploying-to-aws-cdk)
- [Testing & CI](#testing--ci)
- [Project Structure](#project-structure)
- [Roadmap](#roadmap)

> The code, database schema, logs, and CLI messages are in Portuguese (the project targets Brazilian municipalities). Identifiers are quoted as they appear in the code.

---

## Architecture & Core Principle

Iosephus is built on a clear polyglot persistence principle:

> **MongoDB stores the raw fact; MySQL stores the decision.**
> The two databases are linked exclusively by `ObjectId` + `SHA-256` hash, never by a cross-database foreign key.

```mermaid
flowchart LR
    C["Collectors\nWindows · PostgreSQL · MySQL · SystemAgro\nCloudWatch Logs · Simulator"] -->|"POST /api/eventos\none key per collector"| API["FastAPI API\naccount ios_api"]
    API -->|"SHA-256 of the whole event\n+ derived OCSF body"| MONGO[("MongoDB 8.0\neventos (TTL 180 d) · alertas\nevidencias (append-only)")]
    MOTOR["Engine (worker)\naccount ios_motor\none leader at a time"] -->|"reads the OCSF body\nevery 30 s"| MONGO
    MOTOR -->|"1. copies the evidence"| MONGO
    MOTOR -->|"2. COMMIT: incident, SLA,\nObjectId + hash, history"| MYSQL[("MySQL 8.4\nincidents · SLA · assets\nchained history")]
    ADMIN["Admin CLI\naccount ios_admin"] -->|"passwords, MFA, collector keys"| MYSQL
    MYSQL --> DASH["SOC Dashboard\npassword + TOTP code"]
    MONGO -.->|"recomputes hashes\nwhen an incident opens"| DASH
```

Three processes share one image: the **API** (ingestion and dashboard), the **engine** (`motor`: correlation, promotion, and reconciliation), and the **admin CLI**, which runs only on demand. Each one connects to the databases with **its own account**, and each account can do only what its process needs:

| Account | MySQL | MongoDB |
|---|---|---|
| `ios_api` | Reads reference data; changes only an incident's status, analyst, and timestamps (column-level `GRANT`); appends to the history; opens and revokes sessions | Inserts events; reads alerts and evidence; no `update` on evidence |
| `ios_motor` | Creates incidents, evidence links, and history; cannot read users | Reads events; creates alerts; **append-only** on `evidencias` |
| `ios_admin` | Changes passwords and MFA; creates and revokes collectors | No access |

None of them has `DELETE`. If the API is compromised, the attacker cannot reset anyone's password, forge an incident, or delete evidence.

### Cross-Database Consistency Guarantee

When an alert becomes an incident, the engine follows a fixed order:

1. **Evidence copy (MongoDB)**: the alert's events are copied to `evidencias`, a collection with no TTL where not even the engine can modify or delete anything. A unique index per event makes the copy happen once.
2. **MySQL transaction (`COMMIT`)**: writes the incident with deadlines from `politicas_sla`, the targeted asset, the `ObjectId` + `SHA-256` of each piece of evidence, and the first history entry. The `incidente_alerta` table prevents one alert from producing two incidents, even with two engines running at once.
3. **Post-commit**: the alert is marked `PROMOVIDO`.

If the process dies between steps, **reconciliation** (every 5 min) finishes the job. Every step can be repeated without duplicating anything.

---

## Key Features

- **Log ingestion (`POST /api/eventos`)**
  - Each collector has **its own key** (`ios_<id>_<secret>`), created through the CLI and bound to one organization: writing to another returns `403`. The database stores only the key's SHA-256; revocation takes effect within 30 s.
  - Batches of 1 to 1,000 events, up to 10 MB. With a `lote_id`, **a retry after a timeout never duplicates data**: the same batch and position produce the same `evento_uid`, which is unique in the database.
  - **Clock check**: the event time must be between 180 days ago and 5 minutes in the future (`422` otherwise). IPs are validated, and an `ativo_id` from another organization is rejected.
  - Computes the event hash on arrival and **normalizes it to OCSF** (Open Cybersecurity Schema Framework) when the format is known: the engine reads that common body, not each product's log format.

- **Correlation engine (`motor` process)**
  - Runs as its own process. Several can run: a MySQL lock (`GET_LOCK`) ensures **only one** runs the cycles, and a standby takes over within 30 s if the leader dies. `/api/saude` shows the last cycle.
  - Fetches by **arrival time** (with a checkpoint and a 2-minute overlap) but measures the window by **event time**: late, out-of-order, or resent logs are still detected.
  - **Rule 15** (`forca_bruta_com_sucesso`, MITRE ATT&CK `T1110.001`): 20 or more failed logins followed by a successful one, from the same IP against the same asset, within 10 minutes. Because it reads the OCSF body (Authentication class 3002), the same rule catches **RDP on Windows** (events 4625/4624), **wrong passwords on PostgreSQL or MySQL** (`mysql-audit`), and **SystemAgro mobile logins** (`systemagro-campo`, alias `agrogestor-campo`).
  - **Two declarative rule types** power database and SystemAgro detection (`db/mysql/04_regras_banco_de_dados.sql`, rules 20–26 and 31, with rule 26 disabled; `db/mysql/05_regras_equipe_e_folha.sql`, rules 27–30; and `db/mysql/06_regras_login.sql`, rules 32–33):
    - `evento_unico`: opens one alert per event matching a declarative `filtro` (`classe_ocsf`, `atividades`, `status`, `formatos`, `campos`), such as `GRANT`/`REVOKE`, user changes, `DROP`/`TRUNCATE` (even inside a `/*! */` executable comment), schema changes or table copies, and SystemAgro account/PIN changes or account lockouts. Repeated events from the same IP against the same asset attach to the open incident.
    - `limiar_por_ip`: counts `N` matching events from the same IP against the same asset within `janela_min` minutes (for example, wrong passwords without a success, or a login from outside `ip_fora_de` CIDR allowlists).
  - **IPv6 is counted per `/64` network** in all three conditions: every home or phone gets a whole `/64`, so switching addresses inside it on each attempt doesn't hide the attack. The exception is a rule with `ip_fora_de`, where each address counts on its own.
  - Atomic deduplication (one unique key per attack and window); repeated attacks on the same target are grouped **into the incident that is already open**. A faulty rule is isolated and doesn't stop the others.
  - Enriches alerts with `indicadores_ameaca` (IoCs): a known malicious IP raises severity to `CRITICA`.

- **Incident & SLA management**
  - Response and resolution deadlines come from the customer's policy; without one, from the provider's policy, with a note in the history. The alert is held (`SEM_SLA`) only if neither exists.
  - Cross-references the targeted asset with open high or critical vulnerabilities.
  - Forward-only **NIST SP 800-61** lifecycle: `ABERTO` → `EM_ANALISE` → `CONTIDO` → `ERRADICADO` → `RECUPERADO` → `ENCERRADO`. A MySQL trigger enforces it even against the database root account.
  - "Claim" uses optimistic concurrency: if two analysts click at once, the second gets `409`.

- **SOC dashboard (plain HTML, CSS, and JavaScript)**
  - Two-step login: password, then the 6-digit code from an authenticator app.
  - Queue sorted by SLA deadline and KPIs (*Open*, *Critical*, *Unassigned*, *SLA breached*), refreshed every 30 s.
  - Opening an incident checks every piece of evidence (`INTEGRA`, `ADULTERADA`, or `AUSENTE`) and the history chain (`CADEIA ÍNTEGRA` or `CADEIA QUEBRADA`).
  - **Projects** tab (`/#projetos`): who is connected, what each one sends and from where, each source's last event, and open incidents. A collector that stopped shows as *Sem sinal* (no signal) within 5 min instead of hiding behind an empty queue.
  - Tokens last 30 min and renew automatically while the dashboard is open, up to an 8-hour ceiling. **Logging out revokes the session on the server.**

---

## Chain of Custody

"Chain of custody" means being able to prove that the evidence shown today is the same evidence that arrived. Iosephus does this in three layers:

1. **Event seal.** On arrival, the API computes the SHA-256 of a canonical form of the **whole event**: organization, collector, batch, asset, source, timestamps, severity, network, data, and the raw log (`app/dominio.py`, `CAMPOS_DO_HASH`). Sealing only the raw log would not be enough: someone could change the source IP the analyst reads without breaking anything. The OCSF body is left out on purpose; if a parser improves, the body can be rebuilt without invalidating the seal.
2. **Evidence copy.** On promotion, the event is copied to `evidencias`, and MySQL stores the `ObjectId` and the hash. When an incident is opened, the dashboard recomputes the copy's hash and compares it with MySQL. Changing the copy in MongoDB, even as root, shows up as `ADULTERADA`.
3. **Chained history.** A MySQL trigger (`historico_encadeia`) stores, in each audit row, the hash of the previous row and its own hash, like links in a chain. Rewriting or deleting a row in the middle breaks the chain, and the dashboard shows `CADEIA QUEBRADA`.

**Not covered yet:** someone with root on **both** databases can recompute every hash and rewrite the whole chain, or delete the latest rows. The answer is anchoring the chain outside the server, with checkpoints signed by AWS KMS and copies in S3 Object Lock. That is Phase 3 of the [evolution plan](docs/auditoria-e-evolucao.md) (in Portuguese).

---

## Security & Compliance Design

| Layer | Implementation |
|---|---|
| **Fail-closed secrets** | The API refuses to start without `JWT_SECRET` (32+ characters) and `MFA_CHAVE` (a valid Fernet key). The API and the engine check the schema version at startup and refuse a database from another version. `hide_input_in_errors=True` keeps secrets out of logs. |
| **Login** | **Argon2id** passwords, verified against a dummy hash in constant time (including accounts without a password); **TOTP second factor** (RFC 6238), required by default, with the secret encrypted in the database (Fernet) and each code accepted only once; at most 4 concurrent Argon2 checks (`503`) against RAM exhaustion; `SERVICO` accounts blocked from the dashboard. |
| **Rate limiting** | 5 failures per IP + email and 20 per public IP in 15 min (`429` + `Retry-After`); 5 wrong TOTP codes per account. Counters live in MongoDB, so they hold **across processes and restarts**. IPv6 is grouped by /64. `X-Forwarded-For` is trusted only from `FORWARDED_ALLOW_IPS`. |
| **Revocable sessions** | Each token points to a row in `sessoes` (`jti`) and carries `aud`, `iss`, and the account version. Logging out revokes the session; changing the password, changing MFA, or `sessoes-encerrar` kills **all** of the account's sessions. |
| **Collectors** | One key per collector, only the hash stored, constant-time comparison, optional expiry, last-use tracking, and a limit of 600 requests/min per collector. |
| **RBAC & multi-tenancy** | 5 roles (`ADMIN`, `ANALISTA_N1`, `ANALISTA_N2`, `GESTOR_CLIENTE`, `SERVICO`) with granular permissions. Collectors bound to an organization and `ativo_id` ownership checks; another customer's incident returns `404`. |
| **Least privilege** | One account per process in each database (table above), column-level `GRANT`s, custom MongoDB roles, no `DELETE`. Triggers prevent moving an incident's status backward or changing its customer or opening time. |
| **Web hardening** | Body size limit (`413` above 64 KB, or 10 MB on `/api/eventos`, chunked bodies included); rendering only through `textContent`; `Content-Security-Policy`; `Cache-Control: no-store` on `/api/*`; `X-Frame-Options: DENY`; `nosniff`; `Referrer-Policy: no-referrer`; `/api/docs` off by default. |
| **Containers & infra** | Processes run as non-root (`uid 10001`); databases expose no host ports; real healthchecks (`/api/pronto` queries the databases; the engine publishes a heartbeat). On AWS: pinned AMI, termination protection, daily backups, VPC Flow Logs, and least-privilege IAM (see [Deploying to AWS](#deploying-to-aws-cdk)). |
| **LGPD readiness** | The schema models `pequeno_porte_lgpd` (doubled deadlines from Brazil's data protection authority, ANPD), `ciencia_dados_pessoais_em`, `comunicado_anpd_em`, and alphanumeric CNPJ (`CHAR(14)`). |

---

## Quick Start (Local)

**Prerequisites:** Docker with the Compose plugin, and Python 3.9+ for the simulator.

```bash
# 1. Random secrets (.env readable only by you)
./scripts/gerar_env.sh > .env && chmod 600 .env

# 2. Build the images (API, engine, and admin CLI) and start everything.
#    On first start, the databases create the schema, accounts, and demo data.
docker compose --profile admin build
docker compose up -d --wait

# 3. Password for a demo analyst (at least 12 characters)
docker compose run --rm admin definir-senha analista2@iosephus.local

# 4. Second factor: shows the secret only once
docker compose run --rm admin mfa-ativar analista2@iosephus.local

# 5. Key for a Vale Verde City Hall collector (organization 7), then the simulated attack.
#    -T disables the interactive terminal so the key comes out clean in $(...)
export COLETOR_CHAVE=$(docker compose run --rm -T admin coletor-criar 7 simulador)
python3 scripts/simular_ataque.py
```

In step 4, open your authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 1Password...), choose **enter a setup key manually**, and type the secret shown. If you prefer a QR code, the first line (`otpauth://...`) turns into one with any generator, for example `qrencode -t ansiutf8 'otpauth://...'`.

Open **http://127.0.0.1:8000**, sign in as `analista2@iosephus.local`, and enter the code from the app. The incident appears within 30 seconds.

> **No authenticator app at hand?** For a local demo only: add `MFA_OBRIGATORIO=false` to `.env` and run `docker compose up -d` again. Login then asks only for the password, but accounts that already enrolled MFA still need the code.

The interactive API docs are off by default. To turn them on in a lab, add `API_DOCS=true` to `.env` and open **http://127.0.0.1:8000/api/docs**.

### Demo Users

All accounts start **without a valid password** (`senha_hash = '!'`) until one is set through the CLI. With MFA required, they also need `mfa-ativar` before the first login.

| Email | Role | Permissions |
|---|---|---|
| `admin@iosephus.local` | `ADMIN` | Everything (manage users, rules, and incidents) |
| `analista2@iosephus.local`, `analista3@iosephus.local` | `ANALISTA_N2` | Claim, change status, attach evidence, and edit rules |
| `ti@valeverde.example` | `GESTOR_CLIENTE` | View only the *Prefeitura de Vale Verde* incidents |
| `motor@iosephus.local` | `SERVICO` | Internal automation account (blocked from the dashboard) |

### Database Shell & Reset

```bash
# MySQL as root (password: MYSQL_ROOT_PASSWORD in .env)
docker compose exec mysql mysql -uroot -p iosephus

# MongoDB as root (password: MONGO_ROOT_PASSWORD in .env)
docker compose exec mongo mongosh -u root -p --authenticationDatabase admin iosephus

# Remove containers and volumes (all data)
docker compose down -v
```

### Backup

```bash
./scripts/copiar_dados.sh                       # both databases in a single file, with the panel running
./scripts/voltar_dados.sh --ensaio FILE         # proves the backup in a separate Docker project
./scripts/voltar_dados.sh FILE                  # replaces the panel's data with the backup's
```

What the backup holds, what to keep separately (the `.env`), and how to schedule it: [docs/copia-de-seguranca.md](docs/copia-de-seguranca.md) (Portuguese).

---

## Demo Scenario: Vale Verde

`scripts/simular_ataque.py` reproduces an incident at the **Vale Verde City Hall** (`organizacao_id = 7`), sending **45 events** in one batch:

1. **Reconnaissance & exposure**: Suricata IDS logs an SSH scan (`sid: 2001219`), and the pfSense firewall logs traffic through the NAT rule `3389 → SRV-ARQUIVOS` from `203.0.113.45` (RFC 5737 documentation range).
2. **Brute force**: 37 failed RDP logons on Windows (event `4625`) against `SRV-ARQUIVOS` (`10.20.0.15`), one every 15 seconds.
3. **Legitimate noise**: 5 wrong passwords from employee `joana.silva` at `10.20.0.88` (ignored by the engine).
4. **Compromise**: 1 successful RDP logon (event `4624`) by the attacker as `administrador`.

Within 30 seconds, the engine:
- Correlates the 38 attack events through **Rule 15 (`T1110.001`)** and discards the noise.
- Finds `203.0.113.45` in the **AbuseIPDB IoC** (`rdp-bruteforce`, `botnet`, confidence 90) and confirms `CRITICA` severity.
- Promotes the alert to an incident with a **15-minute response SLA and a 240-minute resolution SLA**.
- Highlights the open **CVE-2019-0708 (BlueKeep, CVSS 9.8)** on `SRV-ARQUIVOS`.
- Copies the 38 pieces of evidence to `evidencias`, where the dashboard checks them every time the incident opens.

---

## Sending Real Logs

The `fonte.formato` field selects the parser that translates the log into OCSF:

| `formato` | Source | Becomes (OCSF class) |
|---|---|---|
| `windows-security` | XML of Security log events 4624 and 4625 | Authentication `3002` (success or failure) |
| `postgresql` | RDS/Aurora log lines, or a PostgreSQL server with `log_line_prefix = '%t:%r:%u@%d:[%p]:'` and `log_connections = on`; with or without `pgaudit` | `3002` for logins; `6005` for queries and writes; `3005` for `GRANT`/`REVOKE`; `3001` for roles |
| `mysql-audit` | CSV lines from the MariaDB Audit Plugin (`server_audit` / RDS for MySQL `MARIADB_AUDIT_PLUGIN` exported as `audit`) | `3002` for logins; `6005` for DDL/DML queries; `3005` for `GRANT`/`REVOKE`; `3001` for users and roles |
| `systemagro-campo` (alias `agrogestor-campo`) | One JSON line per event from SystemAgro's mobile server security log (`logs/seguranca.log`) | `3002` for logins and password re-confirmation (`login_ok`, `login_falhou`, `senha_confirmada`); `3001` for account changes (`conta_criada`, `conta_reativada`, `pin_trocado`, `conta_desativada`, `usuario_bloqueado`) |

Events may also carry an optional `id_origem` (for example, a CloudWatch Logs `eventId`): the same `id_origem` from the same collector is never stored twice, even across different batches, so collectors can re-read with overlap without duplicating events.

A PostgreSQL event, as a collector would send it:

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

The response says how many events were stored and how many already existed: `{"recebidos": 1, "duplicados": 0, "lote_id": "pg-loja-000123"}`. Lines the parser doesn't recognize (a `DETAIL` line, for example) are stored with just the raw log and don't affect the rules.

Rule 15 was checked against a **real PostgreSQL 17**: 25 wrong passwords followed by the right one, scripted, with all 103 log lines sent unfiltered. That test showed that, with second-precision timestamps, the last failures land in the same second as the successful login; the engine now counts them.

---

## CloudWatch Logs Collector

The optional `coletor-cloudwatch` service (`docker-compose.yml`, enabled with `COMPOSE_PROFILES=coletor`) polls AWS CloudWatch Logs groups listed in `coletores/fontes.json` (template in `coletores/fontes.exemplo.json`), sends them to `POST /api/eventos` with a collector key (`coletor-criar`), and keeps its read position in the `coletor-estado` Docker volume. When it has read every source it calls `POST /api/sinal`, even with no new logs: that is what keeps the project *Conectado* (connected) in the dashboard. It holds no database passwords, opens no ports, and uses the EC2 instance role via IMDSv2 — granting read-only `logs:FilterLogEvents` on specific log groups with `-c coletor_grupos_logs=ARN1,ARN2` in CDK.

For the full setup walkthrough with **SystemAgro** (RDS MySQL + mobile login security log), see [`docs/integracoes/systemagro.md`](docs/integracoes/systemagro.md) (in Portuguese).

---

## API Overview

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/vivo` | Public | The process answers (so the orchestrator can restart it if it hangs) |
| `GET` | `/api/pronto` | Public | MySQL and MongoDB answer (`503` otherwise) |
| `GET` | `/api/saude` | Public | Database status and the engine's last cycle |
| `POST` | `/api/auth/login` | Public (rate limited) | Checks the password; returns the second-factor `desafio` (or the token, if MFA isn't required) |
| `POST` | `/api/auth/mfa` | Challenge + code | Checks the TOTP code and opens the session |
| `POST` | `/api/auth/renovar` | Bearer JWT | New token for the same session, up to the 8-hour ceiling |
| `POST` | `/api/auth/sair` | Bearer JWT | Revokes the session on the server |
| `GET` | `/api/auth/eu` | Bearer JWT | Current user's data and permissions |
| `POST` | `/api/eventos` | `X-API-Key` (collector key) | Batch of 1 to 1,000 events; `lote_id` makes retries safe |
| `POST` | `/api/sinal` | `X-API-Key` (collector key) | The collector is alive, even with no new events |
| `GET` | `/api/projetos` | Bearer JWT (`incidente.ler`) | Connected projects: collector status and last contact, sources, and open incidents |
| `GET` | `/api/incidentes` | Bearer JWT (`incidente.ler`) | Incidents sorted by SLA (`?abertos=true\|false`) |
| `GET` | `/api/incidentes/resumo` | Bearer JWT (`incidente.ler`) | Dashboard counters |
| `GET` | `/api/incidentes/{id}` | Bearer JWT (`incidente.ler`) | Details, assets, open CVEs, checked evidence, history, and chain integrity |
| `POST` | `/api/incidentes/{id}/assumir` | Bearer JWT (`incidente.alterar_status`) | Claims an open incident (optimistic lock) |
| `POST` | `/api/incidentes/{id}/status` | Bearer JWT (`incidente.alterar_status`) | Moves the NIST status forward with a required comment |

---

## CLI Administration

The CLI runs in the `admin` service, the only one that receives the `ios_admin` account (the one that changes passwords and creates keys):

```bash
docker compose run --rm admin definir-senha EMAIL            # Argon2id, min. 12 characters; kills the account's sessions
docker compose run --rm admin mfa-ativar EMAIL               # enrolls or replaces the second factor; shows the secret once
docker compose run --rm admin mfa-desativar EMAIL
docker compose run --rm admin sessoes-encerrar EMAIL         # kills all open sessions of the account
docker compose run --rm -T admin coletor-criar ORG NAME [DAYS]   # prints the key once, alone on standard output
docker compose run --rm admin coletor-revogar ID             # the API rejects the key within 30 s
docker compose run --rm admin coletor-listar [ORG]           # status and last use of each key
```

Engine cycles can also be triggered on demand, from inside the engine container:

```bash
docker compose exec motor python -m app.cli correlacionar
docker compose exec motor python -m app.cli reconciliar
```

The whole chain of custody (history and evidence of every incident) can be recomputed at once:

```bash
docker compose exec api python -m app.cli conferir
```

---

## Upgrading from a previous version (Atualizar de uma versão anterior)

This version changes the schema of both databases: per-process accounts, the `evidencias` collection, triggers, sessions, and collectors. **Demo data does not migrate.** The API and the engine check the schema version at startup and refuse an old database, with a message that points to this section (by its Portuguese name, *Atualizar de uma versão anterior*).

**On your machine**, recreate the volumes and `.env` (the old file lacks the new variables):

```bash
docker compose down -v
./scripts/gerar_env.sh > .env && chmod 600 .env
docker compose --profile admin build
docker compose up -d --wait
```

Then repeat steps 3 to 5 of [Quick Start](#quick-start-local). `INGEST_API_KEY` no longer exists: each collector gets its own key through `coletor-criar`.

**On AWS**, a lab created with the previous version must be recreated. The old instance's update script was written at first boot and doesn't know how to create the new accounts. Delete the stack through CloudFormation, in the region you deployed to (the old stack has no termination protection):

```bash
aws cloudformation delete-stack --stack-name Iosephus
aws cloudformation wait stack-delete-complete --stack-name Iosephus
```

Then deploy as described in [Deploying to AWS](#deploying-to-aws-cdk).

---

## Deploying to AWS (CDK)

The whole stack runs on a single **`t4g.small`** EC2 instance (ARM64, 2 GB RAM + 2 GB swap) with Docker Compose, provisioned by AWS CDK v2 in Python (`infra/`).

- **No secrets in Git or CDK**: the code ships as an S3 asset (works with private repositories). The instance downloads the package, verifies the SHA-256 hashes of the Docker Compose and Buildx binaries, and generates its own `.env` (`install -m 600`).
- **Closed by default**: no port open to the internet. Dashboard and shell go through **AWS Systems Manager (SSM) Session Manager**: no SSH, no `.pem` key, an encrypted GP3 disk, and IMDSv2 required.
- **Data protection**: the AMI is pinned and `user_data_causes_replacement=False`, so a deploy never replaces the machine; **termination protection** prevents deleting it by mistake; **AWS Backup** backs up the whole instance daily and keeps each backup for 35 days. The backup vault **survives stack deletion** (`-c backup=false` turns backups off).
- **Network trail**: VPC Flow Logs record every accepted and rejected connection in CloudWatch Logs for 7 days.
- **Least-privilege IAM**: the instance can read only its own deploy package from the assets bucket.
- **Checked without an AWS account**: `infra/tests` synthesizes the stack, asserts the properties above, and runs `cdk-nag` (AwsSolutions rules) in CI.

```bash
cd infra
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# EC2 image (Amazon Linux 2023 ARM64). Pinned on purpose: a different image would replace the machine and its databases.
AMI=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-arm64 \
        --query Parameter.Value --output text)

npx aws-cdk@2 bootstrap                                   # first time per account/region only
npx aws-cdk@2 deploy -c ami_id=$AMI -c email_alerta=YOU@EMAIL
```

After the first deploy, save the `$AMI` value as `"ami_id"` in `infra/cdk.json` and commit it: later deploys need the same image. Without `ami_id`, CDK refuses to synthesize and explains how to get the value.

The deploy prints ready-to-use operational commands:

| Output | Purpose |
|---|---|
| `TunelDashboard` | Opens the dashboard at `http://localhost:8000` through an SSM tunnel, without exposing a port |
| `Terminal` | Opens a shell on the instance through SSM Session Manager |
| `Atualizar` | After a new `cdk deploy`, installs the new code without losing data |
| `Ligar` / `Desligar` | Start / stop the instance to save money when it's not in use |

> **Note:** `TunelDashboard` and `Terminal` require the [`session-manager-plugin`](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).

On the first deploy, through `Terminal`, set an analyst's password and MFA and create a collector key for each customer:

```bash
sudo -i
cd /opt/iosephus/app
docker compose run --rm admin definir-senha analista2@iosephus.local
docker compose run --rm admin mfa-ativar analista2@iosephus.local
docker compose run --rm -T admin coletor-criar 7 agente-srv-arquivos    # give this key to the customer's collector
```

To open HTTP port 80 to your IP only (prefer the SSM tunnel; for production, put a domain and TLS in front of the API):

```bash
npx aws-cdk@2 deploy -c ami_id=$AMI -c email_alerta=YOU@EMAIL -c acesso_cidr=$(curl -s https://checkip.amazonaws.com)/32
```

### Removing the lab

Termination protection also blocks `cdk destroy`. Turn it off first, deliberately:

```bash
aws ec2 modify-instance-attribute --instance-id INSTANCE-ID --no-disable-api-termination   # InstanciaId deploy output
npx aws-cdk@2 destroy -c ami_id=$AMI
```

The `iosephus-<stack-id>` vault stays, with its backups, until they expire (35 days). Snapshots are billed while they exist; delete the recovery points in the AWS Backup console if you no longer need them.

### Estimated Cost & Budget Circuit Breaker

| Item | ≈ USD/month (`us-east-1`, running 24/7) |
|---|---|
| EC2 `t4g.small` (ARM64) | ~12.30 |
| EBS `gp3` 20 GB (encrypted) | ~1.60 |
| Public IPv4 | ~3.60 |
| AWS Backup (incremental snapshots, 35 days) | ~0.50 to 1.50 |
| VPC Flow Logs (CloudWatch Logs, 7 days) | < 0.50 |
| VPC without NAT Gateway, SSM, S3 asset | ~0.00 |
| **Total** | **~18 to 20/month** |

When stopped, the instance costs only the disk and the backups. With `-c email_alerta=...`, the stack creates an **AWS Budgets Action**: at **90%** of the `iosephus-20usd` budget, AWS stops the EC2 instance automatically (for a different budget, pass `-c orcamento=NAME`; the budget must exist before the deploy). Running all month, the bill gets close to that threshold (USD 18): stop the instance when you're not using it, or use a larger budget. AWS billing data lags by a few hours, so this works as a safety brake, not an exact cap.

---

## Testing & CI

```bash
pip install -r api/requirements-dev.txt

# API suite (164 tests) against real MySQL 8.4 and MongoDB 8.0: the same images, schema, GRANTs,
# roles, $jsonSchema, and TTL as production. Starts the databases, tests, and removes everything.
./scripts/testar.sh
./scripts/testar.sh -k custodia            # arguments go to pytest

# Smoke test: builds the images, starts the whole stack, and checks that the simulated attack becomes an incident
./scripts/fumaca.sh

# Infrastructure (12 tests): synthesis, stack properties, and cdk-nag, without an AWS account
cd infra && pip install -r requirements-dev.txt && python -m pytest -q
```

Without Docker, `cd api && python -m pytest` runs only the tests that don't need a database; the rest are reported as *skipped*.

What the suite covers, among other things:
- **Custody**: role without `update` on evidence, evidence tampered with in MongoDB, history rewritten as root (broken chain), triggers that block moving status backward or changing the customer, each account's `GRANT`s (`1142`/`1143`).
- **Engine**: late, out-of-order, and resent events; two engines at once; grouping into the open incident; provider SLA fallback; a faulty rule isolated; PostgreSQL brute force; failures in the same second as the success; `evento_unico`, `limiar_por_ip`, `ip_fora_de`, IPv6 sources that switch addresses, and rules 20–31.
- **Authentication**: two-step login, replayed code rejected, code attempt limit, logout, password change killing sessions, renewal ceiling, forged tokens, a rate limiter that holds **across 4 processes**, RFC 6238 test vectors.
- **Ingestion**: revoked, expired, or foreign-organization keys, batch retries, `id_origem` deduplication across batches, out-of-range clocks, integers larger than 64 bits, OCSF parsers (`windows-security`, `postgresql`, `mysql-audit`, `systemagro-campo` / alias `agrogestor-campo`).
- **CloudWatch collector & CDK**: overlap re-reads, state persistence, `422`/`429` handling, `ignorar_se_contem`, and least-privilege `logs:FilterLogEvents` IAM policy (`coletor_grupos_logs`).
- **Projects**: collector status, sign of life, sources, and each customer seeing only their own project.
- **Worker**: only one leader at a time, and a leader that dies releases the lock.

GitHub Actions (`.github/workflows/testes.yml`, with actions pinned by commit) runs two jobs on every push and pull request: **api** (`testar.sh`, `pip-audit` on dependencies, and `fumaca.sh`) and **infra** (pytest with `cdk-nag`, and `pip-audit`). Dependabot proposes weekly updates for dependencies, actions, and the base image.

---

## Project Structure

```text
.
├── api/
│   ├── Dockerfile                 # python:3.12-slim, non-root user (uid 10001), healthcheck on /api/pronto
│   ├── requirements.txt           # FastAPI 0.165, SQLAlchemy, PyMySQL, PyMongo 4.20, Argon2, PyJWT, cryptography, boto3
│   ├── requirements-dev.txt       # + pytest and httpx
│   ├── app/
│   │   ├── main.py                # FastAPI entry point: headers, body limit, /api/vivo, /api/pronto, /api/saude
│   │   ├── worker.py              # Engine process: single leader (GET_LOCK), heartbeat, cycles
│   │   ├── config.py              # Pydantic Settings (fail-closed secrets, MFA, limits)
│   │   ├── db.py                  # Connections, schema version check
│   │   ├── dominio.py             # Pure rules: canonical hash, NIST lifecycle, integrity, history chain
│   │   ├── auth.py                # Login, second factor, sessions, RBAC, collector keys
│   │   ├── mfa.py                 # TOTP (RFC 6238) and secret encryption (Fernet)
│   │   ├── limites.py             # Shared rate limiter (MongoDB) and body size limit (413)
│   │   ├── coletores.py           # Collector keys: create, check, revoke, list
│   │   ├── coletor_cloudwatch.py  # CloudWatch Logs collector (optional coletor profile)
│   │   ├── ingestao.py            # POST /api/eventos: validation, idempotency, clock, hash, OCSF
│   │   ├── normalizacao/          # OCSF parsers: windows.py, postgresql.py, mysql_audit.py, systemagro.py
│   │   ├── motor.py               # Correlation, promotion, and reconciliation
│   │   ├── incidentes.py          # Queue, KPIs, details with integrity checks, claim, status changes
│   │   ├── projetos.py            # Connected projects: status, sources, and last contact
│   │   ├── cli.py                 # Admin CLI
│   │   └── static/                # SOC dashboard (plain HTML/CSS/JS, strict CSP)
│   └── tests/                     # 164 tests: conftest.py provides each process's account
├── coletores/
│   └── fontes.exemplo.json        # Example CloudWatch Logs sources configuration
├── db/
│   ├── mysql/
│   │   ├── 01_schema.sql          # 18 InnoDB tables, custody triggers, schema version
│   │   ├── 02_usuarios.sh         # ios_api, ios_motor, and ios_admin accounts with minimal GRANTs
│   │   ├── 03_seed_demo.sql       # Vale Verde City Hall: orgs, SLAs, users, BlueKeep, Rule 15
│   │   ├── 04_regras_banco_de_dados.sql # Rules 20–26 and 31 (database & SystemAgro)
│   │   ├── 05_regras_equipe_e_folha.sql # Rules 27–30 (SystemAgro team, payroll & lockouts)
│   │   └── 06_regras_login.sql          # Rules 32–33 (SystemAgro unknown admin device & injection)
│   └── mongo/
│       └── 01_init.js             # Per-process roles, $jsonSchema, indexes, TTL, evidencias, demo IoC
├── infra/
│   ├── app.py                     # AWS CDK v2 entry point
│   ├── iosephus_infra/stack.py    # VPC without NAT, ARM64 EC2, SSM, backup, flow logs, budget brake
│   └── tests/test_stack.py        # Assertions and cdk-nag
├── scripts/
│   ├── gerar_env.sh               # Generates secrets (--completar only adds missing ones)
│   ├── simular_ataque.py          # Vale Verde scenario, 45 events (standard library only)
│   ├── testar.sh                  # Suite against real databases in containers
│   ├── fumaca.sh                  # Whole stack + simulated attack + backup rehearsal
│   ├── copiar_dados.sh            # Backup of both databases, with the panel running
│   ├── voltar_dados.sh            # Restores a backup, or just tests it (--ensaio)
│   └── atualizar_ec2.sh           # Update on EC2 (invoked through SSM)
├── docs/
│   ├── auditoria-e-evolucao.md    # Code audit and 4-phase evolution plan (Portuguese)
│   ├── copia-de-seguranca.md      # Backing up, testing, and restoring the panel's data (Portuguese)
│   └── integracoes/systemagro.md  # SystemAgro integration guide (Portuguese)
├── .github/                       # CI (actions pinned by SHA) and Dependabot
└── docker-compose.yml             # MySQL 8.4 + MongoDB 8.0 + API + engine + CLI (admin) + CloudWatch collector (coletor)
```

---

## Roadmap

Phase 1 of the [evolution plan](docs/auditoria-e-evolucao.md) (foundation: integrity, engine, authentication, collectors, and the first monitored database) is implemented. Next:

**Phase 2, database detection on both planes** (in progress):
- [x] MySQL parser (MariaDB Audit Plugin) and SystemAgro mobile security log parser.
- [x] Privilege, account, schema, and brute-force rules (`evento_unico`, `limiar_por_ip`, rules 20–31).
- [x] RDS (and EC2) logs through the CloudWatch Logs collector.
- [ ] MongoDB parser.
- [ ] CloudTrail through EventBridge.
- [ ] Behavior-based SQL injection detection.

Next phases:
- [ ] **Phase 3, forensic custody**: Merkle-tree batches, checkpoints signed with AWS KMS, S3 Object Lock archive, an independent verifier, and a statistical baseline.
- [ ] **Phase 4, automated response and production**: playbooks in simulation mode, safety locks, containment with human approval, separate accounts, Fargate, TLS with WAF, and managed databases.

Open Phase 1 items:
- [ ] A data volume separate from the system disk on EC2 (today the databases live on the root disk, covered by the daily backup).
- [ ] Test the `pgaudit` parser against a real PostgreSQL (logins were tested that way; audit lines only with samples).
