-- Iosephus · MySQL 8.0.16+ · InnoDB · utf8mb4 · horários em UTC
SET NAMES utf8mb4;
-- Rodado automaticamente pelo container (docker-entrypoint-initdb.d) no banco iosephus.
-- Para rodar à mão: mysql -u root -p iosephus < 01_schema.sql

-- A. Organizações, SLA e controle de acesso (RBAC) --------------------------
CREATE TABLE organizacoes (
  id                 INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  nome               VARCHAR(150) NOT NULL,
  cnpj               CHAR(14)     NOT NULL UNIQUE,      -- texto: o CNPJ alfanumérico tem letras
  tipo               ENUM('PROVEDOR','CLIENTE') NOT NULL DEFAULT 'CLIENTE',
  pequeno_porte_lgpd BOOLEAN      NOT NULL DEFAULT FALSE, -- prazos da ANPD contam em dobro
  criada_em          DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE politicas_sla (                      -- contrato: um prazo por cliente e severidade
  organizacao_id    INT UNSIGNED NOT NULL,
  severidade        ENUM('BAIXA','MEDIA','ALTA','CRITICA') NOT NULL,
  minutos_resposta  SMALLINT UNSIGNED NOT NULL,
  minutos_resolucao INT UNSIGNED      NOT NULL,
  PRIMARY KEY (organizacao_id, severidade),
  FOREIGN KEY (organizacao_id) REFERENCES organizacoes(id),
  CHECK (minutos_resolucao >= minutos_resposta)
);

CREATE TABLE perfis (
  id        TINYINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  nome      VARCHAR(30) NOT NULL UNIQUE,         -- ADMIN, ANALISTA_N1, ANALISTA_N2, GESTOR_CLIENTE, SERVICO
  descricao VARCHAR(200)
);

CREATE TABLE permissoes (
  id     SMALLINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  codigo VARCHAR(60) NOT NULL UNIQUE             -- ex.: incidente.alterar_status, regra.editar
);

CREATE TABLE perfil_permissao (                   -- N:N
  perfil_id    TINYINT UNSIGNED  NOT NULL,
  permissao_id SMALLINT UNSIGNED NOT NULL,
  PRIMARY KEY (perfil_id, permissao_id),
  FOREIGN KEY (perfil_id)    REFERENCES perfis(id)     ON DELETE CASCADE,
  FOREIGN KEY (permissao_id) REFERENCES permissoes(id) ON DELETE CASCADE
);

CREATE TABLE usuarios (
  id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  organizacao_id INT UNSIGNED     NOT NULL,
  perfil_id      TINYINT UNSIGNED NOT NULL,
  nome           VARCHAR(120) NOT NULL,
  email          VARCHAR(254) NOT NULL UNIQUE,
  senha_hash     VARCHAR(255) NOT NULL,           -- Argon2id/bcrypt, nunca a senha
  mfa_habilitado BOOLEAN NOT NULL DEFAULT FALSE,  -- TRUE quando o segundo fator (TOTP) está cadastrado
  mfa_segredo    VARBINARY(255),                  -- segredo TOTP cifrado (Fernet; a chave fica fora do banco)
  mfa_ultimo_passo BIGINT UNSIGNED,               -- passo do último código aceito: cada código vale uma vez
  token_versao   INT UNSIGNED NOT NULL DEFAULT 0, -- +1 derruba todas as sessões (troca de senha, por ex.)
  ativo          BOOLEAN NOT NULL DEFAULT TRUE,
  FOREIGN KEY (organizacao_id) REFERENCES organizacoes(id),
  FOREIGN KEY (perfil_id)      REFERENCES perfis(id)
);

CREATE TABLE sessoes (                            -- cada login no painel: o token só vale com a sessão viva
  jti         CHAR(32)     PRIMARY KEY,           -- identificador gravado no token
  usuario_id  INT UNSIGNED NOT NULL,
  criada_em   DATETIME     NOT NULL,
  expira_em   DATETIME     NOT NULL,              -- teto absoluto, mesmo com renovações
  revogada_em DATETIME,                           -- logout (ou o administrador encerrou)
  ip          VARCHAR(45),
  INDEX (usuario_id, criada_em),
  FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
);

CREATE TABLE coletores (                          -- uma credencial por coletor, presa a um cliente
  id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  organizacao_id INT UNSIGNED NOT NULL,
  nome           VARCHAR(80)  NOT NULL,
  segredo_sha256 CHAR(64)     NOT NULL,           -- só o hash: a chave aparece uma vez, na criação
  criado_em      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expira_em      DATETIME,                        -- NULL = sem validade
  revogado_em    DATETIME,                        -- vale em até 30 s na API, sem reiniciar
  ultimo_uso_em  DATETIME,
  UNIQUE (organizacao_id, nome),
  FOREIGN KEY (organizacao_id) REFERENCES organizacoes(id),
  CHECK (segredo_sha256 REGEXP '^[0-9a-f]{64}$')
);

-- B. Ativos e vulnerabilidades ----------------------------------------------
CREATE TABLE ativos (
  id                  INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  organizacao_id      INT UNSIGNED NOT NULL,
  hostname            VARCHAR(100) NOT NULL,
  ip                  VARCHAR(45),                -- comporta IPv6
  tipo                ENUM('SERVIDOR','ESTACAO','FIREWALL','REDE','IOT','OUTRO') NOT NULL,
  sistema_operacional VARCHAR(80),
  criticidade         ENUM('BAIXA','MEDIA','ALTA','CRITICA') NOT NULL,
  responsavel_id      INT UNSIGNED,
  desativado_em       DATETIME,                   -- exclusão lógica: o histórico segue apontando para ele
  UNIQUE (organizacao_id, hostname),
  INDEX (organizacao_id, ip),                     -- a ingestão resolve ativo_id pelo IP
  FOREIGN KEY (organizacao_id) REFERENCES organizacoes(id),
  FOREIGN KEY (responsavel_id) REFERENCES usuarios(id) ON DELETE SET NULL
);

CREATE TABLE vulnerabilidades (                   -- catálogo (CVE)
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cve_id     VARCHAR(20) UNIQUE,                  -- NULL para falhas sem CVE (ex.: configuração)
  titulo     VARCHAR(200) NOT NULL,
  cvss       DECIMAL(3,1) NOT NULL CHECK (cvss > 0 AND cvss <= 10),
  severidade VARCHAR(8) AS (CASE WHEN cvss >= 9 THEN 'CRITICA'
                                 WHEN cvss >= 7 THEN 'ALTA'
                                 WHEN cvss >= 4 THEN 'MEDIA'
                                 ELSE 'BAIXA' END) STORED   -- derivada do CVSS, nunca digitada
);

CREATE TABLE ativo_vulnerabilidade (              -- N:N com atributos próprios
  ativo_id           INT UNSIGNED NOT NULL,
  vulnerabilidade_id INT UNSIGNED NOT NULL,
  status             ENUM('ABERTA','EM_CORRECAO','CORRIGIDA','RISCO_ACEITO') NOT NULL DEFAULT 'ABERTA',
  detectada_em       DATETIME NOT NULL,
  prazo_correcao     DATE     NOT NULL,
  corrigida_em       DATETIME,
  varredura_id       CHAR(24) NOT NULL,           -- ObjectId do relatório em varreduras (MongoDB)
  PRIMARY KEY (ativo_id, vulnerabilidade_id),
  FOREIGN KEY (ativo_id)           REFERENCES ativos(id),
  FOREIGN KEY (vulnerabilidade_id) REFERENCES vulnerabilidades(id),
  CHECK (varredura_id REGEXP '^[0-9a-f]{24}$')
);

-- C. Detecção e resposta a incidentes ---------------------------------------
CREATE TABLE regras_deteccao (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  nome          VARCHAR(120) NOT NULL UNIQUE,
  tecnica_mitre VARCHAR(12)  NOT NULL,            -- ex.: T1110.001
  severidade    ENUM('BAIXA','MEDIA','ALTA','CRITICA') NOT NULL,
  condicao      JSON NOT NULL,                    -- parâmetros lidos pelo motor (tipo, limiar, janela...)
  versao        SMALLINT UNSIGNED NOT NULL DEFAULT 1,
  ativa         BOOLEAN NOT NULL DEFAULT TRUE,
  criada_por    INT UNSIGNED NOT NULL,
  atualizada_em DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (criada_por) REFERENCES usuarios(id)
);

CREATE TABLE incidentes (
  id                        INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  organizacao_id            INT UNSIGNED NOT NULL,
  regra_id                  INT UNSIGNED,          -- NULL = aberto manualmente
  analista_id               INT UNSIGNED,          -- NULL = na fila
  alerta_origem_id          CHAR(24) UNIQUE,       -- ObjectId do alerta (MongoDB); UNIQUE impede promoção dupla
  titulo                    VARCHAR(200) NOT NULL,
  severidade                ENUM('BAIXA','MEDIA','ALTA','CRITICA') NOT NULL,
  status                    ENUM('ABERTO','EM_ANALISE','CONTIDO','ERRADICADO','RECUPERADO','ENCERRADO')
                            NOT NULL DEFAULT 'ABERTO',
  aberto_em                 DATETIME NOT NULL,
  prazo_resposta            DATETIME NOT NULL,
  prazo_resolucao           DATETIME NOT NULL,
  primeira_resposta_em      DATETIME,
  encerrado_em              DATETIME,
  ciencia_dados_pessoais_em DATETIME,              -- início do prazo de comunicação à ANPD
  comunicado_anpd_em        DATETIME,
  chave_entidade            CHAR(64),              -- regra + cliente + IP + ativo: agrupa o mesmo ataque
  INDEX (organizacao_id, status),
  INDEX (status, prazo_resolucao),                 -- fila do dashboard ordenada por SLA
  INDEX (chave_entidade, status),                  -- o motor procura o incidente aberto do mesmo ataque
  FOREIGN KEY (organizacao_id) REFERENCES organizacoes(id),
  FOREIGN KEY (regra_id)       REFERENCES regras_deteccao(id),
  FOREIGN KEY (analista_id)    REFERENCES usuarios(id),
  CHECK (alerta_origem_id REGEXP '^[0-9a-f]{24}$'),
  CHECK ((status = 'ENCERRADO') = (encerrado_em IS NOT NULL))  -- status e data nunca discordam
);

CREATE TABLE incidente_alerta (                   -- todo alerta que alimentou o incidente: o 1º e os agrupados
  alerta_id    CHAR(24) PRIMARY KEY,              -- ObjectId do alerta (MongoDB): um alerta, um incidente só
  incidente_id INT UNSIGNED NOT NULL,
  anexado_em   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (incidente_id) REFERENCES incidentes(id),
  CHECK (alerta_id REGEXP '^[0-9a-f]{24}$')
);

CREATE TABLE incidente_ativo (                    -- N:N
  incidente_id INT UNSIGNED NOT NULL,
  ativo_id     INT UNSIGNED NOT NULL,
  papel        ENUM('ORIGEM','ALVO','AFETADO') NOT NULL,
  PRIMARY KEY (incidente_id, ativo_id),
  FOREIGN KEY (incidente_id) REFERENCES incidentes(id),
  FOREIGN KEY (ativo_id)     REFERENCES ativos(id)
);

CREATE TABLE incidente_evidencia (                -- ponte para o MongoDB
  id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  incidente_id INT UNSIGNED NOT NULL,
  evento_id    CHAR(24) NOT NULL,                 -- ObjectId do documento em eventos (MongoDB)
  hash_sha256  CHAR(64) NOT NULL,                 -- hash do log bruto, calculado na ingestão
  anexada_por  INT UNSIGNED NOT NULL,
  anexada_em   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (incidente_id, evento_id),
  FOREIGN KEY (incidente_id) REFERENCES incidentes(id),
  FOREIGN KEY (anexada_por)  REFERENCES usuarios(id),
  CHECK (evento_id   REGEXP '^[0-9a-f]{24}$'),
  CHECK (hash_sha256 REGEXP '^[0-9a-f]{64}$')
);

CREATE TABLE incidente_historico (                -- trilha de auditoria: só inserção, encadeada por hash
  id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  incidente_id    INT UNSIGNED NOT NULL,
  usuario_id      INT UNSIGNED NOT NULL,
  status_anterior ENUM('ABERTO','EM_ANALISE','CONTIDO','ERRADICADO','RECUPERADO','ENCERRADO'),
  status_novo     ENUM('ABERTO','EM_ANALISE','CONTIDO','ERRADICADO','RECUPERADO','ENCERRADO') NOT NULL,
  comentario      TEXT,
  registrado_em   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,  -- quem define é o gatilho, não a aplicação
  hash_anterior   CHAR(64) NOT NULL DEFAULT '',     -- hash_linha da linha anterior do mesmo incidente
  hash_linha      CHAR(64) NOT NULL DEFAULT '',     -- SHA-256 desta linha + hash_anterior (app.dominio)
  FOREIGN KEY (incidente_id) REFERENCES incidentes(id),
  FOREIGN KEY (usuario_id)   REFERENCES usuarios(id)
);

CREATE TABLE schema_versao (                      -- a API e o motor recusam subir num banco de outra versão
  versao      SMALLINT UNSIGNED PRIMARY KEY,
  aplicada_em DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO schema_versao (versao) VALUES (5);

-- D. Regras que valem para qualquer conta, até para quem escreve SQL direto no banco -----------------
DELIMITER //

-- Encadeia o histórico: cada linha guarda o hash da anterior do mesmo incidente. Alterar ou apagar uma
-- linha quebra a cadeia dali em diante (a verificação recalcula fora do banco: app.dominio.historico_integro).
-- A trava na linha do incidente põe em fila duas inserções simultâneas no mesmo incidente.
CREATE TRIGGER historico_encadeia BEFORE INSERT ON incidente_historico FOR EACH ROW
BEGIN
  DECLARE anterior CHAR(64) DEFAULT NULL;
  DECLARE trava INT UNSIGNED;
  DECLARE CONTINUE HANDLER FOR NOT FOUND SET anterior = NULL;
  SELECT id INTO trava FROM incidentes WHERE id = NEW.incidente_id FOR UPDATE;
  SELECT hash_linha INTO anterior FROM incidente_historico
   WHERE incidente_id = NEW.incidente_id ORDER BY id DESC LIMIT 1;
  SET NEW.registrado_em = UTC_TIMESTAMP();
  SET NEW.hash_anterior = COALESCE(anterior, REPEAT('0', 64));
  SET NEW.hash_linha = SHA2(CONCAT_WS('|', NEW.hash_anterior, NEW.incidente_id, NEW.usuario_id,
        COALESCE(NEW.status_anterior, ''), NEW.status_novo, HEX(COALESCE(NEW.comentario, '')),
        DATE_FORMAT(NEW.registrado_em, '%Y-%m-%dT%H:%i:%s')), 256);
END//

-- A máquina de estados também no banco: o status só avança, e cliente, origem e abertura não mudam
CREATE TRIGGER incidentes_so_avanca BEFORE UPDATE ON incidentes FOR EACH ROW
BEGIN
  IF NEW.organizacao_id <> OLD.organizacao_id OR NEW.aberto_em <> OLD.aberto_em
     OR NOT (NEW.alerta_origem_id <=> OLD.alerta_origem_id) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'incidentes: organizacao, origem e abertura sao imutaveis';
  END IF;
  IF NEW.status + 0 < OLD.status + 0 THEN          -- ENUM comparado pela posição
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'incidentes: o status so avanca';
  END IF;
END//

DELIMITER ;
