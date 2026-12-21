-- Regras de banco de dados (MySQL/MariaDB pelo plugin de auditoria, PostgreSQL) e do SystemAgro.
-- Roda sozinho na primeira subida (docker-entrypoint-initdb.d). Num Iosephus que já está no ar, rode à mão,
-- quantas vezes quiser (uma regra que já existe NÃO muda, nem os textos nem o filtro):
--   docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot iosephus' \
--     < db/mysql/04_regras_banco_de_dados.sql
--
-- Para mudar uma regra depois, suba a versão junto (o alerta guarda a versão que o disparou):
--   UPDATE regras_deteccao SET condicao = JSON_SET(condicao, '$.limiar', 5), versao = versao + 1 WHERE id = 23;
--
-- Os tipos (evento_unico, limiar_por_ip) e os campos de cada um estão em api/app/motor.py.
SET NAMES utf8mb4;

-- Autor das regras: o primeiro ADMIN. Sem nenhum (banco sem os dados de demonstração e ainda sem usuários),
-- nada é inserido e a última linha avisa: crie o administrador e rode de novo.
SET @autor = (SELECT u.id FROM usuarios u JOIN perfis p ON p.id = u.perfil_id
               WHERE p.nome = 'ADMIN' ORDER BY u.id LIMIT 1);

INSERT INTO regras_deteccao (id, nome, tecnica_mitre, severidade, condicao, ativa, criada_por)
SELECT r.id, r.nome, r.tecnica, r.severidade, r.condicao, r.ativa, @autor
  FROM (
    -- GRANT e REVOKE. Até a tentativa recusada pelo banco conta: a conta da aplicação tentando um GRANT
    -- já é o sinal.
    SELECT 20 AS id, 'Privilégio ou conta alterada no banco de dados' AS nome, 'T1098' AS tecnica,
           'ALTA' AS severidade, TRUE AS ativa,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3005, "formatos": ["mysql-audit", "postgresql"]}}' AS condicao
    UNION ALL
    -- CREATE USER, DROP USER, ALTER USER, SET PASSWORD (e os papéis no PostgreSQL)
    SELECT 21, 'Conta do banco de dados criada, apagada ou alterada', 'T1136', 'ALTA', TRUE,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3001, "formatos": ["mysql-audit", "postgresql"]}}'
    UNION ALL
    -- Pelo comando, não pela atividade OCSF: Delete (7) também é o DELETE de uma linha, se a auditoria de
    -- DML estiver ligada.
    SELECT 22, 'Tabela ou banco de dados apagado', 'T1485', 'CRITICA', TRUE,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 6005, "formatos": ["mysql-audit", "postgresql"],
                        "campos": {"unmapped.comando": ["DROP TABLE", "DROP DATABASE", "TRUNCATE TABLE"]}}}'
    UNION ALL
    -- Senhas erradas sem nenhum acerto (a regra 15 pega o caso em que o atacante acerta no fim)
    SELECT 23, 'Muitas senhas erradas no banco de dados', 'T1110', 'ALTA', TRUE,
           '{"tipo": "limiar_por_ip", "limiar": 10, "janela_min": 10,
             "filtro": {"classe_ocsf": 3002, "status": 2, "formatos": ["mysql-audit", "postgresql"]}}'
    UNION ALL
    -- O SystemAgro já bloqueia o trabalhador depois de 5 PINs errados e o aparelho depois de 20; aqui o
    -- objetivo é o SOC ficar sabendo e guardar a prova
    SELECT 24, 'Muitos PINs errados no celular do SystemAgro', 'T1110.001', 'MEDIA', TRUE,
           '{"tipo": "limiar_por_ip", "limiar": 10, "janela_min": 15,
             "filtro": {"classe_ocsf": 3002, "status": 2, "formatos": ["systemagro-campo", "agrogestor-campo"]}}'
    UNION ALL
    SELECT 25, 'Conta do celular do SystemAgro criada ou com PIN trocado', 'T1098', 'BAIXA', TRUE,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3001, "atividades": [1, 3], "formatos": ["systemagro-campo", "agrogestor-campo"]}}'
    UNION ALL
    -- Desligada: as redes dependem de cada instalação. Ponha o IP privado da EC2 da aplicação e o seu, e ligue:
    --   UPDATE regras_deteccao SET ativa = TRUE, versao = versao + 1,
    --          condicao = JSON_SET(condicao, '$.ip_fora_de', JSON_ARRAY('10.0.1.25/32', '200.0.0.10/32'))
    --    WHERE id = 26;
    SELECT 26, 'Login no banco de dados vindo de um IP fora da lista', 'T1078', 'ALTA', FALSE,
           '{"tipo": "limiar_por_ip", "limiar": 1, "janela_min": 60, "ip_fora_de": ["127.0.0.1/32"],
             "filtro": {"classe_ocsf": 3002, "status": 1, "formatos": ["mysql-audit", "postgresql"]}}'
    UNION ALL
    -- Estrutura mexida sem apagar tabela: coluna apagada (ALTER TABLE ... DROP COLUMN), tabela renomeada para
    -- sumir com ela, ou cópia dos dados para uma tabela nova (CREATE TABLE ... AS SELECT, o passo antes de
    -- levar os dados embora). Uma atualização do SystemAgro também dispara: feche o incidente dizendo isso.
    -- No PostgreSQL o pgaudit chama a cópia de CREATE TABLE AS ou SELECT INTO.
    SELECT 31, 'Estrutura do banco de dados alterada', 'T1565.001', 'MEDIA', TRUE,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 6005, "formatos": ["mysql-audit", "postgresql"],
                        "campos": {"unmapped.comando": ["ALTER TABLE", "RENAME TABLE", "CREATE TABLE AS SELECT",
                                                        "CREATE TABLE AS", "SELECT INTO"]}}}'
  ) AS r
 WHERE @autor IS NOT NULL
ON DUPLICATE KEY UPDATE id = regras_deteccao.id;   -- já existe: fica como está

SELECT IF(@autor IS NULL,
          'AVISO: nenhum usuário ADMIN no banco, então as regras de banco de dados NÃO foram criadas',
          'regras de banco de dados conferidas') AS resultado;
