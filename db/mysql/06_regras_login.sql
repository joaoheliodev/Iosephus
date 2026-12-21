-- Regras de login do SystemAgro (log de segurança logs/seguranca.log, formato systemagro-campo ou apelido agrogestor-campo).
-- Roda sozinho na primeira subida (docker-entrypoint-initdb.d). Num Iosephus que já está no ar, rode à mão,
-- quantas vezes quiser (uma regra que já existe NÃO muda, nem os textos nem o filtro):
--   docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot iosephus' \
--     < db/mysql/06_regras_login.sql
--
-- Para mudar uma regra depois, suba a versão junto (o alerta guarda a versão que o disparou):
--   UPDATE regras_deteccao SET ativa = FALSE, versao = versao + 1 WHERE id = 32;
--
-- Os tipos (evento_unico, limiar_por_ip) e os campos de cada um estão em api/app/motor.py.
SET NAMES utf8mb4;

-- Autor das regras: o primeiro ADMIN. Sem nenhum, nada é inserido e a última linha avisa.
SET @autor = (SELECT u.id FROM usuarios u JOIN perfis p ON p.id = u.perfil_id
               WHERE p.nome = 'ADMIN' ORDER BY u.id LIMIT 1);

INSERT INTO regras_deteccao (id, nome, tecnica_mitre, severidade, condicao, ativa, criada_por)
SELECT r.id, r.nome, r.tecnica, r.severidade, r.condicao, r.ativa, @autor
  FROM (
    -- Administrador entrou com a senha certa de um aparelho desconhecido (sem cookie campo_aparelho válido).
    -- Ajuda a pegar senha roubada mesmo sem erro de senha antes.
    SELECT 32 AS id,
           'Administrador entrou no SystemAgro de aparelho desconhecido (confira se foi você)' AS nome,
           'T1078' AS tecnica, 'MEDIA' AS severidade, TRUE AS ativa,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3002, "atividades": [1], "status": 1,
                        "formatos": ["systemagro-campo", "agrogestor-campo"],
                        "campos": {"unmapped.evento": ["login_ok"],
                                   "unmapped.papel": ["administrador"],
                                   "unmapped.aparelho_conhecido": [false]}}}' AS condicao
    UNION ALL
    -- Tentativa de injeção ou entrada fora do formato esperado no login (usuário não numérico ou PIN com
    -- caracteres além de dígitos). Alerta já no primeiro evento.
    SELECT 33, 'Tentativa de injeção no login do SystemAgro', 'T1190', 'ALTA', TRUE,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3002, "atividades": [1], "status": 2,
                        "formatos": ["systemagro-campo", "agrogestor-campo"],
                        "campos": {"unmapped.evento": ["login_falhou"],
                                   "unmapped.motivo": ["formato_invalido"]}}}'
  ) AS r
 WHERE @autor IS NOT NULL
ON DUPLICATE KEY UPDATE id = regras_deteccao.id;   -- já existe: fica como está

SELECT IF(@autor IS NULL,
          'AVISO: nenhum usuário ADMIN no banco, então as regras de login do SystemAgro NÃO foram criadas',
          'regras de login do SystemAgro conferidas') AS resultado;
