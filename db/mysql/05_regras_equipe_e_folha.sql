-- Regras de equipe, folha e contas bloqueadas do SystemAgro (log de segurança logs/seguranca.log, formato systemagro-campo ou apelido agrogestor-campo).
-- Roda sozinho na primeira subida (docker-entrypoint-initdb.d). Num Iosephus que já está no ar, rode à mão,
-- quantas vezes quiser (uma regra que já existe NÃO muda, nem os textos nem o filtro):
--   docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot iosephus' \
--     < db/mysql/05_regras_equipe_e_folha.sql
--
-- Para mudar uma regra depois, suba a versão junto (o alerta guarda a versão que o disparou):
--   UPDATE regras_deteccao SET ativa = FALSE, versao = versao + 1 WHERE id = 29;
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
    -- Administrador criado pelo site ou terminal (conta_criada com papel = administrador) ou reativado
    -- (conta_reativada): devolver o acesso a um administrador antigo dá o mesmo poder que criar um novo.
    SELECT 27 AS id, 'Administrador criado ou reativado no SystemAgro' AS nome, 'T1136' AS tecnica,
           'MEDIA' AS severidade, TRUE AS ativa,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3001, "atividades": [1, 2], "formatos": ["systemagro-campo", "agrogestor-campo"],
                        "campos": {"unmapped.papel": ["administrador"]}}}' AS condicao
    UNION ALL
    -- Administrador desativado (conta_desativada com papel = administrador).
    -- Nota: FiltroEventos.campos em api/app/motor.py não compara dois campos entre si (por != usuario),
    -- então a troca de senha de administrador por outra pessoa (pin_trocado) ficou anotada em
    -- "Para o Claude conferir" em docs/integracoes/systemagro.md.
    SELECT 28, 'Administrador desativado no SystemAgro', 'T1098', 'MEDIA', TRUE,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3001, "atividades": [5], "formatos": ["systemagro-campo", "agrogestor-campo"],
                        "campos": {"unmapped.papel": ["administrador"]}}}'
    UNION ALL
    -- Trilha de abertura da folha de pagamento (senha_confirmada com motivo = abrir_folha).
    -- BAIXA é a menor severidade aceita em regras_deteccao. O motor não tem filtro de faixa horária
    -- (22h–6h de Brasília), então não há versão desligada por horário (anotado em docs/integracoes/systemagro.md).
    SELECT 29, 'Folha de pagamento aberta no SystemAgro', 'T1213', 'BAIXA', TRUE,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3002, "atividades": [1], "status": 1, "formatos": ["systemagro-campo", "agrogestor-campo"],
                        "campos": {"unmapped.evento": ["senha_confirmada"],
                                   "unmapped.motivo": ["abrir_folha"]}}}'
    UNION ALL
    -- Conta bloqueada por PIN ou senha errada (usuario_bloqueado). Pega o que a regra 24 não vê: o ataque
    -- espalhado por vários IPs (poucos erros em cada um) e o lento, que espera o bloqueio passar e tenta de
    -- novo até a conta travar de vez. Um bloqueio de vez em quando é alguém que esqueceu o PIN.
    SELECT 30, 'Conta do SystemAgro bloqueada por PIN ou senha errada', 'T1110', 'MEDIA', TRUE,
           '{"tipo": "evento_unico",
             "filtro": {"classe_ocsf": 3001, "atividades": [9], "formatos": ["systemagro-campo", "agrogestor-campo"]}}'
  ) AS r
 WHERE @autor IS NOT NULL
ON DUPLICATE KEY UPDATE id = regras_deteccao.id;   -- já existe: fica como está

SELECT IF(@autor IS NULL,
          'AVISO: nenhum usuário ADMIN no banco, então as regras de equipe e folha NÃO foram criadas',
          'regras de equipe e folha conferidas') AS resultado;
