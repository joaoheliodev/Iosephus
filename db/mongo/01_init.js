// Iosephus · MongoDB — coleções, validação, índices, usuário da aplicação e IoCs de demonstração.
// Roda uma vez, na primeira subida do container (docker-entrypoint-initdb.d), como root.
// Para rodar à mão:  mongosh "mongodb://root:SENHA@localhost:27017/admin" 01_init.js

db = db.getSiblingDB("iosephus");

// Uma conta por processo, como no MySQL, e nenhuma apaga nada. Ninguém tem update em eventos: com update,
// bastaria marcar um evento como antigo para o próprio TTL apagá-lo (achado C1 da auditoria).
//   ios_api    a API: insere eventos e lê o que o painel mostra
//   ios_motor  o motor: lê eventos, copia evidências e cuida dos alertas
const senhaApi = process.env.MONGO_API_PASSWORD;
const senhaMotor = process.env.MONGO_MOTOR_PASSWORD;
if (!senhaApi || !senhaMotor) throw new Error("MONGO_API_PASSWORD e MONGO_MOTOR_PASSWORD precisam estar definidos");
const em = (colecao, ...acoes) => ({ resource: { db: "iosephus", collection: colecao }, actions: acoes });
db.createRole({ role: "iosephus_api", roles: [], privileges: [
  em("eventos", "find", "insert"),
  em("limites", "find", "insert", "update"),     // contadores do limite de tentativas (TTL apaga)
  em("evidencias", "find"),
  em("alertas", "find"),
  em("motor_estado", "find"),
  em("meta", "find")
] });
db.createRole({ role: "iosephus_motor", roles: [], privileges: [
  em("eventos", "find"),
  em("evidencias", "find", "insert"),            // só acréscimo: a evidência nunca muda depois de copiada
  em("alertas", "find", "insert", "update"),     // o status do alerta muda; alerta não é evidência
  em("indicadores_ameaca", "find"),
  em("motor_estado", "find", "insert", "update"),
  em("meta", "find")
] });   // varreduras e telemetria_rede entram aqui quando a API passar a usá-las
db.createUser({ user: "ios_api", pwd: senhaApi, roles: [{ role: "iosephus_api", db: "iosephus" }] });
db.createUser({ user: "ios_motor", pwd: senhaMotor, roles: [{ role: "iosephus_motor", db: "iosephus" }] });

// meta: versão do schema. A API e o motor recusam subir num banco de outra versão
db.meta.insertOne({ _id: "schema", versao: 5 });

// eventos: fato bruto, um envelope comum para qualquer fonte
db.createCollection("eventos", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["organizacao_id", "coletor_id", "evento_uid", "fonte", "ocorrido_em", "recebido_em", "bruto",
               "hash_evento"],
    properties: {
      organizacao_id: { bsonType: ["int", "long"] },
      coletor_id:     { bsonType: ["int", "long"] },                // quem entregou (chave autenticada)
      evento_uid:     { bsonType: "string", pattern: "^[0-9a-f]{64}$" },  // coletor + lote + posição
      ativo_id:       { bsonType: ["int", "long", "null"] },   // null = dispositivo fora do inventário
      fonte: { bsonType: "object", required: ["tipo", "produto"],
               properties: { tipo: { enum: ["autenticacao", "firewall", "ids", "edr", "dns", "banco_dados"] } } },
      ocorrido_em: { bsonType: "date" },
      recebido_em: { bsonType: "date" },
      bruto:       { bsonType: "string" },
      hash_evento: { bsonType: "string", pattern: "^[0-9a-f]{64}$" },   // SHA-256 do evento inteiro (app.dominio)
      dados:       { bsonType: "object" }                      // livre: cada fonte tem o seu formato
    }
  } }
});
db.eventos.createIndex({ evento_uid: 1 }, { unique: true });                           // reenvio do coletor não duplica
db.eventos.createIndex({ organizacao_id: 1, ocorrido_em: -1 });                        // linha do tempo do cliente
db.eventos.createIndex({ organizacao_id: 1, "rede.ip_origem": 1, ocorrido_em: -1 });   // pivô pelo IP atacante
// Motor: o gatilho procura logins que chegaram depois do checkpoint; a contagem olha a janela antes de cada um
db.eventos.createIndex({ "ocsf.class_uid": 1, "ocsf.status_id": 1, recebido_em: 1 });
db.eventos.createIndex({ organizacao_id: 1, "ocsf.src_endpoint.ip": 1, ativo_id: 1, "ocsf.class_uid": 1,
                         "ocsf.status_id": 1, ocorrido_em: 1 });
db.eventos.createIndex({ recebido_em: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 180 }); // TTL: 180 dias, para todos

// evidencias: cópia do evento que virou prova, feita pelo motor antes do incidente nascer no MySQL.
// Só acréscimo e sem TTL: a retenção é estrutural, não depende de um campo que alguém possa mudar.
db.createCollection("evidencias", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["evento_id", "primeiro_alerta_id", "evento", "hash_evento", "copiada_em"],
    properties: {
      evento_id:          { bsonType: "objectId" },
      primeiro_alerta_id: { bsonType: "objectId" },
      evento:             { bsonType: "object", required: ["organizacao_id", "bruto", "hash_evento"] },
      hash_evento:        { bsonType: "string", pattern: "^[0-9a-f]{64}$" },
      copiada_em:         { bsonType: "date" }
    }
  } }
});
db.evidencias.createIndex({ evento_id: 1 }, { unique: true });                         // uma cópia por evento

// alertas: saída do motor, antes de virar incidente
db.createCollection("alertas");
db.alertas.createIndex({ organizacao_id: 1, status: 1, criado_em: -1 });               // fila de triagem
db.alertas.createIndex({ status: 1, criado_em: 1 });                                   // reconciliação
db.alertas.createIndex({ chave_dedup: 1 }, { unique: true });                         // dois motores, um alerta só

// limites: contadores de tentativas (login, segundo fator, coletor), vistos por todas as réplicas da API.
// Cada um vence sozinho: o TTL apaga quando expira_em passa.
db.createCollection("limites");
db.limites.createIndex({ expira_em: 1 }, { expireAfterSeconds: 0 });

// motor_estado: batimento do motor (hora do último ciclo completo, mostrada em /api/saude)
db.createCollection("motor_estado");

// indicadores_ameaca: inteligência de ameaças (IoC)
db.indicadores_ameaca.createIndex({ tipo: 1, valor: 1 }, { unique: true });             // um documento por IoC
db.indicadores_ameaca.createIndex({ expira_em: 1 }, { expireAfterSeconds: 0 });         // expira na data do campo

// varreduras e telemetria (ainda não usadas pela API do MVP)
db.varreduras.createIndex({ "hosts.ativo_id": 1, concluida_em: -1 });
db.createCollection("telemetria_rede", {
  timeseries: { timeField: "ts", metaField: "meta", granularity: "minutes" },
  expireAfterSeconds: 60 * 60 * 24 * 30
});

// IoC de demonstração: o IP do cenário de Vale Verde (RFC 5737, faixa de documentação)
const umAno = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000);
db.indicadores_ameaca.insertOne({
  tipo: "ipv4", valor: "203.0.113.45",
  tags: ["rdp-bruteforce", "botnet"],
  fontes: [{ nome: "AbuseIPDB", confianca: 90, visto_em: new Date() }],
  primeiro_visto: new Date(),
  expira_em: umAno
});

print("iosephus: MongoDB inicializado");
