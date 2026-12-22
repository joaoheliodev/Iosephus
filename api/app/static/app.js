"use strict";
// Dashboard do Iosephus. Todo dado vindo da API entra na página por textContent (nunca innerHTML).

const $ = (id) => document.getElementById(id);
let token = null;
let eu = null;
let selecionado = null;
let desafio = null;   // entre a senha e o código do autenticador

try { token = sessionStorage.getItem("iosephus_token"); } catch (_) { /* navegação privada */ }

function el(tag, attrs = {}, ...filhos) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const f of filhos.flat()) {
    if (f === null || f === undefined) continue;
    n.append(f instanceof Node ? f : document.createTextNode(String(f)));
  }
  return n;
}

async function api(caminho, opcoes = {}) {
  const r = await fetch(caminho, {
    ...opcoes,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  if (r.status === 401 && !caminho.startsWith("/api/auth/login") && caminho !== "/api/auth/mfa") {
    sair(); throw new Error("Sessão expirada");
  }
  const corpo = await r.json().catch(() => ({}));
  if (!r.ok) {
    const d = corpo.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).join("; ") : `Erro ${r.status}`);
  }
  return corpo;
}

const fmt = (iso) => iso ? new Date(iso).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "medium" }) : "–";

function sla(min, status) {
  if (status === "ENCERRADO") return el("span", { class: "sla-ok" }, "—");
  if (min < 0) return el("span", { class: "sla-estourado" }, `estourado há ${tempo(-min)}`);
  return el("span", { class: min < 30 ? "sla-perto" : "sla-ok" }, tempo(min));
}
function tempo(min) {
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60);
  return h < 48 ? `${h} h ${min % 60} min` : `${Math.floor(h / 24)} d`;
}

// ---------------------------------------------------------------- sessão
function guardar(r) {
  token = r.token;
  try { sessionStorage.setItem("iosephus_token", token); } catch (_) {}
}

async function entrar(ev) {
  ev.preventDefault();
  $("erro-login").textContent = "";
  try {
    const r = await api("/api/auth/login", {
      method: "POST", body: JSON.stringify({ email: $("email").value, senha: $("senha").value }),
    });
    $("senha").value = "";
    if (r.mfa_pendente) {   // senha certa: falta o código do autenticador
      desafio = r.desafio;
      $("form-login").hidden = true; $("form-mfa").hidden = false; $("codigo").focus();
      return;
    }
    guardar(r);
    await iniciar();
  } catch (e) { $("erro-login").textContent = e.message; }
}

async function confirmarCodigo(ev) {
  ev.preventDefault();
  $("erro-mfa").textContent = "";
  try {
    const r = await api("/api/auth/mfa", {
      method: "POST", body: JSON.stringify({ desafio, codigo: $("codigo").value }),
    });
    desafio = null;
    $("codigo").value = ""; $("form-mfa").hidden = true; $("form-login").hidden = false;
    guardar(r);
    await iniciar();
  } catch (e) { $("erro-mfa").textContent = e.message; $("codigo").value = ""; }
}

function sair() {
  // Encerra a sessão no servidor também (o token deixa de valer em qualquer aba). fetch direto: se o
  // token já expirou, a resposta 401 não pode chamar sair() de novo.
  if (token) {
    fetch("/api/auth/sair", { method: "POST", headers: { Authorization: `Bearer ${token}` } }).catch(() => {});
  }
  token = null; eu = null; selecionado = null; desafio = null;
  try { sessionStorage.removeItem("iosephus_token"); } catch (_) {}
  $("form-mfa").hidden = true; $("form-login").hidden = false;
  $("tela-painel").hidden = true; $("sessao").hidden = true; $("tela-login").hidden = false;
}

async function renovar() {   // o token vale 30 min; enquanto o painel está aberto, a sessão continua
  if (!token) return;
  try { guardar(await api("/api/auth/renovar", { method: "POST" })); } catch (_) { /* api() já saiu */ }
}

async function iniciar() {
  if (!token) { sair(); return; }
  eu = await api("/api/auth/eu");
  $("quem").textContent = `${eu.nome} · ${eu.perfil}`;
  $("tela-login").hidden = true; $("sessao").hidden = false; $("tela-painel").hidden = false;
  await mostrarSecao();
}

// ---------------------------------------------------------------- abas (o endereço guarda qual: /#projetos)
const secao = () => (location.hash === "#projetos" ? "projetos" : "incidentes");

async function mostrarSecao() {
  for (const nome of ["incidentes", "projetos"]) {
    $(`secao-${nome}`).hidden = nome !== secao();
    if (nome === secao()) $(`aba-${nome}`).setAttribute("aria-current", "page");
    else $(`aba-${nome}`).removeAttribute("aria-current");
  }
  await atualizar();
}

async function atualizar() {   // só a aba que está na tela
  if (!token) return;
  await (secao() === "projetos" ? atualizarProjetos() : atualizarIncidentes());
}

// ---------------------------------------------------------------- fila
async function atualizarIncidentes() {
  const abertos = !$("mostrar-encerrados").checked;
  const [resumo, fila] = await Promise.all([
    api("/api/incidentes/resumo"), api(`/api/incidentes?abertos=${abertos}`),
  ]);
  $("k-abertos").textContent = resumo.abertos;
  $("k-criticos").textContent = resumo.criticos;
  $("k-fila").textContent = resumo.na_fila;
  $("k-sla").textContent = resumo.sla_estourado;

  const corpo = $("linhas");
  corpo.replaceChildren(...fila.map((i) => el("tr",
    { class: i.id === selecionado ? "selecionado" : "", onclick: () => abrir(i.id) },
    el("td", { class: "mono" }, i.id),
    el("td", {}, i.cliente),
    el("td", {}, i.titulo),
    el("td", {}, el("span", { class: `sev ${i.severidade}` }, i.severidade)),
    el("td", { class: "status" }, i.status),
    el("td", {}, sla(i.min_restantes, i.status)),
  )));
  $("vazio").hidden = fila.length > 0;
  if (selecionado) await abrir(selecionado, false);
}

// ---------------------------------------------------------------- detalhe
async function abrir(id, marcar = true) {
  selecionado = id;
  if (marcar) for (const tr of $("linhas").children) tr.classList.toggle("selecionado", tr.firstChild.textContent === String(id));
  const d = await api(`/api/incidentes/${id}`);
  const i = d.incidente;
  const painel = $("detalhe");
  const blocos = [
    el("h2", {}, `Incidente ${i.id}`),
    el("p", {}, el("span", { class: `sev ${i.severidade}` }, i.severidade), " ", i.titulo),
    el("dl", {},
      el("dt", {}, "Cliente"), el("dd", {}, i.cliente),
      el("dt", {}, "Status"), el("dd", { class: "status" }, i.status),
      el("dt", {}, "Analista"), el("dd", {}, i.analista || "na fila"),
      el("dt", {}, "Aberto em"), el("dd", {}, fmt(i.aberto_em)),
      el("dt", {}, "Prazo de resposta"), el("dd", {}, fmt(i.prazo_resposta)),
      el("dt", {}, "Prazo de resolução"), el("dd", {}, fmt(i.prazo_resolucao)),
      el("dt", {}, "Alerta (MongoDB)"), el("dd", { class: "mono" }, i.alerta_origem_id || "manual"),
    ),
  ];

  if (d.alerta && d.alerta.enriquecimento) {
    blocos.push(el("div", { class: "aviso-ioc" },
      `IP ${d.alerta.enriquecimento.ip || d.alerta.resumo.ip_origem} consta em inteligência de ameaças (${(d.alerta.enriquecimento.tags || []).join(", ")}; confiança ${d.alerta.enriquecimento.confianca ?? "?"}).`));
  }
  blocos.push(acoes(i, d.proximos_status));

  blocos.push(el("h3", {}, "Ativos"));
  blocos.push(d.ativos.length ? el("ul", {}, d.ativos.map((a) =>
    el("li", {}, `${a.hostname} (${a.ip || "sem IP"}) · ${a.papel} · criticidade ${a.criticidade}`))) : el("p", { class: "vazio" }, "Nenhum ativo do inventário."));

  if (d.vulnerabilidades.length) {
    blocos.push(el("h3", {}, "Vulnerabilidades abertas nesses ativos"));
    blocos.push(el("ul", {}, d.vulnerabilidades.map((v) =>
      el("li", {}, `${v.hostname}: ${v.cve_id || "sem CVE"} · CVSS ${v.cvss} (${v.severidade}) · corrigir até ${v.prazo_correcao}`))));
  }

  const integras = d.evidencias.filter((e) => e.integridade === "INTEGRA").length;
  blocos.push(el("h3", {}, `Evidências · ${integras}/${d.evidencias.length} íntegras`));
  blocos.push(el("div", { class: "evidencias" }, el("table", {},
    el("thead", {}, el("tr", {}, el("th", {}, "Quando"), el("th", {}, "Evento"), el("th", {}, "Origem"), el("th", {}, "Hash"))),
    el("tbody", {}, d.evidencias.map((e) => el("tr", {},
      el("td", { class: "mono" }, fmt(e.ocorrido_em)),
      el("td", {}, e.evento ?? e.fonte?.tipo ?? "–", e.usuario_alvo ? ` · ${e.usuario_alvo}` : ""),
      el("td", { class: "mono" }, e.ip_origem || "–"),
      el("td", {},
        el("span", { class: `integridade ${e.integridade}` }, e.integridade),
        el("details", {}, el("summary", { class: "mono" }, `${e.hash_sha256.slice(0, 12)}…`),
          el("pre", {}, `sha256 ${e.hash_sha256}\n\n${e.bruto || "(documento ausente no MongoDB)"}`)),
      ),
    ))),
  )));

  blocos.push(el("h3", {}, "Histórico (auditoria) ",
    el("span", { class: `integridade ${d.historico_integro ? "INTEGRA" : "ADULTERADA"}` },
      d.historico_integro ? "CADEIA ÍNTEGRA" : "CADEIA QUEBRADA")));
  blocos.push(el("ul", { class: "historico" }, d.historico.map((h) => el("li", {},
    el("span", { class: "quando" }, fmt(h.registrado_em)), " ",
    `${h.status_anterior ? h.status_anterior + " → " : ""}${h.status_novo} · ${h.usuario}`,
    h.comentario ? el("div", {}, h.comentario) : null))));

  painel.replaceChildren(...blocos);
}

function acoes(i, proximos) {
  const caixa = el("div", { class: "acoes" });
  if (!eu.permissoes.includes("incidente.alterar_status")) return caixa;
  if (i.status === "ABERTO" && !i.analista_id) {
    caixa.append(el("button", { class: "botao", onclick: () => executar(`/api/incidentes/${i.id}/assumir`, {}) }, "Assumir"));
  }
  const dono = i.analista_id === eu.id || eu.permissoes.includes("usuario.gerenciar");
  if (dono && proximos.length && i.status !== "ABERTO") {
    const sel = el("select", {}, proximos.map((s) => el("option", { value: s }, s)));
    const txt = el("input", { placeholder: "Comentário (obrigatório)", maxlength: "2000" });
    caixa.append(sel, txt, el("button", { class: "botao", onclick: () =>
      executar(`/api/incidentes/${i.id}/status`, { status_novo: sel.value, comentario: txt.value }) }, "Avançar"));
  }
  return caixa;
}

async function executar(caminho, corpo) {
  try {
    await api(caminho, { method: "POST", body: JSON.stringify(corpo) });
    await atualizar();
  } catch (e) { alert(e.message); }
}

// ---------------------------------------------------------------- projetos
function ha(iso) {
  const min = Math.floor((Date.now() - new Date(iso)) / 60000), h = Math.floor(min / 60), d = Math.floor(h / 24);
  if (d >= 1) return d === 1 ? "há 1 dia" : `há ${d} dias`;
  if (h >= 1) return `há ${h} h`;
  return min < 1 ? "há menos de 1 min" : `há ${min} min`;
}
const quando = (iso) => el("time", { datetime: iso, title: fmt(iso) }, ha(iso));

const SITUACAO = {
  ATIVO: ["Conectado", ""],
  SEM_SINAL: ["Sem sinal", "Até o coletor voltar, um ataque não aparece na fila."],
  NUNCA_USADO: ["Nunca enviou", "A chave do coletor existe, mas nada chegou com ela ainda."],
  VENCIDO: ["Chave vencida", "Crie outra com coletor-criar e troque no coletor."],
  REVOGADO: ["Desligado", "A chave do coletor foi revogada."],
};
const TIPO_DE_FONTE = {
  autenticacao: "Logins", banco_dados: "Banco de dados", firewall: "Firewall", ids: "Detecção de intrusão",
  edr: "Antivírus (EDR)", dns: "DNS",
};

async function atualizarProjetos() {
  const erro = $("erro-projetos");
  try {
    const projetos = await api("/api/projetos");
    $("projetos").replaceChildren(...projetos.map(projeto));
    $("sem-projetos").hidden = projetos.length > 0;
    erro.hidden = true;
  } catch (e) {
    erro.textContent = `Não deu para carregar os projetos: ${e.message}`;
    erro.hidden = false;
  }
}

function projeto(p) {
  const [rotulo, explicacao] = SITUACAO[p.situacao];
  const n = p.incidentes_abertos;
  return el("article", { class: "cartao" },
    el("div", { class: "cabecalho" },
      el("h2", {}, p.nome), el("span", { class: `situacao ${p.situacao}` }, rotulo)),
    el("p", {},
      p.ultimo_contato ? ["Último contato ", quando(p.ultimo_contato), ". "] : null, explicacao, explicacao ? " " : null,
      n ? el("a", { href: "#incidentes" }, n === 1 ? "Ver 1 incidente aberto" : `Ver ${n} incidentes abertos`)
        : "Nenhum incidente aberto."),
    !p.fontes.length ? el("p", { class: "vazio" }, "Nenhum evento em 7 dias.") : el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "O que envia"), el("th", {}, "De onde"),
        el("th", {}, "Último evento"), el("th", { class: "numero" }, "Eventos em 24 h"))),
      el("tbody", {}, p.fontes.map((f) => el("tr", {},
        el("td", {}, f.tipo ? TIPO_DE_FONTE[f.tipo] : "–", f.produto ? el("div", { class: "produto" }, f.produto) : null),
        f.ativo ? el("td", { class: "mono" }, f.ativo) : el("td", {}, "fora do inventário"),
        el("td", {}, f.ultimo_evento ? quando(f.ultimo_evento) : "nenhum em 7 dias"),
        el("td", { class: "numero" }, f.eventos_24h.toLocaleString("pt-BR")))))),
    el("p", { class: "coletores" }, p.coletores.map((c) => el("span", {},
      "Coletor ", el("span", { class: "mono" }, c.nome),
      c.situacao === p.situacao ? "" : ` (${SITUACAO[c.situacao][0].toLowerCase()})`,
      c.expira_em ? `, chave até ${new Date(c.expira_em).toLocaleDateString("pt-BR")}` : ", chave sem validade"))));
}

// ---------------------------------------------------------------- início
$("form-login").addEventListener("submit", entrar);
$("form-mfa").addEventListener("submit", confirmarCodigo);
$("sair").addEventListener("click", sair);
$("mostrar-encerrados").addEventListener("change", atualizar);
window.addEventListener("hashchange", () => mostrarSecao().catch(() => {}));
setInterval(() => atualizar().catch(() => {}), 30000);
setInterval(renovar, 10 * 60 * 1000);
iniciar().catch(() => sair());
