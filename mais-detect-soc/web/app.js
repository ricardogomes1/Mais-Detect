"use strict";
// Tudo o que vem das máquinas entra na tela como texto (textContent), nunca como HTML: nome de usuário e programa podem vir de um atacante.
const app = document.getElementById("app");
let eu = null, relogio = 0, vez = 0;

function el(t, a, ...f) {
  const x = document.createElement(t);
  for (const k in a || {}) {
    const v = a[k];
    if (v == null || v === false) continue;
    if (k === "class") x.className = v;
    else if (k.startsWith("on")) x.addEventListener(k.slice(2), v);
    else if (k === "largura") x.style.width = v;
    else x.setAttribute(k, v === true ? "" : v);
  }
  x.append(...f.flat(9).filter(y => y != null && y !== false).map(y => y instanceof Node ? y : String(y)));
  return x;
}
function svg(t, a, ...f) { const x = document.createElementNS("http://www.w3.org/2000/svg", t); for (const k in a) x.setAttribute(k, a[k]); x.append(...f); return x; }
const ic = (n, t = 19) => svg("svg", { class: "ic", width: t, height: t, viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: ICONES[n] }));

async function api(rota, metodo = "GET", corpo) {
  const o = { method: metodo, headers: { "X-Soc": "1" } };
  if (corpo !== undefined) { o.body = JSON.stringify(corpo); o.headers["Content-Type"] = "application/json"; }
  let r;
  try { r = await fetch("/api/" + rota, o); } catch { throw new Error("O SOC não respondeu. Confira se o serviço está ligado."); }
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && eu) { eu = null; telaEntrar(); throw new Error("Entre de novo."); }
  if (!r.ok) throw new Error(j.Erro || "Erro " + r.status);
  return j;
}

// ---- textos
const dois = n => String(n).padStart(2, "0");
const hora = ms => { const d = new Date(ms); return dois(d.getHours()) + ":" + dois(d.getMinutes()); };
const dia = ms => { const d = new Date(ms); return dois(d.getDate()) + "/" + dois(d.getMonth() + 1); };
const curto = ms => new Date(ms).toDateString() === new Date().toDateString() ? hora(ms) : dia(ms);
const cheio = ms => ms ? dia(ms) + " " + hora(ms) : "nunca";
function ha(ms) {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 90) return "agora"; if (s < 5400) return "há " + Math.round(s / 60) + " min";
  if (s < 129600) return "há " + Math.round(s / 3600) + " h"; return "há " + Math.round(s / 86400) + " dias";
}
const num = n => Number(n).toLocaleString("pt-BR");
const pct = v => v == null ? "–" : Math.round(v) + "%";
const plural = (n, um, varios) => num(n) + " " + (n === 1 ? um : varios);
const GRAV = { 3: ["cr", "Crítico", "aviso"], 2: ["al", "Alerta", "aviso"], 1: ["in", "Informação", "info"] };
const selo = (c, t) => el("span", { class: "s " + c }, t);
const TIPOS = { ForcaBruta: "Força bruta", Mineracao: "Mineração", Autoprotecao: "Autoproteção", ListaAmeaca: "Listas", PortaExposta: "Porta aberta", Sinal: "Sinal da máquina" };
const tipo = e => e.Regra ? (REGRAS[e.Regra] || "Regra") + " (regra " + e.Regra + ")" : TIPOS[e.Tipo] || e.Tipo;
const agiu = e => /^(Bloqueou|Removeu|Fechou|Retirou|Pausou|Isolou|Encerrou)/.test(e.Acao);

// ---- peças
const painel = (titulo, extra, ...corpo) => el("section", { class: "pn" }, el("div", { class: "cb" }, el("b", {}, titulo), extra && el("span", { class: "fim" }, extra)), el("div", { class: "cx" }, corpo));
function tabela(cab, linhas) {
  return el("table", {}, el("thead", {}, el("tr", {}, cab.map(c => el("th", {}, c)))), el("tbody", {}, linhas.map(l => {
    const tr = el("tr", { class: l.ir ? "cl" : null, tabindex: l.ir ? "0" : null }, l.c.map(c => el("td", {}, c)));
    if (l.ir) { tr.addEventListener("click", ev => { if (!ev.target.closest("button")) location.hash = l.ir; }); tr.addEventListener("keydown", ev => { if (ev.key === "Enter" && ev.target === tr) location.hash = l.ir; }); }
    return tr;
  })));
}
function linhaEvento(e, comMaquina = true) {
  const g = GRAV[e.Gravidade] || GRAV[1], a = agiu(e);
  return el("div", { class: "e" }, el("time", { title: cheio(e.Quando) }, curto(e.Quando)), el("span", { class: "o " + (a ? "ok" : g[0]) }, ic(a ? "bloqueio" : g[2], 17)),
    el("div", {}, el("b", {}, tipo(e)), " ", e.Acao && el("span", { class: "mu" }, e.Acao), el("div", { class: "mu corte", title: e.Mensagem }, e.Mensagem),
      comMaquina && el("a", { class: "mu", href: "#maquina/" + e.MaquinaId }, (e.Maquina || "máquina excluída") + (e.Cliente ? ", " + e.Cliente : ""))));
}
const vazio = (t, b) => el("div", { class: "vazio" }, t, b && el("div", {}, b));

function janela(titulo, corpo, botoes) {
  const er = el("div", { class: "er", role: "alert" });
  const d = el("dialog", {}, el("h2", {}, titulo), corpo, er, el("div", { class: "bts" }, botoes.map(b => {
    const x = el("button", { class: "bt " + (b.c || ""), type: "button" }, b.i && ic(b.i, 17), b.t);
    x.addEventListener("click", async () => {
      if (!b.f) return d.close();
      x.disabled = true; er.textContent = "";
      try { if (await b.f() !== false) d.close(); } catch (e) { er.textContent = e.message; }
      x.disabled = false;
    });
    return x;
  })));
  d.addEventListener("close", () => { d.remove(); daqui(0.15); });
  d.addEventListener("keydown", e => { if (e.key === "Enter" && e.target.tagName === "INPUT") { e.preventDefault(); d.querySelector(".bts .p, .bts .r")?.click(); } });
  document.body.append(d); d.showModal();
  return d;
}
const campo = (rot, a) => { const i = el("input", { class: "cp", ...a }); return [i, el("label", {}, rot, i)]; };

// ---- entrar
const marca = () => el("div", { class: "marca" }, el("img", { src: "logo.png", alt: "" }), el("span", {}, "Mais Detect", el("small", {}, "SOC")));
function telaEntrar() {
  clearInterval(relogio); vez++;
  const [u, lu] = campo("Usuário", { autocomplete: "username", autofocus: true });
  const [s, ls] = campo("Senha", { type: "password", autocomplete: "current-password" });
  const [c, lc] = campo("Código do celular", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "7" });
  const er = el("div", { class: "er", role: "alert" }), b = el("button", { class: "bt p" }, "Entrar");
  app.replaceChildren(el("div", { class: "porta" }, el("form", { onsubmit: async ev => {
    ev.preventDefault(); b.disabled = true; er.textContent = "";
    try { eu = await api("entrar", "POST", { Usuario: u.value.trim(), Senha: s.value, Codigo: c.value }); rota(); }
    catch (e) { er.textContent = e.message; c.value = ""; b.disabled = false; }
  } }, marca(), lu, ls, lc, er, b)));
}
async function telaConvite(cod) {
  let v;
  try { v = await api("convite/ver", "POST", { Convite: cod }); }
  catch (e) { app.replaceChildren(el("div", { class: "porta" }, el("form", {}, marca(), el("p", {}, e.message), el("a", { class: "bt", href: "#geral" }, "Ir para a entrada")))); return; }
  const [s, ls] = campo("Crie uma senha (12 caracteres ou mais)", { type: "password", autocomplete: "new-password" });
  const [s2, ls2] = campo("Repita a senha", { type: "password", autocomplete: "new-password" });
  const [c, lc] = campo("Código que apareceu no celular", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "7" });
  const er = el("div", { class: "er", role: "alert" }), b = el("button", { class: "bt p" }, "Criar acesso e entrar");
  app.replaceChildren(el("div", { class: "porta" }, el("form", { onsubmit: async ev => {
    ev.preventDefault(); er.textContent = "";
    if (s.value !== s2.value) { er.textContent = "As senhas estão diferentes."; return; }
    b.disabled = true;
    try { eu = await api("convite/usar", "POST", { Convite: cod, Senha: s.value, Codigo: c.value }); history.replaceState(null, "", "#geral"); rota(); }
    catch (e) { er.textContent = e.message; c.value = ""; b.disabled = false; }
  } }, marca(), el("p", {}, "Olá, ", el("b", {}, v.Usuario), ". Leia o código com um aplicativo autenticador, como o Google ou o Microsoft Authenticator."),
    v.Qr && el("img", { class: "qr", src: v.Qr, alt: "Código para o aplicativo autenticador" }), el("p", { class: "mu" }, "No aplicativo, use a entrada " + v.Conta + "."), el("p", { class: "mu" }, "Sem câmera? Digite esta chave no aplicativo:"), el("div", { class: "cod" }, v.Segredo), ls, ls2, lc, er, b)));
}

// ---- casca
const MENU = [["Monitoramento"], ["geral", "achados", "Visão geral"], ["incidentes", "aviso", "Incidentes"], ["eventos", "eventos", "Eventos ao vivo"], ["Ambiente"], ["clientes", "gente", "Clientes"], ["maquinas", "pc", "Máquinas"], ["ips", "bloqueio", "IPs bloqueados"], ["Operação"], ["acoes", "correcoes", "Ações remotas"], ["regras", "regras", "Regras"], ["logs", "logs", "Buscar nos logs"], ["relatorios", "softwares", "Relatórios"], ["equipe", "chave", "Equipe e acesso", 1], ["sistema", "sistema", "Sistema", 1]];
let folha, miolo, trilha, vivo, sino;
function casca() {
  miolo = el("div"); trilha = el("span"); vivo = el("span", { class: "pil" });
  const tema = el("button", { class: "bt", title: "Trocar entre claro e escuro", "aria-label": "Trocar entre claro e escuro", onclick: () => { const n = document.documentElement.dataset.tema === "escuro" ? "claro" : "escuro"; localStorage.setItem("tema", n); aplicaTema(); } }, ic("lua", 17));
  sino = el("button", { class: "bt sino", "aria-label": "Incidentes sem dono", onclick: () => { filtroInc = "sem"; if (location.hash === "#incidentes") refaz(false); else location.hash = "#incidentes"; } }, ic("sino", 17), el("u"));
  folha = el("main", { class: "folha" }, el("div", { class: "topo" }, trilha, el("span", { class: "fim" }, vivo, sino, tema)), miolo);
  app.replaceChildren(el("div", { class: "casca" }, el("aside", { class: "lado" }, marca(),
    el("nav", { class: "navs" }, MENU.filter(m => eu.Admin || !(m.length === 2 || m[3])).map(m => m.length < 3 ? el("div", { class: "grupo" }, m[0]) : el("a", { class: "nav", href: "#" + m[0], "data-r": m[0] }, ic(m[1]), m[2], el("u", { hidden: true })))),
    el("div", { class: "eu" }, ic("gente"), el("span", {}, el("b", {}, eu.Nome), el("small", {}, eu.Admin ? "Administrador" : "Analista")),
      el("button", { title: "Sair", "aria-label": "Sair", onclick: async () => { try { await api("sair", "POST", {}); } catch { } eu = null; telaEntrar(); } }, ic("sair", 18)))), folha));
}
function caminho(...p) { trilha.replaceChildren(...p.flatMap((x, i) => [i ? " › " : "", i === p.length - 1 ? el("b", {}, x[0]) : el("a", { href: x[1] }, x[0])])); }
function aoVivo(v, t) { vivo.replaceChildren(el("i", { class: "pt" + (v < t ? " off" : "") }), "Ao vivo, " + num(v) + " de " + plural(t, "máquina", "máquinas")); }
function aplicaTema() { document.documentElement.dataset.tema = localStorage.getItem("tema") || (matchMedia("(prefers-color-scheme: dark)").matches ? "escuro" : "claro"); }

const TELAS = { geral: [telaGeral, 10], eventos: [telaEventos, 10], clientes: [telaClientes, 30], cliente: [telaMaquinas, 20], maquinas: [telaMaquinas, 20], maquina: [telaMaquina, 15], equipe: [telaEquipe, 0], sistema: [telaSistema, 10], acoes: [telaAcoes, 10], incidentes: [telaIncidentes, 10], incidente: [telaIncidente, 10], ips: [telaIps, 30], regras: [telaRegras, 30], logs: [telaLogs, 0], relatorios: [telaRelatorios, 0] };
// Contadores do menu e sino. Incidente novo com a tela aberta aparece como aviso no canto.
let novoInc = null;
async function avisaNovo(id) {
  const r = await api("incidentes/" + id).catch(() => null); if (!r) return;
  document.querySelector(".novo")?.remove();
  const x = el("a", { class: "novo", href: "#incidente/" + id, role: "status", onclick: () => x.remove() }, ic("sino", 18), el("span", {}, el("b", {}, "Incidente novo: " + tituloInc(r.Incidente)), el("div", { class: "mu" }, r.Incidente.NomeCliente + ", " + r.Incidente.NomeMaquina)), seloInc(r.Incidente));
  document.body.append(x); setTimeout(() => x.remove(), 15000);
}
async function atualizaAvisos() {
  if (!eu) return;
  const a = await api("avisos").catch(() => null); if (!a) return;
  aoVivo(a.AoVivo, a.Maquinas);
  const n = { acoes: a.Ordens, incidentes: a.Incidentes };
  if (sino) { sino.classList.toggle("tem", a.SemDono > 0); sino.lastChild.textContent = a.SemDono || ""; sino.title = a.SemDono ? plural(a.SemDono, "incidente sem dono", "incidentes sem dono") : "Nenhum incidente sem dono"; }
  document.title = (a.SemDono ? "(" + a.SemDono + ") " : "") + "Mais Detect SOC";
  if (a.Novo > (novoInc ?? a.Novo)) avisaNovo(a.Novo);
  novoInc = Math.max(novoInc || 0, a.Novo);
  for (const k in n) { const u = document.querySelector('.nav[data-r="' + k + '"] u'); if (u) { u.hidden = !n[k]; u.textContent = n[k]; } }
}
setInterval(() => { if (!document.hidden && document.querySelector(".casca")) atualizaAvisos(); }, 15000);
async function rota() {
  const h = location.hash.slice(1);
  if (h.startsWith("convite=")) return telaConvite(h.slice(8));
  if (!eu) { try { eu = await api("eu"); } catch { return telaEntrar(); } }
  if (!document.querySelector(".casca")) { casca(); atualizaAvisos(); }
  const [r, id] = (h || "geral").split("/"), t = TELAS[r] || TELAS.geral, minha = ++vez;
  document.querySelectorAll(".nav").forEach(n => n.classList.toggle("on", n.dataset.r === ({ maquina: "maquinas", cliente: "clientes", incidente: "incidentes" }[r] || (TELAS[r] ? r : "geral"))));
  clearInterval(relogio); clearTimeout(logoMais); refaz = null; miolo.replaceChildren(el("p", { class: "vazio" }, "Carregando...")); scrollTo(0, 0);
  let ocupado = false;
  const roda = async primeira => {
    if (ocupado || (!primeira && (document.hidden || document.querySelector("dialog")) || (!primeira && miolo.contains(document.activeElement) && document.activeElement.matches(".pn .cp")))) return;
    ocupado = true;
    try { await t[0](id, primeira, () => minha === vez); } catch (e) { if (minha === vez && eu && primeira) miolo.replaceChildren(vazio(e.message, el("button", { class: "bt", onclick: rota }, "Tentar de novo"))); }
    ocupado = false;
  };
  refaz = t[1] ? roda : null;   // telas que não se atualizam sozinhas guardam o que a pessoa montou
  await roda(true);
  if (t[1] && minha === vez) relogio = setInterval(roda, t[1] * 1000, false);
}

// ---- visão geral
async function telaGeral(_, primeira, vale) {
  const [g, ped] = await Promise.all([api("geral"), pedidos()]); if (!vale()) return;
  caminho(["Visão geral"]); aoVivo(g.AoVivo, g.Maquinas);
  const sem = g.Maquinas - g.AoVivo;
  const kp = (r, v, s) => el("div", {}, el("span", { class: "mu" }, r), el("strong", {}, num(v)), s);
  miolo.replaceChildren(painelPedidos(ped) || "",
    painel("Todos os clientes agora", el("span", { class: "mu" }, "Últimas 24 horas"), el("div", { class: "k" },
      kp("Incidentes abertos", g.Abertos, g.CasosCriticos ? selo("cr", plural(g.CasosCriticos, "crítico", "críticos")) : g.Abertos ? el("span", { class: "mu" }, "nenhum crítico") : selo("ok", "Tudo calmo")),
      kp("Bloqueados sozinho", g.Bloqueios24h, el("span", { class: "mu" }, "sem ação da equipe")),
      kp("Máquinas isoladas", g.Isoladas.length, g.Isoladas.length ? el("a", { class: "mu", href: "#maquina/" + g.Isoladas[0].Id }, g.Isoladas[0].Nome + ", " + g.Isoladas[0].Cliente + (g.Isoladas.length > 1 ? " e mais " + num(g.Isoladas.length - 1) : "")) : el("span", { class: "mu" }, "todas na rede")), kp("Sem enviar dados", sem, sem ? el("span", { class: "mu" }, g.MudoHa ? "a última " + ha(g.MudoHa) : "ainda não falaram") : el("span", { class: "mu" }, "todas falando")))),
    el("div", { class: "c2" }, el("div", {},
      painel("Incidentes para atender", el("a", { class: "lk", href: "#incidentes" }, g.Abertos > g.Incidentes.length ? "Ver os " + num(g.Abertos) : "Ver todos"), g.Incidentes.length ? tabIncidentes(g.Incidentes) : vazio("Nenhum incidente aberto.")),
      painel("Clientes", el("a", { class: "lk", href: "#clientes" }, "Ver todos"), tabClientes(g.Clientes.slice(0, 8)))),
      painel("Acontecendo agora", el("a", { class: "lk", href: "#eventos" }, "Ver todos"), g.Ultimos.length ? g.Ultimos.map(e => linhaEvento(e)) : vazio("Os eventos aparecem aqui assim que a primeira máquina for ligada."))));
}
function tabClientes(l, acoes) {
  if (!l.length) return vazio("Nenhum cliente ainda.", eu.Admin && el("button", { class: "bt p", onclick: novoCliente }, "Cadastrar o primeiro cliente"));
  return tabela(["Cliente", "Máquinas", "Bloqueios 24 h", "Situação", ...(acoes ? [""] : [])], l.map(c => {
    const s = c.PiorCaso === 3 ? selo("cr", "Em incidente") : c.PiorCaso === 2 ? selo("al", "Atenção") : c.SemSinal ? selo("in", num(c.SemSinal) + " sem resposta") : c.Maquinas ? selo("ok", "Em ordem") : selo("in", "Sem máquinas");
    return { ir: "#cliente/" + c.Id, c: [el("b", {}, c.Nome), num(c.Maquinas), num(c.Bloqueios24h), s, ...(acoes ? [acoes(c)] : [])] };
  }));
}

// ---- clientes
async function telaClientes(_, primeira, vale) {
  const l = await api("clientes"); if (!vale()) return;
  caminho(["Clientes"]); const t = l.reduce((a, c) => a + c.Maquinas, 0); aoVivo(t - l.reduce((a, c) => a + c.SemSinal, 0), t);
  miolo.replaceChildren(painel("Clientes", eu.Admin && el("button", { class: "bt p", onclick: novoCliente }, "Novo cliente"), tabClientes(l, eu.Admin && (c => el("button", { class: "bt", onclick: () => ligar(c) }, "Ligar máquinas")))));
}
function novoCliente() {
  const [n, ln] = campo("Nome do cliente", { maxlength: "80" });
  janela("Novo cliente", ln, [{ t: "Cancelar" }, { t: "Cadastrar", c: "p", f: async () => { const r = await api("clientes", "POST", { Nome: n.value }); if (location.hash === "#cliente/" + r.Id) rota(); else location.hash = "#cliente/" + r.Id; } }]);
}
async function ligar(c) {
  let r;
  const s = await api("sistema").catch(() => ({}));
  if (!s.Endereco) { janela("Falta o endereço do SOC", el("p", {}, "Informe em Sistema o IP ou o nome deste servidor. É ele que você digita nas máquinas."), [{ t: "Cancelar" }, { t: "Ir para Sistema", c: "p", f: async () => { location.hash = "#sistema"; } }]); return; }
  const d = janela("Ligar máquinas de " + c.Nome, el("div", {}, el("p", {}, "No Mais Detect da máquina, abra Sistema, digite este endereço em Mais Detect SOC e clique em Ligar ao SOC:"), el("div", { class: "cod" }, ondeLigar(s)),
    el("p", {}, "A máquina entra sozinha no cliente com o nome dado na instalação dela."), el("p", {}, el("b", {}, "Muitas máquinas de uma vez? "), "Baixe o arquivo e rode em cada uma: ele já entra em " + c.Nome + ". Vale 7 dias.")), [{ t: "Fechar" }, { t: "Baixar Ligar-ao-SOC.cmd", c: "p", f: async () => {
      r = await api("clientes/" + c.Id + "/ligar", "POST", {});
      const u = URL.createObjectURL(new Blob([r.Arquivo], { type: "application/octet-stream" }));
      const a = el("a", { href: u, download: "Ligar-ao-SOC-" + c.Nome.normalize("NFD").replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "") + ".cmd" }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(u), 9999);
      d.addEventListener("close", () => janela("Arquivo baixado", el("div", {}, el("p", {}, "Copie para a máquina e abra com dois cliques. O Windows pede permissão de administrador."), el("p", {}, "A máquina aparece aqui em até 1 minuto. Ela envia para " + r.Url + ", e o arquivo vale até " + dia(r.Ate) + ".")), [{ t: "Entendi", c: "p" }]));
    } }]);
}

const ondeLigar = s => s.Endereco + (s.PortaMaquinas === 9443 ? "" : ":" + s.PortaMaquinas);

// ---- máquinas esperando a equipe aceitar (só quando essa opção está ligada em Sistema)
const pedidos = () => eu.Admin ? api("pedidos").catch(() => []) : [];
function painelPedidos(l) {
  return l.length > 0 && painel("Máquinas novas pedindo para entrar", el("button", { class: "bt p", onclick: () => aceitar(l) }, l.length > 1 ? "Aceitar as " + num(l.length) : "Aceitar"),
    tabela(["Máquina", "Cliente informado nela", "Código", "Pediu", ""], l.map(p => ({ c: [[el("b", {}, p.Nome), el("div", { class: "mu" }, p.Ip)], p.Sugestao || "–", el("b", { class: "nw" }, p.Codigo), el("span", { class: "nw" }, ha(p.Desde)), el("span", { class: "fim" }, el("button", { class: "bt", onclick: () => aceitar([p]) }, "Aceitar"), el("button", { class: "bt", onclick: () => recusar(p) }, "Recusar"))] }))));
}
async function escolheCliente(sugestao) {
  const cs = await api("clientes"), igual = cs.find(c => c.Nome.toLowerCase() === (sugestao || "").trim().toLowerCase());
  const [n, ln] = campo("Nome do cliente novo", { maxlength: "80" }), s = el("select", { class: "cp", "aria-label": "Cliente", onchange: () => { ln.hidden = s.value !== ""; } }, cs.map(c => el("option", { value: c.Id }, c.Nome)), el("option", { value: "" }, "Cliente novo..."));
  s.value = igual ? igual.Id : sugestao || !cs.length ? "" : cs[0].Id; n.value = igual ? "" : sugestao || ""; ln.hidden = s.value !== "";
  return [el("div", {}, el("label", {}, "Cliente", s), ln), async () => s.value ? Number(s.value) : (await api("clientes", "POST", { Nome: n.value })).Id];
}
async function aceitar(l) {
  const [corpo, qual] = await escolheCliente(l.every(p => p.Sugestao === l[0].Sugestao) ? l[0].Sugestao : "");
  const cx = l.map(p => { const c = el("input", { type: "checkbox" }); c.checked = true; return [p, c]; });
  janela(l.length > 1 ? "Aceitar máquinas" : "Aceitar " + l[0].Nome, el("div", {}, el("p", {}, "Confira se o código é o mesmo que aparece na aba Sistema da máquina."), cx.map(([p, c]) => el("label", { class: "lin" }, c, el("span", {}, el("b", {}, p.Nome), " " + p.Codigo + ", IP " + p.Ip))), corpo),
    [{ t: "Cancelar" }, { t: "Aceitar", c: "p", f: async () => { const ids = cx.filter(x => x[1].checked).map(x => x[0].Id); if (!ids.length) throw new Error("Marque pelo menos uma máquina."); await api("pedidos/aceitar", "POST", { Ids: ids, Cliente: await qual() }); rota(); } }]);
}
function recusar(p) {
  janela("Recusar " + p.Nome + "?", el("p", {}, "Ela não entra no SOC. Para pedir de novo, é preciso ligar outra vez na máquina."), [{ t: "Cancelar" }, { t: "Recusar", c: "r", f: async () => { await api("pedidos/recusar", "POST", { Ids: [p.Id] }); rota(); } }]);
}
async function mudarCliente(m) {
  const [corpo, qual] = await escolheCliente(m.NomeCliente);
  janela("Mudar " + m.Nome + " de cliente", el("div", {}, corpo, el("p", { class: "mu" }, "O histórico vai junto.")), [{ t: "Cancelar" }, { t: "Mudar", c: "p", f: async () => { await api("maquinas/" + m.Id + "/cliente", "POST", { Cliente: await qual() }); rota(); } }]);
}

// ---- máquinas
let filtroMaq = "";
async function telaMaquinas(id, primeira, vale) {
  const [l, cs, ped] = await Promise.all([api("maquinas" + (id ? "?cliente=" + encodeURIComponent(id) : "")), id ? api("clientes") : null, id ? [] : pedidos()]); if (!vale()) return;
  const c = cs && cs.find(x => x.Id == id);
  if (id && !c) throw new Error("Este cliente não existe mais.");
  if (id) caminho(["Clientes", "#clientes"], [c.Nome]); else caminho(["Máquinas"]);
  aoVivo(l.filter(m => m.AoVivo).length, l.length);
  const corpo = el("div", { class: "cx" });
  const pinta = () => {
    const f = filtroMaq.toLowerCase(), v = l.filter(m => !f || [m.Nome, m.NomeCliente, m.SO, m.Ip].some(x => (x || "").toLowerCase().includes(f)));
    corpo.replaceChildren(v.length ? tabela(["Máquina", ...(id ? [] : ["Cliente"]), "CPU", "Memória", "Pontuação", "Situação", "Último envio"], v.map(m => ({ ir: "#maquina/" + m.Id, c: [[el("b", {}, m.Nome), el("div", { class: "mu" }, m.SO || "Aguardando a primeira verificação")], ...(id ? [] : [m.NomeCliente]), m.AoVivo ? pct(m.Cpu) : "–", m.AoVivo ? pct(m.Ram) : "–", m.TemEstado ? num(m.Pontuacao) : "–", situacao(m), el("span", { class: "nw" }, ha(m.Ultimo))] })))
      : vazio(l.length ? "Nenhuma máquina com esse texto." : "Nenhuma máquina ligada ainda.", !l.length && c && eu.Admin && el("button", { class: "bt p", onclick: () => ligar(c) }, "Como ligar máquinas")));
  };
  const velho = miolo.querySelector("input.busca"), foco = velho && document.activeElement === velho, pos = velho && velho.selectionStart;
  if (primeira) filtroMaq = "";
  const b = el("input", { class: "cp g busca", placeholder: "Procurar por nome, IP ou Windows", "aria-label": "Procurar máquina", oninput: ev => { filtroMaq = ev.target.value; pinta(); } }); b.value = filtroMaq;
  pinta();
  miolo.replaceChildren(...[id && el("div", { class: "tit" }, el("h1", {}, c.Nome), eu.Admin && el("span", { class: "fim" }, el("button", { class: "bt", onclick: () => renomear(c) }, "Renomear"), el("button", { class: "bt", onclick: () => excluirCliente(c) }, "Excluir"), el("button", { class: "bt p", onclick: () => ligar(c) }, "Ligar máquinas"))),
    painelPedidos(ped), el("div", { class: "filtros" }, b), el("section", { class: "pn" }, el("div", { class: "cb" }, el("b", {}, plural(l.length, "máquina", "máquinas"))), corpo)].filter(Boolean));
  if (foco) { b.focus(); b.setSelectionRange(pos, pos); }
}
function situacao(m) {
  if (m.Duplicada) return selo("al", "Chave repetida");
  if (!m.AoVivo) return selo("in", "Sem sinal");
  if (m.Criticos) return selo("cr", plural(m.Criticos, "item crítico", "itens críticos"));
  if (m.Alertas) return selo("al", plural(m.Alertas, "alerta", "alertas"));
  return m.TemEstado ? selo("ok", "Em ordem") : selo("in", "Ligada agora");
}
function renomear(c) {
  const [n, ln] = campo("Nome do cliente", { maxlength: "80" }); n.value = c.Nome;
  janela("Renomear cliente", ln, [{ t: "Cancelar" }, { t: "Salvar", c: "p", f: async () => { await api("clientes/" + c.Id + "/renomear", "POST", { Nome: n.value }); rota(); } }]);
}
function excluirCliente(c) {
  const [n, ln] = campo("Digite o nome do cliente para confirmar", {});
  janela("Excluir " + c.Nome + "?", el("div", {}, el("p", {}, "As máquinas e todo o histórico deste cliente saem do SOC, sem volta. O Mais Detect continua protegendo cada máquina."), ln), [{ t: "Cancelar" }, { t: "Excluir", c: "r", f: async () => {
    if (n.value.trim().toLowerCase() !== c.Nome.toLowerCase()) throw new Error("O nome não confere."); await api("clientes/" + c.Id, "DELETE", {}); location.hash = "#clientes"; } }]);
}

// ---- uma máquina
let achTodos = 0;
async function telaMaquina(id, primeira, vale) {
  const r = await api("maquinas/" + encodeURIComponent(id)); if (!vale()) return;
  const m = r.Maquina, e = r.Estado || {}, s = e.Sistema || {}, ach = (e.Achados || []).sort((a, b) => (b.Status === "Critico") - (a.Status === "Critico"));
  caminho(["Máquinas", "#maquinas"], [m.NomeCliente, "#cliente/" + m.Cliente], [m.Nome]);
  if (r.Ordens.some(o => ANDANDO[o.Estado])) daqui(2);
  const fora = m.Isolada > Date.now(), reg = m.Regras || "", conta = reg.replace(/-/g, "").length;
  const kv = (k, v) => v !== "" && v != null && el("div", { class: "kv" }, el("span", {}, k), el("b", {}, v));
  miolo.replaceChildren(...[
    el("div", { class: "tit" }, el("div", {}, el("h1", {}, m.Nome), el("div", { class: "mu" }, (m.SO || "Aguardando a primeira verificação") + (m.AoVivo ? ", Mais Detect ativo" : "") + ", último envio " + ha(m.Ultimo))), selo(m.AoVivo ? "ok" : "in", m.AoVivo ? "Conectada" : "Sem sinal"), fora && selo("cr", "Fora da rede"), r.Incidentes.length > 0 && el("a", { href: "#incidente/" + r.Incidentes[0].Id }, selo(GRINC[r.Incidentes[0].Grav][0], plural(r.Incidentes.length, "incidente", "incidentes"))), eu.Admin && el("span", { class: "fim" }, el("button", { class: "bt", onclick: () => mudarCliente(m) }, "Mudar de cliente"), el("button", { class: "bt", onclick: () => excluirMaquina(m) }, "Tirar do SOC"))),
    m.Duplicada && el("div", { class: "faixa" }, "Duas máquinas estão usando a mesma chave, o que acontece quando uma máquina é copiada. Em uma delas, abra Sistema no Mais Detect, desligue do SOC e ligue de novo."),
    m.Descartados > 0 && el("div", { class: "faixa" }, "Esta máquina passou do limite do dia e " + plural(m.Descartados, "evento comum ficou", "eventos comuns ficaram") + " só na tela Logs dela."),
    fora && el("div", { class: "faixa ln" }, el("span", {}, "Isolada da rede pelo SOC. Volta sozinha em " + cheio(m.Isolada) + "."), el("span", { class: "fim" }, el("button", { class: "bt", disabled: !m.AoVivo, onclick: () => isolar(m, true) }, "Manter por mais tempo"), el("button", { class: "bt p", disabled: !m.AoVivo, onclick: () => liberar(m) }, "Voltar à rede"))),
    painelAcoes(m),
    el("div", { class: "c2" }, el("div", {}, painelLista(m), ultimasAcoes(r),
      painel("O que pede atenção", ach.length > 0 && el("span", { class: "mu" }, plural(ach.length, "item", "itens")), ach.length ? tabela(["Status", "Item", "O que fazer"], (achTodos === m.Id ? ach : ach.slice(0, 5)).map(a => ({ c: [selo(a.Status === "Critico" ? "cr" : "al", a.Status === "Critico" ? "Crítico" : "Alerta"), [el("b", {}, a.Item), el("div", { class: "mu" }, a.Detalhe)], el("span", { class: "mu" }, a.Recomendacao)] }))) : vazio(m.TemEstado ? "Nada fora de ordem na última verificação." : "A primeira verificação ainda não chegou."), ach.length > 5 && achTodos !== m.Id && el("div", { class: "vazio" }, el("button", { class: "bt", onclick: () => { achTodos = m.Id; refaz(false); } }, "Mostrar os " + num(ach.length)))),
      painel("CPU e memória, 7 dias", null, grafico(r.Medidas)),
      painel("Últimos eventos", [el("a", { class: "lk", href: "#logs/" + m.Id }, "Buscar nos logs"), el("a", { class: "lk", href: "#eventos/" + m.Id }, "Ver todos")], r.Eventos.length ? r.Eventos.map(x => linhaEvento(x, false)) : vazio("Nenhum evento desta máquina ainda."))),
      el("div", {}, comportamento(m, r.Normal),
        painel("Situação", null, kv("Regras ativas", conta ? (reg.match(/A/g) || []).length + " de " + conta : null), kv("Pontuação", m.TemEstado ? num(m.Pontuacao) : null), kv("Itens que pedem atenção", m.TemEstado ? num(ach.length) : null), kv("Atualizações pendentes", e.Atualizacoes == null ? null : num(e.Atualizacoes)), kv("Usuários conectados", m.Usuarios == null ? null : num(m.Usuarios)), kv("Portas abertas", e.Portas ? num(e.Portas.length) : null)),
        painel("Ficha", null, kv("Mais Detect", e.Agente), kv("Proteção", m.Versao), kv("IP de saída", m.Ip), kv("Domínio", s.Dominio), kv("Modelo", [s.Fabricante, s.Modelo].filter(Boolean).join(" ")), kv("Memória", s.MemoriaGB ? num(s.MemoriaGB) + " GB" : null), kv("Ligada desde", s.UltimoBoot ? cheio(Date.parse(s.UltimoBoot)) : null), kv("Verificação recebida", cheio(r.EstadoEm))),
        (e.Portas || []).length > 0 && painel("Portas abertas", null, el("div", { class: "med mu" }, e.Portas.join(", "))),
        (e.Administradores || []).length > 0 && painel("Administradores", null, el("div", { class: "med mu" }, e.Administradores.join(", ")))))].filter(Boolean));
}
function grafico(p) {
  if (p.length < 2) return vazio("O gráfico aparece depois de duas horas de dados.");
  const L = 700, A = 190, x0 = 40, fim = Date.now(), ini = Math.max(p[0].Hora, fim - 7 * 864e5), X = t => x0 + (L - x0 - 6) * (t - ini) / (fim - ini || 1), Y = v => 10 + (A - 34) * (1 - v / 100);
  // Buraco de mais de 2 horas sem dados quebra a linha.
  const d = k => p.map((q, i) => (i && q.Hora - p[i - 1].Hora <= 72e5 ? "L" : "M") + X(Math.max(q.Hora, ini)).toFixed(1) + " " + Y(q[k]).toFixed(1)).join(" ");
  const g = svg("svg", { viewBox: `0 0 ${L} ${A}`, role: "img", "aria-label": "CPU e memória por hora" });
  for (const v of [0, 50, 100]) { g.append(svg("line", { x1: x0, x2: L, y1: Y(v), y2: Y(v) })); const t = svg("text", { x: 0, y: Y(v) + 4 }); t.textContent = v + "%"; g.append(t); }
  for (let i = 0; i < 4; i++) { const h = ini + (fim - ini) * i / 4, t = svg("text", { x: X(h), y: A - 4 }); t.textContent = fim - ini > 2 * 864e5 ? dia(h) : cheio(h); g.append(t); }
  g.append(svg("path", { class: "l1", d: d("Cpu") }), svg("path", { class: "l2", d: d("Ram") }));
  const dica = el("span", { class: "fim" });
  g.addEventListener("pointermove", ev => { const b = g.getBoundingClientRect(), t = ini + ((ev.clientX - b.left) / b.width * L - x0) / (L - x0 - 6) * (fim - ini); const q = p.reduce((a, c) => Math.abs(c.Hora - t) < Math.abs(a.Hora - t) ? c : a); dica.textContent = `${cheio(q.Hora)}: CPU ${pct(q.Cpu)} (pico ${pct(q.CpuMax)}), memória ${pct(q.Ram)} (pico ${pct(q.RamMax)})`; });
  g.addEventListener("pointerleave", () => dica.textContent = "");
  return el("div", { class: "graf" }, el("div", { class: "leg" }, el("span", {}, el("i"), "CPU"), el("span", {}, el("i", { class: "b" }), "Memória"), dica), g);
}
function excluirMaquina(m) {
  janela("Tirar " + m.Nome + " do SOC?", el("p", {}, "O histórico dela sai daqui, sem volta, e os envios passam a ser recusados. O Mais Detect continua protegendo a máquina."), [{ t: "Cancelar" }, { t: "Tirar do SOC", c: "r", f: async () => { await api("maquinas/" + m.Id, "DELETE", {}); location.hash = "#cliente/" + m.Cliente; } }]);
}

// ---- eventos
let fe = {}, listaEv, itensEv = [], maisEv = false;
async function telaEventos(id, primeira, vale) {
  const busca = antes => { const q = new URLSearchParams(); for (const k in fe) if (fe[k]) q.set(k, fe[k]); if (antes) q.set("antes", antes); return api("eventos?" + q); };
  const pinta = () => {
    listaEv.replaceChildren(itensEv.length ? tabela(["Quando", "Gravidade", "O que houve", "Origem e usuário", "Máquina"], itensEv.map(e => ({ c: [el("span", { class: "nw", title: cheio(e.Quando) }, cheio(e.Quando)), selo(GRAV[e.Gravidade][0], GRAV[e.Gravidade][1]), [el("b", {}, tipo(e)), " ", e.Acao && selo(agiu(e) ? "ok" : "in", e.Acao), el("div", { class: "mu" }, e.Mensagem)], el("span", { class: "mu" }, [e.Origem, e.Usuario].filter(Boolean).join(", ")), el("a", { href: "#maquina/" + e.MaquinaId }, e.Maquina, el("div", { class: "mu" }, e.Cliente))] }))) : vazio("Nenhum evento com esses filtros."),
      maisEv ? el("div", { class: "vazio" }, el("button", { class: "bt", onclick: async ev => { ev.target.disabled = true; const r = await busca(itensEv.at(-1).Id); itensEv.push(...r.Itens); maisEv = r.Mais; pinta(); } }, "Mostrar mais antigos")) : "");
  };
  const novo = async () => { const n = JSON.stringify(fe), r = await busca(); if (!vale() || n !== JSON.stringify(fe)) return; itensEv = r.Itens; maisEv = r.Mais; pinta(); };
  if (primeira) {
    fe = { dias: "7", maquina: id || "" };
    const cs = await api("clientes"); if (!vale()) return;
    caminho(["Eventos ao vivo"]); const t = cs.reduce((a, c) => a + c.Maquinas, 0); aoVivo(t - cs.reduce((a, c) => a + c.SemSinal, 0), t);
    listaEv = el("div", { class: "cx" });
    const sel = (k, rot, ops) => { const s = el("select", { class: "cp", "aria-label": rot, onchange: ev => { fe[k] = ev.target.value; novo(); } }, ops.map(o => el("option", { value: o[0] }, o[1]))); s.value = fe[k] || ""; return s; };
    let esp = 0;
    miolo.replaceChildren(el("div", { class: "filtros" }, el("input", { class: "cp g", placeholder: "Buscar IP, usuário, máquina ou texto", "aria-label": "Buscar nos eventos", oninput: ev => { clearTimeout(esp); esp = setTimeout(() => { fe.texto = ev.target.value.trim(); novo(); }, 400); } }),
      sel("cliente", "Cliente", [["", "Todos os clientes"], ...cs.map(c => [c.Id, c.Nome])]), sel("grav", "Gravidade", [["", "Todas as gravidades"], ["2", "Alertas e críticos"], ["3", "Só críticos"]]), sel("dias", "Período", [["1", "24 horas"], ["7", "7 dias"], ["30", "30 dias"], ["", "Tudo"]]),
      id && el("a", { class: "bt", href: "#eventos" }, "Só de uma máquina: ver todas")), el("section", { class: "pn" }, el("div", { class: "cb" }, el("b", {}, "Eventos"), el("span", { class: "fim mu" }, "Atualiza sozinho a cada 10 segundos")), listaEv));
    await novo();
  } else if (itensEv.length <= 100 && scrollY < 200) await novo();   // quem está lendo os antigos não perde o lugar
}

// ---- equipe
const linkConvite = c => location.origin + "/#convite=" + c;
function mostraConvite(nome, c) {
  janela("Convite de " + nome, el("div", {}, el("p", {}, "Mande este link para a pessoa. Ela cria a própria senha e liga o celular. Vale 48 horas e só uma vez."), el("div", { class: "cod" }, linkConvite(c))), [{ t: "Copiar link", f: async () => { try { await navigator.clipboard.writeText(linkConvite(c)); } catch { throw new Error("Não consegui copiar. Selecione o link acima."); } return false; } }, { t: "Pronto", c: "p" }]);
}
async function telaEquipe(_, primeira, vale) {
  const r = await api("equipe"); if (!vale()) return;
  caminho(["Equipe e acesso"]); vivo.replaceChildren(plural(r.Pessoas.length, "pessoa", "pessoas"));
  const novo = () => {
    const [n, ln] = campo("Usuário", { maxlength: "60" }), a = el("input", { type: "checkbox" });
    janela("Convidar pessoa", el("div", {}, ln, el("label", { class: "lin" }, a, "Administrador: cadastra clientes, liga máquinas e cuida da equipe")), [{ t: "Cancelar" }, { t: "Gerar convite", c: "p", f: async () => { const c = await api("equipe", "POST", { Nome: n.value, Admin: a.checked }); rota(); setTimeout(() => mostraConvite(n.value.trim(), c.Convite), 50); } }]);
  };
  miolo.replaceChildren(painel("Equipe", el("button", { class: "bt p", onclick: novo }, "Convidar pessoa"), tabela(["Usuário", "Papel", "Última entrada", ""], r.Pessoas.map(p => ({ c: [el("b", {}, p.Nome), p.Admin ? "Administrador" : "Analista", p.Pendente ? selo("al", "Convite pendente") : cheio(p.Entrou), p.Id === r.Eu ? el("span", { class: "mu" }, "Você") : el("span", { class: "fim" },
    el("button", { class: "bt", onclick: () => janela("Zerar o acesso de " + p.Nome + "?", el("p", {}, "Use quando a pessoa perder a senha ou o celular. O acesso atual para de valer agora."), [{ t: "Cancelar" }, { t: "Zerar e gerar convite", c: "p", f: async () => { const c = await api("equipe/" + p.Id + "/convite", "POST", {}); rota(); setTimeout(() => mostraConvite(p.Nome, c.Convite), 50); } }]) }, "Novo acesso"),
    el("button", { class: "bt", onclick: () => janela("Excluir o acesso de " + p.Nome + "?", el("p", {}, "A pessoa sai do SOC agora."), [{ t: "Cancelar" }, { t: "Excluir", c: "r", f: async () => { await api("equipe/" + p.Id, "DELETE", {}); rota(); } }]) }, "Excluir"))] })))),
    painel("Quem fez o quê", el("span", { class: "mu" }, "Últimos 100 registros"), tabela(["Quando", "Usuário", "O que fez", "De onde"], r.Historico.map(h => ({ c: [el("span", { class: "nw" }, cheio(h.Quando)), h.Usuario, h.Texto, el("span", { class: "mu" }, h.Ip)] })))));
}

// ---- sistema
async function telaSistema(_, primeira, vale) {
  const s = await api("sistema"); if (!vale()) return;
  caminho(["Sistema"]); vivo.replaceChildren("Versão " + s.Versao);
  const f = (v, c = 0) => Number(v).toLocaleString("pt-BR", { maximumFractionDigits: c, minimumFractionDigits: c });
  const med = (n, v, t, u) => el("div", { class: "med" }, el("div", {}, el("b", {}, n), f(v) + " de " + f(t) + " " + u), el("div", { class: "bar" }, el("i", { largura: Math.min(100, 100 * v / t) + "%" })));
  const kv = (k, v) => el("div", { class: "kv" }, el("span", {}, k), el("b", {}, v));
  const t = s.Ligado, lig = t < 3600 ? Math.round(t / 60) + " min" : t < 172800 ? Math.round(t / 3600) + " h" : Math.round(t / 86400) + " dias";
  const mudaEnd = () => { const [n, ln] = campo("IP ou nome deste servidor", { maxlength: "253", placeholder: "Exemplo: 200.10.20.30" }); n.value = s.Endereco || (/^(localhost|127\.)/.test(location.hostname) ? "" : location.hostname);
    janela("Endereço do SOC", el("div", {}, ln, el("p", { class: "mu" }, "É o endereço que as máquinas dos clientes usam para chegar até aqui. Libere a porta " + s.PortaMaquinas + " (TCP) no roteador ou no firewall da nuvem.")), [{ t: "Cancelar" }, { t: "Salvar", c: "p", f: async () => { await api("sistema/endereco", "POST", { Endereco: n.value }); rota(); } }]); };
  const ace = el("input", { type: "checkbox", onchange: async ev => { ev.target.disabled = true; try { await api("sistema/aceite", "POST", { Pedir: !ev.target.checked }); } catch { ev.target.checked = !ev.target.checked; } ev.target.disabled = false; } }); ace.checked = !s.PedirAceite;
  miolo.replaceChildren(...[s.HoraErrada && painel("Hora do servidor", null, el("div", { class: "med" }, el("p", {}, "A hora deste servidor estava " + s.HoraErrada + " em relação ao seu celular na última entrada. Acerte a data, a hora e o fuso no Windows: ela aparece em todos os eventos."))), painel("Endereço do SOC", el("button", { class: s.Endereco ? "bt" : "bt p", onclick: mudaEnd }, s.Endereco ? "Mudar" : "Informar"), el("div", { class: "med" }, s.Endereco ? [el("div", { class: "cod" }, ondeLigar(s)), el("p", { class: "mu" }, "Digite este endereço no Mais Detect de cada máquina, em Sistema, Mais Detect SOC.")] : el("p", {}, "Informe o IP ou o nome deste servidor. É ele que você digita nas máquinas."),
      el("label", { class: "lin" }, ace, "Máquina nova entra sozinha, no cliente com o nome dado na instalação"), el("p", { class: "mu" }, "Desmarque para a equipe aceitar cada máquina nova."))),
    el("div", { class: "c2" }, painel("Quanto o SOC está usando", null, med("Memória", s.MemoriaMB, s.TetoMemoriaMB, "MB"), med("Disco", s.DiscoMB, s.TetoDiscoMB, "MB"), kv("Envios por segundo", f(s.PorSegundo, 1)), kv("Recebido desde que ligou", f(s.RecebidoMB, 1) + " MB"), kv("Ligado há", lig)),
      el("div", {}, painel("Histórico", null, kv("Eventos guardados", f(s.Eventos)), kv("Mais antigo", cheio(s.MaisAntigo)), kv("Guarda por", s.GuardarDias + " dias")), painel("Conexão", null, kv("Porta das máquinas", String(s.PortaMaquinas)), kv("Porta deste painel", String(s.PortaPainel)), el("div", { class: "med mu" }, "Impressão digital do certificado", el("div", { class: "cod" }, s.Pin)))))].filter(Boolean));
}

aplicaTema();
addEventListener("hashchange", rota);
rota();
