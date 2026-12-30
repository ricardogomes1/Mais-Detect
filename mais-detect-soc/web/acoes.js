"use strict";
// Ações à distância: botões, confirmações, listas ao vivo e andamento.
const ANDANDO = { Espera: 1, Entregue: 1, Andamento: 1 };
const ICORDEM = { isolar: "rede", liberar: "rede", encerrar: "x", desinstalar: "lixo", sessao: "gente", analise: "alvo", pararanalise: "alvo", limpeza: "limpeza", bloquearip: "bloqueio", desbloquearip: "bloqueio", reiniciar: "atual", conta: "gente", evidencias: "pasta", regra: "regras" };
let refaz = null, logoMais = 0;   // refaz a tela atual sem perder o lugar
const daqui = s => { clearTimeout(logoMais); logoMais = setTimeout(() => refaz && refaz(false), s * 1000); };

function seloOrdem(o) {
  if (o.Estado === "Espera") return selo("in", "Esperando a máquina");
  if (ANDANDO[o.Estado]) return selo("in", o.Progresso ? "Em andamento, " + o.Progresso + "%" : "Em andamento");
  return o.Estado === "Feita" ? selo("ok", "Feita") : o.Estado === "Falhou" ? selo("cr", "Não deu certo") : selo("al", o.Estado);
}
const levou = ms => ms < 1000 ? "menos de 1 s" : ms < 9e4 ? Math.round(ms / 1000) + " s" : ms < 54e5 ? Math.round(ms / 6e4) + " min" : Math.round(ms / 36e5) + " h";
function linhaOrdem(o, comMaquina) {
  const lote = o.NoLote > 0, abre = () => lote ? verLote(o.Lote) : verOrdem(o.Id), falta = lote ? o.NoLote - (o.Feitas || 0) - (o.Falhas || 0) : 0;
  if (lote) o = { ...o, Estado: falta ? "Andamento" : o.Falhas ? "Falhou" : "Feita", Texto: "" };
  const c = o.Estado === "Feita" ? "ok" : o.Estado === "Falhou" ? "cr" : "in";
  return el("div", { class: "e cl", tabindex: "0", role: "button", onclick: ev => { if (!ev.target.closest("a")) abre(); }, onkeydown: ev => { if (ev.key === "Enter" && ev.target === ev.currentTarget) abre(); } }, el("time", { title: cheio(o.Criada) }, curto(o.Criada)), el("span", { class: "o " + c }, ic(ICORDEM[o.Tipo] || "correcoes", 17)),
    el("div", {}, el("b", {}, o.Titulo), " ", lote ? selo(falta ? "in" : o.Falhas ? "al" : "ok", falta ? "Feita em " + num(o.Feitas || 0) + " de " + num(o.NoLote) : o.Falhas ? "Não deu certo em " + num(o.Falhas) + " de " + num(o.NoLote) : "Feita em " + plural(o.NoLote, "máquina", "máquinas")) : seloOrdem(o), el("div", { class: "mu" }, "Pedida por " + o.Usuario + (!lote && o.Estado === "Feita" ? ", confirmada pela máquina em " + levou(o.Fim - o.Criada) : "")), o.Texto && el("div", { class: "mu corte" }, o.Texto),
      comMaquina && !lote && el("a", { class: "mu", href: "#maquina/" + o.Maquina }, (o.NomeMaquina || "máquina excluída") + (o.Cliente ? ", " + o.Cliente : ""))));
}
async function verOrdem(id) {
  const o = await api("ordens/" + id).catch(() => null); if (!o) return;
  const kv = (k, v) => v && el("div", { class: "kv" }, el("span", {}, k), el("b", {}, v)), d = o.Dados;
  const bts = [{ t: "Fechar", c: "p" }];
  if (o.Estado === "Espera") bts.unshift({ t: "Cancelar o pedido", f: async () => { await api("ordens/" + id + "/cancelar", "POST", {}); daqui(0.1); } });
  if (o.Tipo === "analise" && ANDANDO[o.Estado] && o.Estado !== "Espera") bts.unshift({ t: "Parar a análise", f: async () => { pedirAcao({ Id: o.Maquina, Nome: o.NomeMaquina, Acoes: 1, AoVivo: true }, { tipo: "pararanalise", titulo: "Parar a análise de " + o.NomeMaquina + "?", itens: ["O que já foi visto não vale como máquina limpa."], botao: "Parar" }); } });
  if (d) bts.unshift({ t: "Baixar", f: async () => { baixar(o.Tipo + "-" + (o.NomeMaquina || "maquina") + "-" + id + ".json", JSON.stringify(d, null, 1), "application/json"); return false; } });
  if (o.Tipo === "analise" && d && (d.Achados || []).some(a => a.Pode)) bts.splice(-1, 0, { t: "Tratar o que achou", c: "r", f: async () => { limpar({ Id: o.Maquina, Nome: o.NomeMaquina }, o); } });
  janela(o.Titulo, el("div", {}, el("p", {}, seloOrdem(o)), o.Texto && el("p", {}, o.Texto), el("div", { class: "cx" }, kv("Máquina", [o.NomeMaquina, o.Cliente].filter(Boolean).join(", ")), kv("Pedida por", o.Usuario), kv("Motivo", o.Motivo), kv("Pedida", cheio(o.Criada)), o.Fim > 0 && kv("Terminou", cheio(o.Fim))), d && detalheDados(o.Tipo, d)), bts).classList.add("larga");
}
function baixar(nome, texto, tipo) {
  const u = URL.createObjectURL(new Blob([texto], { type: tipo })), a = el("a", { href: u, download: nome.replace(/[^\w.\-]+/g, "-") });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(u), 9999);
}
const NIVEL = { CONFIRMADO: ["cr", "Confirmado"], SUSPEITO: ["al", "Suspeito"], INFO: ["in", "Informação"] };
function detalheDados(t, d) {
  if (t === "analise" || t === "limpeza") {
    const l = d.Achados || [];
    return el("div", { class: "rola" }, l.length ? tabela(["Nível", "O que é", t === "limpeza" ? "Resultado" : "Motivo"], l.map(a => ({ c: [selo(...(NIVEL[a.Nivel] || ["in", a.Nivel])), [el("b", {}, a.Categoria), el("div", { class: "mu" }, a.Alvo)], el("span", { class: "mu" }, t === "limpeza" ? a.Resultado || "Não mexeu" : a.Motivo)] }))) : vazio(d.Incompleto ? "A análise não chegou ao fim." : "Nada encontrado."));
  }
  if (t === "evidencias") return el("div", { class: "cx rola" }, Object.entries(d).map(([k, v]) => el("details", { class: "med" }, el("summary", {}, el("b", {}, k), Array.isArray(v) ? ", " + plural(v.length, "item", "itens") : ""), el("pre", { class: "cod" }, typeof v === "string" ? v : JSON.stringify(v, null, 1).slice(0, 60000)))));
  return "";
}

// ---- confirmação: motivo, código do celular e envio
async function pedirAcao(m, a) {
  const conf = !a.forte && (await api("avisos").catch(() => ({}))).Confirmado;
  const [mo, lmo] = campo("Motivo", { maxlength: "300", placeholder: "Fica no registro da ação" }); mo.value = a.motivo || "";
  const [co, lco] = campo("Código do seu celular", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "7", class: "cp codigo" });
  lco.hidden = conf;
  const d = janela(a.titulo, el("div", {}, a.sub && el("p", { class: "mu" }, a.sub), a.itens && el("ul", {}, a.itens.map(i => el("li", {}, i))), a.corpo, lmo, lco), [{ t: "Cancelar" }, { t: a.botao, c: a.classe || "p", i: ICORDEM[a.tipo], f: async () => {
    const par = a.par ? a.par() : {};
    if (mo.value.trim().length < 3) { mo.focus(); throw new Error("Escreva o motivo."); }
    if (!lco.hidden && !co.value.trim()) { co.focus(); throw new Error("Digite o código que aparece agora no celular."); }
    try { await api("maquinas/" + m.Id + "/ordens", "POST", { Tipo: a.tipo, Par: par, Motivo: mo.value, Codigo: lco.hidden ? "" : co.value }); }
    catch (e) { if (/ódigo/.test(e.message)) { lco.hidden = false; co.value = ""; co.focus(); } throw e; }
    a.depois && a.depois(); atualizaAvisos(); daqui(0.1);
  } }]);
  if (a.larga) d.classList.add("larga");
  (a.foco || mo).focus();
}
const usuariosDe = m => m.Usuarios == null ? "" : ", " + (m.Usuarios ? plural(m.Usuarios, "usuário conectado agora", "usuários conectados agora") : "ninguém conectado agora");
function isolar(m, renova) {
  const h = el("select", { class: "cp" }, [[1, "1 hora"], [4, "4 horas"], [12, "12 horas"], [24, "1 dia"], [72, "3 dias"]].map(x => el("option", { value: x[0] }, x[1]))); h.value = 4;
  const volta = el("li"), diz = () => volta.replaceChildren("Se ninguém renovar, ela volta à rede sozinha em " + h.selectedOptions[0].textContent + "."); h.addEventListener("change", diz); diz();
  pedirAcao(m, { tipo: "isolar", forte: true, titulo: renova ? "Manter " + m.Nome + " fora da rede?" : "Isolar " + m.Nome + " da rede?", sub: m.NomeCliente + usuariosDe(m),
    corpo: el("div", {}, el("ul", {}, !renova && el("li", {}, m.Usuarios ? (m.Usuarios === 1 ? "O usuário perde" : "Os " + num(m.Usuarios) + " usuários perdem") + " o acesso na hora." : "Quem usa esta máquina pela rede perde o acesso na hora."), el("li", {}, "A máquina só conversa com o SOC, para você poder desfazer."), volta), el("label", {}, "Por quanto tempo", h)),
    par: () => ({ Horas: Number(h.value) }), botao: renova ? "Renovar" : "Isolar da rede", classe: "r" });
}
const liberar = m => pedirAcao(m, { tipo: "liberar", titulo: "Devolver " + m.Nome + " à rede?", itens: ["A máquina volta a conversar com todos, na hora.", "Os IPs bloqueados continuam bloqueados."], botao: "Voltar à rede" });
function analisar(m) {
  const op = (v, t, s, c) => { const i = el("input", { type: "radio", name: "prof", value: v }); i.checked = c; return [i, el("label", { class: "lin" }, i, el("span", {}, el("b", {}, t), " ", el("span", { class: "mu" }, s)))]; };
  const [, r] = op("0", "Rápida", "programas abertos, inicialização, tarefas e pastas mais usadas", true), [p, c] = op("1", "Completa", "todos os discos, pode levar horas", false);
  pedirAcao(m, { tipo: "analise", titulo: "Iniciar análise em " + m.Nome, itens: ["Só procura, não altera nada na máquina.", "Os usuários continuam trabalhando."], corpo: el("div", {}, r, c), par: () => ({ Profunda: p.checked }), botao: "Iniciar análise" });
}
async function limpar(m, ordem) {
  if (!ordem) { const l = await api("ordens?maquina=" + m.Id), u = l.find(o => o.Tipo === "analise" && o.Estado === "Feita" && o.TemDados); ordem = u && await api("ordens/" + u.Id); }
  const falta = t => janela("Iniciar limpeza em " + m.Nome, el("p", {}, t), [{ t: "Cancelar" }, { t: "Iniciar análise", c: "p", f: async () => { analisar(m); } }]);
  if (!ordem) return falta("A limpeza trata o que a análise encontrou, e esta máquina ainda não tem uma análise pedida pelo SOC. Comece por ela.");
  const l = (ordem.Dados.Achados || []).filter(a => a.Pode);
  if (!l.length) return falta("A última análise, de " + cheio(ordem.Fim) + ", não achou nada para limpar. Se algo mudou, faça outra.");
  const cx = l.map(a => { const i = el("input", { type: "checkbox", "aria-label": a.Alvo }); i.checked = a.Nivel === "CONFIRMADO"; return [a, i]; });
  pedirAcao(m, { tipo: "limpeza", forte: true, larga: true, titulo: "Iniciar limpeza em " + m.Nome, sub: "Itens da análise de " + cheio(ordem.Fim) + ". Os confirmados já vêm marcados; confira os suspeitos.",
    corpo: el("div", {}, el("div", { class: "cx rola" }, tabela(["", "Nível", "O que é", "Motivo"], cx.map(([a, i]) => ({ c: [i, selo(...(NIVEL[a.Nivel] || ["in", a.Nivel])), [el("b", {}, a.Categoria), el("div", { class: "mu" }, a.Alvo)], el("span", { class: "mu" }, a.Motivo)] })))), el("p", { class: "mu" }, "Antes de remover, o Mais Detect guarda uma cópia na quarentena da máquina.")),
    par: () => { const it = cx.filter(x => x[1].checked).map(x => x[0].N); if (!it.length) throw new Error("Marque pelo menos um item."); return { Analise: ordem.Dados.Analise, Itens: it }; }, botao: "Iniciar limpeza" });
}
const PRAZOS = [[24, "24 horas"], [168, "7 dias"], [720, "30 dias"], [0, "Sempre"]];
function bloquearIp(m, ip, motivo) {
  const [i, li] = campo("IP", { maxlength: "45", placeholder: "Exemplo: 185.10.20.30" }); i.value = ip || "";
  const p = el("select", { class: "cp" }, PRAZOS.map(x => el("option", { value: x[0] }, x[1]))); p.value = 168;
  pedirAcao(m, { tipo: "bloquearip", titulo: "Bloquear IP em " + m.Nome, corpo: el("div", {}, li, el("label", {}, "Por quanto tempo", p)), motivo, foco: ip ? null : i, par: () => ({ Ip: i.value.trim(), Horas: Number(p.value) }), botao: "Bloquear IP" });
}
const reiniciar = m => pedirAcao(m, { tipo: "reiniciar", forte: true, titulo: "Reiniciar " + m.Nome + "?", sub: m.NomeCliente + usuariosDe(m), itens: ["Os usuários são avisados e perdem o que não salvaram.", "A máquina fica fora do ar por alguns minutos."], botao: "Reiniciar", classe: "r" });
const evidencias = m => pedirAcao(m, { tipo: "evidencias", titulo: "Coletar evidências de " + m.Nome, itens: ["Guarda no SOC os programas, conexões, logins, inicialização, tarefas e os últimos registros da máquina.", "Não altera nada nela."], botao: "Coletar" });
function desativarConta(m, usuario) {
  const [u, lu] = campo("Conta", { maxlength: "120" }); u.value = usuario || "";
  pedirAcao(m, { tipo: "conta", forte: true, titulo: "Desativar conta em " + m.Nome, itens: ["Só funciona com contas da própria máquina. Conta do domínio se desativa no controlador de domínio."], corpo: lu, foco: usuario ? null : u, par: () => ({ Usuario: u.value.trim(), Ativa: false }), botao: "Desativar conta", classe: "r" });
}

function painelAcoes(m) {
  const pode = m.AoVivo && m.Acoes === 1, fora = m.Isolada > Date.now();
  const b = (i, t, f, c) => el("button", { class: "bt " + (c || ""), disabled: !pode, onclick: f }, ic(i, 17), t);
  const lista = q => () => { mudaLista(m, q); listaNo.scrollIntoView({ block: "center" }); };
  const porque = !m.AoVivo ? "Sem sinal. As ações voltam quando a máquina se conectar." : m.Acoes === 2 ? "Esta máquina não aceita ações do SOC. Para liberar, marque a opção na aba Sistema do Mais Detect dela." : m.Acoes !== 1 && "Esta máquina ainda tem a versão que só envia informações. Instale nela o Mais Detect 0.28.0 para agir daqui.";
  return painel("Ações remotas", el("span", { class: "mu" }, "Toda ação pede confirmação e fica registrada"), porque && el("div", { class: "faixa dentro" }, porque), el("div", { class: "ac" },
    fora ? b("rede", "Voltar à rede", () => liberar(m), "p") : b("rede", "Isolar da rede", () => isolar(m), "r"), b("x", "Encerrar programa", lista("programas")), b("lixo", "Excluir aplicativo", lista("aplicativos")), b("gente", "Derrubar sessão", lista("logins")),
    b("alvo", "Iniciar análise", () => analisar(m), "p"), b("limpeza", "Iniciar limpeza", () => limpar(m), "p"), b("bloqueio", "Bloquear IP", () => bloquearIp(m)), b("atual", "Reiniciar", () => reiniciar(m))));
}

// ---- listas pedidas à máquina na hora: programas, aplicativos, conexões e logins
const ABAS = { programas: ["Programas", "Programas em execução"], aplicativos: ["Aplicativos", "Aplicativos instalados"], conexoes: ["Conexões", "Conexões de rede"], logins: ["Logins", "Logins"] };
let ls = {}, listaNo = null;
async function consultar(id, tipo, par, vale = () => true) {
  let o = await api("maquinas/" + id + "/ordens", "POST", { Tipo: tipo, Par: par });
  const fim = Date.now() + 9e4;
  for (let i = 0; !o.Fim; i++) {
    if (!vale()) return null;
    if (Date.now() > fim) throw new Error("A máquina não respondeu em 90 segundos.");
    await new Promise(r => setTimeout(r, i < 10 ? 400 : 1000)); o = await api("ordens/" + o.Id);
  }
  if (o.Estado !== "Feita") throw new Error(o.Texto || "Não deu certo.");
  return Array.isArray(o.Dados) ? o.Dados : [o.Dados];
}
async function mudaLista(m, q) {
  const eu2 = ls = { maq: m.Id, m, que: q, filtro: "", todos: false, vai: true }; pintaLista();
  try { const l = await consultar(m.Id, "listar", { Que: q }, () => ls === eu2); if (ls === eu2) eu2.itens = l.filter(Boolean); } catch (e) { eu2.erro = e.message; }
  eu2.vai = false; eu2.quando = Date.now(); if (ls === eu2) pintaLista();
}
function painelLista(m) {
  if (!listaNo) listaNo = el("section", { class: "pn" });
  if (ls.maq !== m.Id) { if (m.AoVivo && m.Acoes === 1) mudaLista(m, "programas"); else { ls = { maq: m.Id, m, que: "programas", erro: "As listas aparecem quando a máquina estiver conectada e aceitando ações do SOC." }; pintaLista(); } }
  else { ls.m = m; if (!ls.itens && !ls.vai && m.AoVivo && m.Acoes === 1 && !ls.quando) mudaLista(m, "programas"); }
  return listaNo;
}
const semDominio = u => el("span", { title: u }, (u || "").split("\\").pop());
const quandoTxt = t => { const d = Date.parse(t); return d ? cheio(d) : ""; };
const ipFora = ip => !!ip && !/^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::|fe80|f[cd])/i.test(ip);
function pintaLista() {
  const m = ls.m, q = ls.que, pode = m.AoVivo && m.Acoes === 1, bt = (t, f) => pode && el("button", { class: "lk", onclick: f }, t);
  const abas = el("span", { class: "fim abas" }, Object.entries(ABAS).map(([k, v]) => el("button", { class: k === q ? "on" : null, "aria-pressed": String(k === q), disabled: !pode, onclick: () => mudaLista(m, k) }, v[0])));
  const corpo = el("div", { class: "cx" });
  const pinta = () => {
    const f = ls.filtro.toLowerCase(); let l = ls.itens.filter(x => !f || Object.values(x).some(v => String(v).toLowerCase().includes(f))), cab, lin;
    if (q === "programas") {
      l.sort((a, b) => (b.Situacao.startsWith("Novo") - a.Situacao.startsWith("Novo")) || b.Cpu - a.Cpu || b.MB - a.MB); cab = ["Programa", "Usuário", "CPU", "Avaliação", ""];
      lin = p => [[el("b", { title: p.Caminho }, p.Nome), el("div", { class: "mu corte1", title: p.Caminho }, [p.Descricao || p.Caminho, num(p.MB) + " MB"].filter(Boolean).join(", "))], semDominio(p.Usuario), pct(p.Cpu), p.Situacao ? selo(p.Situacao === "Conhecido" ? "ok" : "al", p.Situacao) : "", p.Fixo ? el("span", { class: "mu" }, "Do Windows") : bt("Encerrar", () => pedirAcao(m, { tipo: "encerrar", titulo: "Encerrar " + p.Nome + " em " + m.Nome + "?", sub: [p.Caminho, p.Usuario].filter(Boolean).join(", "), itens: ["O programa fecha na hora e o que não foi salvo se perde.", "Ele pode ser aberto de novo. Para tirar de vez, use Excluir aplicativo ou uma análise."], par: () => ({ Pid: p.Pid, Inicio: p.Inicio, Nome: p.Nome }), botao: "Encerrar programa", classe: "r", depois: () => tira(p) }))];
    } else if (q === "aplicativos") {
      l.sort((a, b) => a.Nome.localeCompare(b.Nome)); cab = ["Aplicativo", "Versão", "Instalado", ""];
      lin = a => [[el("b", {}, a.Nome), el("div", { class: "mu" }, a.Fabricante)], a.Versao, el("span", { class: "nw" }, a.Instalado.split("-").reverse().join("/")), a.Sozinho ? bt("Excluir", () => pedirAcao(m, { tipo: "desinstalar", forte: true, titulo: "Excluir " + a.Nome + " de " + m.Nome + "?", sub: [a.Fabricante, a.Versao].filter(Boolean).join(", "), itens: ["A máquina roda o desinstalador do próprio aplicativo, sem perguntas.", "Para ter de volta, é preciso instalar de novo."], par: () => ({ Chave: a.Chave, Nome: a.Nome }), botao: "Excluir aplicativo", classe: "r" })) : el("span", { class: "mu", title: "O desinstalador dele só funciona com alguém na tela da máquina" }, "Só na máquina")];
    } else if (q === "conexoes") {
      l.sort((a, b) => a.Escuta - b.Escuta || ipFora(b.Ip) - ipFora(a.Ip) || a.Programa.localeCompare(b.Programa)); cab = ["Programa", "Conversa com", "Porta aqui", ""];
      lin = c => [el("b", {}, c.Programa), c.Escuta ? el("span", { class: "mu" }, "Esperando conexões") : [c.Ip + ", porta " + c.Porta, " ", ipFora(c.Ip) && selo("in", "Internet")], c.PortaLocal, !c.Escuta && ipFora(c.Ip) ? bt("Bloquear IP", () => bloquearIp(m, c.Ip)) : ""];
    } else {
      cab = ["Usuário", "Situação", "De onde", "Quando", ""];
      lin = s => [el("b", { title: s.Usuario }, semDominio(s.Usuario)), s.Tipo === "Sessao" ? selo(s.Estado === "Ativa" ? "ok" : "in", "Sessão " + s.Estado.toLowerCase()) : el("span", { class: "mu" }, "Entrou " + (s.Estado.startsWith("na ") ? "" : "pela ") + s.Estado), s.Origem, el("span", { class: "nw" }, quandoTxt(s.Quando)), s.Tipo === "Sessao" ? bt("Derrubar", () => pedirAcao(m, { tipo: "sessao", titulo: "Derrubar a sessão de " + s.Usuario + "?", sub: m.Nome + (s.Origem ? ", vindo de " + s.Origem : ""), itens: ["A sessão fecha na hora e o que não foi salvo se perde.", "A pessoa consegue entrar de novo. Para impedir, desative a conta ou bloqueie o IP."], par: () => ({ Sessao: s.Id, Usuario: s.Usuario }), botao: "Derrubar sessão", classe: "r", depois: () => tira(s) })) : ipFora(s.Origem) ? bt("Bloquear IP", () => bloquearIp(m, s.Origem)) : ""];
    }
    const corta = ls.todos || f ? 1000 : 12, v = l.slice(0, corta);
    corpo.replaceChildren(v.length ? tabela(cab, v.map(x => ({ c: lin(x) }))) : vazio(f ? "Nada com esse texto." : "Nada para mostrar."), l.length > v.length ? el("div", { class: "vazio" }, el("button", { class: "bt", onclick: () => { ls.todos = true; pinta(); } }, "Mostrar os " + num(l.length))) : "");
  };
  const tira = x => { ls.itens = ls.itens.filter(y => y !== x); pinta(); };
  let barra = "";
  if (ls.vai) corpo.append(el("p", { class: "vazio" }, "Perguntando à máquina..."));
  else if (ls.erro) corpo.append(vazio(ls.erro, pode && el("button", { class: "bt", onclick: () => mudaLista(m, q) }, "Tentar de novo")));
  else { barra = el("div", { class: "barra" }, el("input", { class: "cp g", placeholder: "Filtrar", "aria-label": "Filtrar a lista", oninput: ev => { ls.filtro = ev.target.value; pinta(); } }), el("span", { class: "mu nw" }, "Lista das " + hora(ls.quando)), el("button", { class: "bt", onclick: () => mudaLista(m, q) }, ic("atual", 15), "Atualizar")); pinta(); }
  listaNo.replaceChildren(el("div", { class: "cb" }, el("b", {}, ABAS[q][1]), abas), barra, corpo);
}

// ---- o que foi feito nesta máquina: o automático e o pedido pela equipe
function ultimasAcoes(r) {
  const l = [...r.Ordens.map(o => [o.Criada, () => linhaOrdem(o)]), ...r.Eventos.filter(e => agiu(e) && e.Tipo !== "SOC").map(e => [e.Quando, () => el("div", { class: "e" }, el("time", { title: cheio(e.Quando) }, curto(e.Quando)), el("span", { class: "o ok" }, ic("bloqueio", 17)), el("div", {}, el("b", {}, tipo(e)), " ", el("span", { class: "mu" }, e.Acao), el("div", { class: "mu corte", title: e.Mensagem }, e.Mensagem), el("div", { class: "mu" }, "Automático, pelo Mais Detect da máquina")))])].sort((a, b) => b[0] - a[0]).slice(0, 8);
  return painel("Últimas ações", el("a", { class: "lk", href: "#acoes" }, "Ver as pedidas"), l.length ? l.map(x => x[1]()) : vazio("Nenhuma ação nesta máquina ainda."));
}
function comportamento(m, n) {
  const med = (t, v, k) => el("div", { class: "med" }, el("div", {}, el("b", {}, t), el("span", {}, pct(v), " ", n && el("span", { class: "mu" }, "normal: " + pct(n[k])))), el("div", { class: "bar" }, el("i", { largura: (v || 0) + "%" })));
  return painel("Comportamento", null, med("CPU", m.Cpu, "Cpu"), med("Memória", m.Ram, "Ram"), med("Disco do Windows", m.Disco, "Disco"),
    el("div", { class: "med" }, !n ? el("span", { class: "mu" }, "O normal desta máquina aparece depois de 3 dias de dados.") : n.Vezes >= 3 ? selo("al", "Envio pela rede " + num(Math.round(n.Vezes)) + " vezes acima do normal") : el("span", { class: "mu" }, "Envio pela rede dentro do normal deste horário")));
}

// ---- todas as ações pedidas
async function telaAcoes(_, primeira, vale) {
  const l = await api("ordens"); if (!vale()) return;
  caminho(["Ações remotas"]);
  const vai = o => o.NoLote ? o.NoLote > (o.Feitas || 0) + (o.Falhas || 0) : !!ANDANDO[o.Estado], and = l.filter(vai), res = l.filter(o => !vai(o));
  if (and.length) daqui(2);
  miolo.replaceChildren(and.length ? painel("Em andamento", el("span", { class: "mu" }, plural(and.length, "ação", "ações")), and.map(o => linhaOrdem(o, true))) : "",
    painel("Ações pedidas pela equipe", el("span", { class: "mu" }, "Guardadas por 1 ano"), res.length ? res.map(o => linhaOrdem(o, true)) : vazio("Nenhuma ação terminada ainda. As ações são pedidas na tela de cada máquina.", el("a", { class: "bt", href: "#maquinas" }, "Ver as máquinas"))));
}
