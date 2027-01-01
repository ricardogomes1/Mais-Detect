"use strict";
// Telas que olham muitas máquinas: IPs bloqueados, Regras, Buscar nos logs e Relatórios.

// ---- a mesma ação em várias máquinas
async function pedirVarias(a) {
  const cs = await api("clientes"), conf = (await api("avisos").catch(() => ({}))).Confirmado;
  const q = el("select", { class: "cp" }, el("option", { value: "0" }, "Todos os clientes, " + plural(cs.reduce((n, c) => n + c.Maquinas, 0), "máquina", "máquinas")), cs.map(c => el("option", { value: c.Id }, c.Nome + ", " + plural(c.Maquinas, "máquina", "máquinas")))); q.value = a.cliente || "0";
  const [mo, lmo] = campo("Motivo", { maxlength: "300", placeholder: "Fica no registro da ação" }), [co, lco] = campo("Código do seu celular", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "7", class: "cp codigo" });
  const pede = () => { lco.hidden = conf && !(a.sempre && a.sempre()); }; pede(); if (a.sempre) a.corpo.addEventListener("change", pede);
  const d = janela(a.titulo, el("div", {}, a.itens && el("ul", {}, a.itens.map(i => el("li", {}, i))), a.corpo, !a.maquinas && el("label", {}, "Onde", q), lmo, lco), [{ t: "Cancelar" }, { t: a.botao, c: a.classe || "p", i: ICORDEM[a.tipo], f: async () => {
    const par = a.par(), ms = a.maquinas ? a.maquinas() : [];
    if (mo.value.trim().length < 3) { mo.focus(); throw new Error("Escreva o motivo."); }
    if (!lco.hidden && !co.value.trim()) { co.focus(); throw new Error("Digite o código que aparece agora no celular."); }
    let r;
    try { r = await api("varias", "POST", { Tipo: a.tipo, Par: par, Motivo: mo.value, Codigo: lco.hidden ? "" : co.value, Maquinas: ms, Cliente: a.maquinas ? 0 : Number(q.value) }); }
    catch (e) { if (/ódigo/.test(e.message)) { lco.hidden = false; co.value = ""; co.focus(); } throw e; }
    atualizaAvisos();
    setTimeout(() => janela("Pedido enviado", el("div", {}, el("p", {}, "A ordem foi para " + plural(r.Pedidas, "máquina", "máquinas") + "."), r.Fora > 0 && el("p", {}, plural(r.Fora, "máquina ficou", "máquinas ficaram") + " de fora: sem sinal, com a versão antiga ou sem aceitar ações do SOC. Repita o pedido quando voltarem.")), [{ t: "Ver o andamento", f: async () => { verLote(r.Lote); } }, { t: "Fechar", c: "p" }]), 60);
  } }]);
  if (a.larga) d.classList.add("larga");
  (a.foco || mo).focus();
}
async function verLote(id) {
  const l = await api("ordens?lote=" + id); if (!l.length) return;
  const falta = l.filter(o => ANDANDO[o.Estado]).length;
  janela(l[0].Titulo, el("div", {}, el("p", { class: "mu" }, "Pedida por " + l[0].Usuario + " em " + cheio(l[0].Criada) + ". Motivo: " + l[0].Motivo), el("div", { class: "cx rola" }, tabela(["Máquina", "Situação", ""], l.sort((a, b) => (a.Estado === "Feita") - (b.Estado === "Feita") || (a.NomeMaquina || "").localeCompare(b.NomeMaquina || "")).map(o => ({ c: [[el("b", {}, o.NomeMaquina || "máquina excluída"), el("div", { class: "mu" }, o.Cliente)], seloOrdem(o), el("span", { class: "mu" }, o.Texto)] }))))), [falta > 0 && { t: "Atualizar", f: async () => { verLote(id); } }, { t: "Fechar", c: "p" }].filter(Boolean)).classList.add("larga");
}

// ---- IPs bloqueados
let diasIp = "1", filtroIp = "", todosIp = false;
async function telaIps(_, primeira, vale) {
  const r = await api("ips?dias=" + diasIp); if (!vale()) return;
  caminho(["IPs bloqueados"]);
  if (primeira) { filtroIp = ""; todosIp = false; }
  if (r.Pedidos.some(o => ANDANDO[o.Estado])) daqui(3);
  const per = el("select", { class: "cp", "aria-label": "Período", onchange: () => { diasIp = per.value; per.blur(); refaz(false); } }, [["1", "24 horas"], ["7", "7 dias"], ["30", "30 dias"]].map(x => el("option", { value: x[0] }, x[1]))); per.value = diasIp;
  const bloq = ip => { const [i, li] = campo("IP", { maxlength: "45", placeholder: "Exemplo: 185.10.20.30" }); i.value = ip || ""; const p = el("select", { class: "cp" }, PRAZOS.map(x => el("option", { value: x[0] }, x[1]))); p.value = 168; pedirVarias({ tipo: "bloquearip", titulo: ip ? "Bloquear " + ip + " em mais máquinas" : "Bloquear um IP", corpo: el("div", {}, li, el("label", {}, "Por quanto tempo", p)), foco: ip ? null : i, par: () => ({ Ip: i.value.trim(), Horas: Number(p.value) }), botao: "Bloquear IP" }); };
  const solta = ip => pedirVarias({ tipo: "desbloquearip", titulo: "Desbloquear " + ip, itens: ["Vale onde ele estiver bloqueado. Se voltar a atacar, o Mais Detect bloqueia de novo."], par: () => ({ Ip: ip }), botao: "Desbloquear" });
  const corpo = el("div", { class: "cx" });
  const pinta = () => {
    const f = filtroIp.toLowerCase(), l = r.Automaticos.filter(x => !f || [x.Ip, x.Nome, x.Cliente].some(v => v.toLowerCase().includes(f))), v = l.slice(0, todosIp ? 1000 : 50);
    corpo.replaceChildren(v.length ? tabela(["IP", "Onde", "Motivo", "Último", ""], v.map(x => ({ c: [[el("b", { class: "nw" }, x.Ip), x.Vezes > 1 && el("div", { class: "mu" }, plural(x.Vezes, "vez", "vezes"))], x.Maquinas > 1 ? plural(x.Maquinas, "máquina", "máquinas") : [el("a", { href: "#maquina/" + x.UmaMaquina }, x.Nome), el("div", { class: "mu" }, x.Cliente)], el("span", { class: "mu corte", title: x.Motivo }, x.Motivo), el("span", { class: "nw" }, cheio(x.Ultimo)), el("div", { class: "nw" }, el("button", { class: "lk", onclick: () => bloq(x.Ip) }, "Bloquear em mais"), el("br"), el("button", { class: "lk", onclick: () => solta(x.Ip) }, "Desbloquear"))] }))) : vazio(f ? "Nenhum IP com esse texto." : "Nenhum bloqueio neste período."), l.length > v.length ? el("div", { class: "vazio" }, el("button", { class: "bt", onclick: () => { todosIp = true; pinta(); } }, "Mostrar os " + num(l.length))) : "");
  };
  pinta(); const b = el("input", { class: "cp g", placeholder: "Procurar IP, máquina ou cliente", "aria-label": "Procurar IP", oninput: ev => { filtroIp = ev.target.value; pinta(); } }); b.value = filtroIp;
  miolo.replaceChildren(el("div", { class: "filtros" }, b, per, el("button", { class: "bt p", onclick: () => bloq() }, ic("bloqueio", 17), "Bloquear um IP")),
    r.Pedidos.length ? painel("Pedidos pela equipe", null, r.Pedidos.slice(0, 8).map(o => linhaOrdem(o, true))) : "",
    el("section", { class: "pn" }, el("div", { class: "cb" }, el("b", {}, "Bloqueados pelo Mais Detect"), el("span", { class: "fim mu" }, r.Automaticos.length >= 1000 ? "os 1.000 mais recentes" : plural(r.Automaticos.length, "IP", "IPs"))), corpo));
}

// ---- regras
const LETRA = { A: ["ok", "Ativado"], O: ["in", "Observar"], D: ["al", "Desligado"] };
let cliRegra = "", filtroRegra = "";
async function telaRegras(_, primeira, vale) {
  const [r, cs] = await Promise.all([api("regras" + (cliRegra ? "?cliente=" + cliRegra : "")), api("clientes")]); if (!vale()) return;
  caminho(["Regras"]);
  const sabe = r.Maquinas.filter(m => m.Regras);
  const s = el("select", { class: "cp", "aria-label": "Cliente", onchange: () => { cliRegra = s.value; s.blur(); refaz(false); } }, el("option", { value: "" }, "Todos os clientes"), cs.map(c => el("option", { value: c.Id }, c.Nome))); s.value = cliRegra;
  // Máquina com Mais Detect mais novo que o SOC pode ter regras sem nome aqui: aparecem pelo número.
  // A numeração tem buracos: número sem nome só aparece se alguma máquina informar essa regra.
  const quantas = sabe.reduce((n, m) => Math.max(n, m.Regras.length), Math.max(...Object.keys(REGRAS)));
  const cx = el("div"), pinta = () => {
    const f = filtroRegra.trim().toLowerCase(), linhas = [];
    for (let n = 1; n <= quantas; n++) {
      if (f && String(n) !== f && !(nomeRegra(n) + " " + (FAZ[n] || "")).toLowerCase().includes(f)) continue;
      const c = { A: 0, O: 0, D: 0 }; sabe.forEach(m => { const x = m.Regras[n - 1]; if (c[x] != null) c[x]++; });
      if (!REGRAS[n] && !(c.A + c.O + c.D)) continue;
      const t = c.A + c.O + c.D, sem = sabe.length - t;
      linhas.push({ c: [el("span", { class: "mu nw" }, n), [el("b", {}, nomeRegra(n)), FAZ[n] && el("div", { class: "mu" }, FAZ[n])], [t ? el("div", { class: "nw" }, ["A", "O", "D"].filter(k => c[k]).map(k => [selo(LETRA[k][0], c[k] === t ? LETRA[k][1] : LETRA[k][1] + " em " + num(c[k])), " "])) : el("span", { class: "mu" }, "–"), sem > 0 && el("div", { class: "mu" }, t ? plural(sem, "máquina ainda não tem", "máquinas ainda não têm") : "Precisa atualizar o Mais Detect")], num(r.Vezes[n] || 0), el("button", { class: "lk", disabled: !t, onclick: () => mudaRegra(n, sabe) }, "Mudar")] });
    }
    cx.replaceChildren(linhas.length ? tabela(["Nº", "Regra e o que faz", "Como está", "Avisos em 7 dias", ""], linhas) : vazio("Nenhuma regra com esse texto."));
  };
  const velho = miolo.querySelector("input.busca"), foco = velho && document.activeElement === velho, pos = velho && velho.selectionStart;
  if (primeira) filtroRegra = "";
  pinta();
  const busca = el("input", { class: "cp g busca", placeholder: "Procurar regra pelo nome ou número", "aria-label": "Procurar regra", oninput: ev => { filtroRegra = ev.target.value; pinta(); } }); busca.value = filtroRegra;
  miolo.replaceChildren(el("div", { class: "filtros" }, busca, s), sabe.length < r.Maquinas.length ? el("div", { class: "faixa" }, sabe.length ? plural(r.Maquinas.length - sabe.length, "máquina ainda não informou", "máquinas ainda não informaram") + " as regras: precisa do Mais Detect 0.28.0." : "As regras aparecem quando as máquinas tiverem o Mais Detect 0.28.0.") : "",
    painel("Regras de detecção", el("span", { class: "mu" }, "Ativado age, Observar só avisa"), cx));
  if (foco) { busca.focus(); busca.setSelectionRange(pos, pos); }
}
function mudaRegra(n, ms) {
  const e = el("select", { class: "cp" }, [["Ativado", "Ativado: avisa e age, quando a regra prevê ação"], ["Observar", "Observar: só avisa"], ["Desligado", "Desligado"]].map(x => el("option", { value: x[0] }, x[1])));
  const cx = ms.filter(m => LETRA[m.Regras[n - 1]]).sort((a, b) => a.Cliente.localeCompare(b.Cliente) || a.Nome.localeCompare(b.Nome)).map(m => { const i = el("input", { type: "checkbox", "aria-label": m.Nome, disabled: !m.Pode }); i.checked = m.Pode; return [m, i]; });
  const todas = el("input", { type: "checkbox", "aria-label": "Marcar todas", onchange: () => cx.forEach(x => { if (!x[1].disabled) x[1].checked = todas.checked; }) }); todas.checked = true;
  pedirVarias({ tipo: "regra", larga: true, titulo: nomeRegra(n) + (REGRAS[n] ? " (regra " + n + ")" : ""), corpo: el("div", {}, el("label", {}, "Como deve ficar", e), el("div", { class: "cx rola" }, tabela([todas, "Máquina", "Cliente", "Hoje"], cx.map(([m, i]) => ({ c: [i, el("b", {}, m.Nome), m.Cliente, [selo(...LETRA[m.Regras[n - 1]]), !m.Pode && el("span", { class: "mu" }, " não recebe agora")]] }))))),
    maquinas: () => { const l = cx.filter(x => x[1].checked).map(x => x[0].Id); if (!l.length) throw new Error("Marque pelo menos uma máquina."); return l; }, par: () => ({ Regra: n, Estagio: e.value }), sempre: () => e.value === "Desligado", botao: "Mudar a regra" });
}

// ---- buscar nos logs: a pergunta vai na hora até as máquinas, onde está o registro completo
let buscaLog = null;
const GRTXT = { Critico: 3, Alerta: 2 };
function planilha(nome, cab, linhas) {
  // Texto que começa com = + - @ vira fórmula no Excel: ganha um apóstrofo na frente.
  const c = v => { let t = String(v ?? "").replace(/\s+/g, " "); if (/^[=+\-@]/.test(t)) t = "'" + t; return '"' + t.replace(/"/g, '""') + '"'; };
  baixar(nome + ".csv", "\ufeff" + [cab, ...linhas].map(l => l.map(c).join(";")).join("\r\n"), "text/csv");
}
async function telaLogs(id, primeira, vale) {
  const ms = await api("maquinas"); if (!vale()) return;
  caminho(["Buscar nos logs"]);
  const vao = ms.filter(m => m.AoVivo && m.Acoes === 1), cs = [...new Map(vao.map(m => [m.Cliente, m.NomeCliente]))].sort((a, b) => a[1].localeCompare(b[1]));
  const onde = el("select", { class: "cp", "aria-label": "Onde" }, cs.map(c => el("option", { value: "c" + c[0] }, c[1] + ": todas as conectadas")), vao.sort((a, b) => a.Nome.localeCompare(b.Nome)).map(m => el("option", { value: "m" + m.Id }, m.Nome + ", " + m.NomeCliente)));
  if (id) onde.value = "m" + id;
  const dias = el("select", { class: "cp", "aria-label": "Período" }, [["1", "Hoje"], ["7", "7 dias"], ["30", "30 dias"], ["90", "90 dias"]].map(x => el("option", { value: x[0] }, x[1]))); dias.value = "7";
  const texto = el("input", { class: "cp g", maxlength: "100", placeholder: "IP, usuário, programa ou qualquer texto", "aria-label": "O que procurar", onkeydown: ev => { if (ev.key === "Enter") vai(); } });
  const saida = el("div"), bot = el("button", { class: "bt p", onclick: () => vai() }, "Buscar");
  const vai = async () => {
    const alvo = vao.filter(m => onde.value === "m" + m.Id || onde.value === "c" + m.Cliente).slice(0, 50), minha = buscaLog = {}; let feitas = 0; const itens = [], erros = []; let total = 0;
    if (!alvo.length) return;
    bot.disabled = true; const ok = () => buscaLog === minha && vale();
    const anda = () => saida.replaceChildren(el("p", { class: "vazio" }, "Procurando em " + plural(alvo.length, "máquina", "máquinas") + "... " + num(feitas) + " já respondeu" + (feitas === 1 ? "" : "ram")));
    anda(); const fila = [...alvo];
    await Promise.all(Array.from({ length: 5 }, async () => {
      for (let m; ok() && (m = fila.shift());) {
        try { const [d] = await consultar(m.Id, "logs", { Texto: texto.value.trim(), Dias: Number(dias.value) }, ok); if (d) { total += d.Total; for (const x of [].concat(d.Itens || [])) itens.push({ ...x, m }); } } catch (e) { erros.push(m.Nome + ": " + e.message); }
        feitas++; if (ok()) anda();
      }
    }));
    bot.disabled = false; if (!ok()) return;
    itens.sort((a, b) => Date.parse(b.Quando) - Date.parse(a.Quando));
    const nomeTipo = x => x.Regra ? (REGRAS[x.Regra] || "Regra") + " (regra " + x.Regra + ")" : TIPOS[x.Tipo] || x.Tipo;
    saida.replaceChildren(erros.length ? el("div", { class: "faixa" }, "Sem resposta de " + plural(erros.length, "máquina", "máquinas") + ". " + erros.slice(0, 3).join(" ")) : "", painel(total > itens.length ? num(total) + " registros, os " + num(itens.length) + " mais recentes" : plural(itens.length, "registro", "registros"), itens.length > 0 && el("button", { class: "bt", onclick: () => planilha("logs", ["Quando", "Cliente", "Máquina", "Gravidade", "Tipo", "Ação", "Mensagem", "Origem", "Usuário"], itens.map(x => [cheio(Date.parse(x.Quando)), x.m.NomeCliente, x.m.Nome, x.Gravidade, nomeTipo(x), x.Acao, x.Mensagem, x.Origem, x.Usuario])) }, "Baixar planilha"),
      itens.length ? tabela(["Quando", "Gravidade", "O que houve", "Origem e usuário", "Máquina"], itens.slice(0, 500).map(x => { const g = GRAV[GRTXT[x.Gravidade] || 1]; return { c: [el("span", { class: "nw" }, cheio(Date.parse(x.Quando))), selo(g[0], g[1]), [el("b", {}, nomeTipo(x)), " ", x.Acao && el("span", { class: "mu" }, x.Acao), el("div", { class: "mu" }, x.Mensagem)], el("span", { class: "mu" }, [x.Origem, x.Usuario].filter(Boolean).join(", ")), el("a", { class: "nw", href: "#maquina/" + x.m.Id }, x.m.Nome)] }; })) : vazio("Nada encontrado com esse texto nesse período.")));
  };
  miolo.replaceChildren(el("div", { class: "filtros" }, texto, onde, dias, bot), vao.length ? saida : vazio("Nenhuma máquina conectada aceitando ações do SOC. A busca pergunta direto a elas."));
  if (vao.length) saida.append(vazio("A busca vai na hora até as máquinas, que guardam o registro completo por 90 dias. O que já chegou ao SOC está em Eventos ao vivo."));
  texto.focus();
}

// ---- relatórios
async function telaRelatorios(_, primeira, vale) {
  const cs = await api("clientes"); if (!vale()) return;
  caminho(["Relatórios"]);
  if (!cs.length) { miolo.replaceChildren(vazio("Cadastre um cliente primeiro.")); return; }
  const iso = d => d.getFullYear() + "-" + dois(d.getMonth() + 1) + "-" + dois(d.getDate()), h = new Date(), mes = n => new Date(h.getFullYear(), h.getMonth() + n, 1);
  const c = el("select", { class: "cp", "aria-label": "Cliente" }, cs.map(x => el("option", { value: x.Id }, x.Nome))), de = el("input", { type: "date", class: "cp", "aria-label": "De" }), ate = el("input", { type: "date", class: "cp", "aria-label": "Até" });
  const p = el("select", { class: "cp", "aria-label": "Período", onchange: () => { const [a, b] = { mes: [mes(0), h], passado: [mes(-1), new Date(h.getFullYear(), h.getMonth(), 0)], sete: [new Date(h - 6 * 864e5), h] }[p.value] || []; if (a) { de.value = iso(a); ate.value = iso(b); } de.hidden = ate.hidden = !!a; } }, [["mes", "Este mês"], ["passado", "Mês passado"], ["sete", "Últimos 7 dias"], ["outro", "Outro período"]].map(x => el("option", { value: x[0] }, x[1])));
  p.dispatchEvent(new Event("change"));
  const saida = el("div", { class: "relatorio" }), imp = el("button", { class: "bt", hidden: true, onclick: () => print() }, "Imprimir ou salvar em PDF");
  const gera = el("button", { class: "bt p", onclick: async () => { gera.disabled = true; try { const r = await api("relatorio?" + new URLSearchParams({ cliente: c.value, de: de.value, ate: ate.value })); if (vale()) { saida.replaceChildren(relatorio(r, de.value, ate.value)); imp.hidden = false; } } catch (e) { saida.replaceChildren(vazio(e.message)); } gera.disabled = false; } }, "Gerar relatório");
  miolo.replaceChildren(el("div", { class: "filtros" }, c, p, de, ate, gera, imp), saida);
  saida.append(vazio("Escolha o cliente e o período. O relatório junta bloqueios, incidentes, ações da equipe e a situação de cada máquina."));
}
function barras(ds) {
  const L = 700, A = 170, mx = Math.max(1, ...ds.map(d => d.Bloqueios)), w = (L - 44) / ds.length, g = svg("svg", { viewBox: `0 0 ${L} ${A}`, role: "img", "aria-label": "Bloqueios por dia" });
  for (const v of [0, mx]) { const y = 10 + (A - 36) * (1 - v / mx), t = svg("text", { x: 0, y: y + 4 }); t.textContent = num(v); g.append(svg("line", { x1: 44, x2: L, y1: y, y2: y }), t); }
  ds.forEach((d, i) => { const a = (A - 36) * d.Bloqueios / mx, x = 44 + i * w, r = svg("rect", { x: x + w * .15, y: 10 + A - 36 - a, width: w * .7, height: a, rx: Math.min(3, w * .2) }), t = svg("title", {}); t.textContent = d.Dia.split("-").reverse().slice(0, 2).join("/") + ": " + plural(d.Bloqueios, "bloqueio", "bloqueios"); r.append(t); g.append(r); if (i % Math.ceil(ds.length / 8) === 0) { const e = svg("text", { x, y: A - 6 }); e.textContent = d.Dia.split("-").reverse().slice(0, 2).join("/"); g.append(e); } });
  return el("div", { class: "graf barrasg" }, g);
}
function relatorio(r, de, ate) {
  const dt = s => s.split("-").reverse().join("/"), soma = k => r.Dias.reduce((n, d) => n + d[k], 0), kp = (t, v, s) => el("div", {}, el("span", { class: "mu" }, t), el("strong", {}, num(v)), el("span", { class: "mu" }, s));
  const enc = r.Incidentes.filter(i => i.Fim), med = enc.length ? enc.reduce((n, i) => n + i.Fim - i.Aberto, 0) / enc.length : 0, nome = e => e.Regra ? nomeRegra(e.Regra) : TIPOS[e.Tipo] || e.Tipo;
  return el("div", {}, el("div", { class: "tit" }, el("div", {}, el("h1", {}, r.Cliente), el("div", { class: "mu" }, "Relatório de segurança, de " + dt(de) + " a " + dt(ate) + ". Gerado em " + cheio(r.Feito) + ".")), el("img", { class: "logor", src: "logo.png", alt: "" })),
    painel("Resumo", null, el("div", { class: "k" }, kp("Ataques bloqueados", soma("Bloqueios"), "sozinho, pelo Mais Detect"), kp("Alertas", soma("Alertas") + soma("Criticos"), plural(soma("Criticos"), "crítico", "críticos")), kp("Incidentes", r.Incidentes.length, enc.length ? plural(enc.length, "encerrado", "encerrados") + ", em média em " + levou(med) : "nenhum encerrado"), kp("Ações da equipe", r.Ordens.length, "feitas à distância"))),
    painel("Bloqueios por dia", null, barras(r.Dias)),
    r.Tipos.length ? painel("O que mais apareceu", null, tabela(["O que", "Vezes"], r.Tipos.map(t => ({ c: [nome(t), num(t.Vezes)] })))) : "",
    painel("Incidentes", null, r.Incidentes.length ? tabela(["Gravidade", "Incidente", "Aberto", "Como terminou"], r.Incidentes.map(i => ({ c: [seloInc(i), [el("b", {}, tituloInc(i)), el("div", { class: "mu" }, i.NomeMaquina)], el("span", { class: "nw" }, cheio(i.Aberto)), i.Fim ? i.Resultado : "Em aberto"] }))) : vazio("Nenhum incidente no período.")),
    r.Ordens.length ? painel("Ações da equipe", null, tabela(["Quando", "Ação", "Máquina", "Motivo"], r.Ordens.map(o => ({ c: [el("span", { class: "nw" }, cheio(o.Criada)), el("b", {}, o.Titulo), o.NomeMaquina, el("span", { class: "mu" }, o.Motivo)] })))) : "",
    painel("Máquinas", el("span", { class: "mu" }, "Situação de hoje"), r.Maquinas.length ? tabela(["Máquina", "Pontuação", "Itens críticos", "Alertas", "Situação"], r.Maquinas.sort((a, b) => a.Nome.localeCompare(b.Nome)).map(m => ({ c: [[el("b", {}, m.Nome), el("div", { class: "mu" }, m.SO)], m.TemEstado ? num(m.Pontuacao) : "–", num(m.Criticos), num(m.Alertas), m.AoVivo ? "Conectada" : "Sem sinal " + ha(m.Ultimo)] }))) : vazio("Nenhuma máquina.")));
}
