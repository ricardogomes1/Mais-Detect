"use strict";
// Incidentes: a fila, o caso e as respostas.
const GRINC = { 3: ["cr", "Crítico"], 2: ["al", "Alto"], 1: ["in", "Médio"] };
const seloInc = i => selo(GRINC[i.Grav][0], GRINC[i.Grav][1]);
const tituloInc = i => i.Tipo === "Sinal" ? "Máquina parou de responder" : i.Tipo === "Ransomware" ? "Tentativa de ransomware" : i.Regra ? nomeRegra(i.Regra) : TIPOS[i.Tipo] || i.Tipo;
const donoInc = i => i.Dono || el("span", { class: "mu" }, "Sem dono");
const aberto = i => { const m = Math.max(0, (Date.now() - i.Aberto) / 6e4); return m < 90 ? Math.max(1, Math.round(m)) + " min" : m < 2880 ? Math.round(m / 60) + " h" : Math.round(m / 1440) + " dias"; };
function tabIncidentes(l, fechado) {
  return tabela(["Gravidade", "Incidente", "Responsável", fechado ? "Terminou" : "Aberto há"], l.map(i => ({ ir: "#incidente/" + i.Id, c: [seloInc(i), [el("b", {}, tituloInc(i)), el("div", { class: "mu" }, [i.NomeCliente, i.NomeMaquina + (i.Maquinas > 1 ? " e mais " + num(i.Maquinas - 1) : "")].filter(Boolean).join(", ")), fechado && el("div", { class: "mu corte" }, i.Resultado)], donoInc(i), el("span", { class: "nw" }, fechado ? cheio(i.Fim) : aberto(i))] })));
}
let filtroInc = "";
async function telaIncidentes(_, primeira, vale) {
  const r = await api("incidentes"); if (!vale()) return;
  caminho(["Incidentes"]);
  const conta = { "": r.Abertos.length, sem: r.Abertos.filter(i => !i.Dono).length, meus: r.Abertos.filter(i => i.Dono === r.Eu).length };
  const l = r.Abertos.filter(i => filtroInc === "sem" ? !i.Dono : filtroInc === "meus" ? i.Dono === r.Eu : true);
  const abas = el("span", { class: "fim abas" }, [["", "Todos"], ["sem", "Sem dono"], ["meus", "Meus"]].map(([k, t]) => el("button", { class: filtroInc === k ? "on" : null, "aria-pressed": String(filtroInc === k), onclick: () => { filtroInc = k; refaz(false); } }, t + " " + num(conta[k]))));
  miolo.replaceChildren(el("section", { class: "pn" }, el("div", { class: "cb" }, el("b", {}, "Incidentes para atender"), abas), el("div", { class: "cx" }, l.length ? tabIncidentes(l) : vazio(r.Abertos.length ? "Nenhum incidente neste filtro." : "Nenhum incidente aberto. Alerta ou crítico em qualquer máquina abre um caso aqui."))),
    r.Encerrados.length ? painel("Encerrados", el("span", { class: "mu" }, "Últimos 100"), tabIncidentes(r.Encerrados, true)) : "",
    r.Silencios.length ? painel("Não abrem incidente", el("span", { class: "mu" }, "Escolhido pela equipe ao encerrar um caso"), tabela(["O que", "Máquina", "Escolhido por", ""], r.Silencios.map(s => ({ c: [el("b", {}, tituloInc(s)), s.Nome, [s.Quem, el("div", { class: "mu" }, cheio(s.Quando))], el("button", { class: "lk", onclick: faz(async () => { await api("silencios/" + s.Id, "DELETE", {}); refaz(false); }) }, "Voltar a abrir")] })))) : "");
}

// Passos de cada tipo de caso. Os dois primeiros marcam sozinhos quando a ação acontece.
function passosDe(i) {
  if (i.Tipo === "Sinal") return [["ligada", "Ver se a máquina está ligada e com internet"], ["avisar", "Avisar o cliente"]];
  const l = [["isolar", "Isolar a máquina"]];
  if (ipFora(i.Origem)) l.push(["bloquear", "Bloquear a origem"]);
  const resgate = i.Tipo === "Ransomware" || [24, 25, 26, 73, 77, 83, 84, 85, 89].includes(i.Regra);
  if (resgate || i.Tipo === "Mineracao" || [27, 70, 71, 72, 78, 79, 80, 81, 82, 86, 90, 91, 93, 94, 95, 96, 97, 98, 99, 101, 102, 103, 104, 110, 114].includes(i.Regra)) l.push(["analise", "Fazer uma análise completa"]);
  if (resgate) l.push(["backup", "Conferir os backups"]);
  if ([70, 71, 72, 75, 80].includes(i.Regra)) l.push(["site", "Corrigir a falha do site por onde entraram"]);
  if (i.Usuario) l.push(["senha", "Trocar a senha do usuário"]);
  l.push(["outras", "Conferir as outras máquinas"], ["avisar", "Avisar o cliente"]);
  return l;
}
async function telaIncidente(id, primeira, vale) {
  const r = await api("incidentes/" + encodeURIComponent(id)); if (!vale()) return;
  const i = r.Incidente, m = r.Maquinas.find(x => x.Id === i.Maquina), fim = i.Fim > 0;
  caminho(["Incidentes", "#incidentes"], ["Incidente " + i.Id]);
  if (r.Ordens.some(o => ANDANDO[o.Estado])) daqui(2);
  const muda = async (fazer, x) => { await api("incidentes/" + i.Id, "POST", { Fazer: fazer, ...x }); atualizaAvisos(); daqui(0.1); };
  const feitas = t => r.Ordens.find(o => o.Tipo === t && o.Estado === "Feita");
  const passar = () => {
    const s = el("select", { class: "cp" }, el("option", { value: "" }, "Ninguém, deixar sem dono"), r.Pessoas.map(p => el("option", { value: p }, p + (p === r.Eu ? " (você)" : "")))); s.value = r.Pessoas.find(p => p !== i.Dono && p !== r.Eu) || "";
    janela("Passar o incidente " + i.Id, el("label", {}, "Responsável", s), [{ t: "Cancelar" }, { t: "Passar", c: "p", f: () => muda("dono", { Usuario: s.value }) }]);
  };
  const encerrar = () => {
    const s = el("select", { class: "cp" }, ["Resolvido", "Falso positivo", "Já era esperado"].map(x => el("option", { value: x }, x))), [t, lt] = campo("O que foi feito (opcional)", { maxlength: "1000" }), c = el("input", { type: "checkbox" }), lc = el("label", { class: "lin" }, c, "Não abrir mais incidente de \"" + tituloInc(i) + "\" nesta máquina");
    lc.hidden = true; s.addEventListener("change", () => { lc.hidden = s.value === "Resolvido"; if (lc.hidden) c.checked = false; });
    janela("Encerrar o incidente " + i.Id, el("div", {}, m && m.Isolada > Date.now() && el("p", { class: "faixa" }, m.Nome + " ainda está fora da rede."), el("label", {}, "Como terminou", s), lt, lc), [{ t: "Cancelar" }, { t: "Encerrar incidente", c: "p", f: () => muda("encerrar", { Resultado: s.value, Texto: t.value, Silenciar: c.checked }) }]);
  };
  // linha do tempo, do começo para o fim
  const lt = [...r.Eventos.map(e => [e.Quando, () => { const g = GRAV[e.Gravidade] || GRAV[1], a = agiu(e); return el("div", { class: "e" }, el("time", { title: cheio(e.Quando) }, curto(e.Quando)), el("span", { class: "o " + (a ? "ok" : g[0]) }, ic(a ? "protecao" : g[2], 17)), el("div", {}, el("b", {}, tipo(e)), " ", e.Acao && el("span", { class: "mu" }, e.Acao), el("div", { class: "mu" }, e.Mensagem), el("div", { class: "mu" }, [a && "Automático", r.Maquinas.length > 1 && e.Maquina].filter(Boolean).join(", em ")))); }]),
    ...r.Ordens.map(o => [o.Criada, () => linhaOrdem(o, r.Maquinas.length > 1)]),
    ...r.Notas.map(n => [n.Quando, () => el("div", { class: "e" }, el("time", { title: cheio(n.Quando) }, curto(n.Quando)), el("span", { class: "o in" }, ic("gente", 17)), el("div", {}, el("b", {}, n.Usuario), el("div", { class: "mu" }, n.Texto)))])].sort((a, b) => a[0] - b[0]);
  const nota = el("input", { class: "cp g nota", placeholder: "Escrever uma anotação", "aria-label": "Anotação", maxlength: "1000", onkeydown: ev => { if (ev.key === "Enter") faz(anota)(); } });
  nota.value = (!primeira && miolo.querySelector(".nota")?.value) || "";   // a tela se atualiza sozinha: o que está escrito fica
  const anota = async () => { const t = nota.value.trim(); if (!t) return; nota.value = ""; nota.blur(); try { await muda("nota", { Texto: t }); } catch (e) { nota.value = t; throw e; } };
  const pode = m && m.AoVivo && m.Acoes === 1, fora = m && m.Isolada > Date.now(), conta = (i.Usuario || "").split("\\").pop();
  const b = (n, t, f, c) => el("button", { class: "bt " + (c || ""), disabled: !pode, onclick: f }, ic(n, 17), t);
  const auto = { isolar: feitas("isolar"), bloquear: feitas("bloquearip") || r.Eventos.find(e => e.Origem === i.Origem && /^Bloqueou/.test(e.Acao)), analise: feitas("analise") };
  miolo.replaceChildren(el("div", { class: "tit" }, el("div", {}, el("h1", {}, tituloInc(i)), el("div", { class: "mu" }, [i.NomeCliente, m && "máquina " + m.Nome, "aberto às " + (curto(i.Aberto).includes(":") ? hora(i.Aberto) : cheio(i.Aberto)), i.Dono && "com " + i.Dono].filter(Boolean).join(", "))), seloInc(i), selo(fim ? "ok" : i.Dono ? "in" : "al", fim ? "Encerrado" : i.Dono ? "Em atendimento" : "Sem dono"),
      el("span", { class: "fim" }, fim ? el("button", { class: "bt", onclick: faz(() => muda("reabrir")) }, "Reabrir") : [i.Dono !== r.Eu && el("button", { class: i.Dono ? "bt" : "bt p", onclick: faz(() => muda("dono", { Usuario: r.Eu })) }, "Atender"), i.Dono && el("button", { class: "bt", onclick: passar }, "Passar para outro"), el("button", { class: i.Dono ? "bt p" : "bt", onclick: encerrar }, "Encerrar incidente")])),
    fim ? el("div", { class: "faixa" }, "Encerrado em " + cheio(i.Fim) + ". " + i.Resultado) : "",
    el("div", { class: "c2" }, el("section", { class: "pn" }, el("div", { class: "cb" }, el("b", {}, "O que aconteceu"), el("span", { class: "fim mu" }, i.Alertas > 1 ? num(i.Alertas) + " alertas juntos num caso só" : "1 alerta")), el("div", { class: "cx" }, lt.map(x => x[1]())), el("div", { class: "barra baixo" }, nota, el("button", { class: "bt", onclick: faz(anota) }, "Anotar"))),
      el("div", {}, m && !fim && painel("Responder", el("a", { class: "lk", href: "#maquina/" + m.Id }, "Abrir " + m.Nome), !pode && el("div", { class: "faixa dentro" }, m.AoVivo ? "Esta máquina não aceita ações do SOC. Veja o motivo na tela dela." : "A máquina está sem sinal."), el("div", { class: "ac uma" },
          fora ? b("rede", "Liberar da rede", () => liberar(m), "p") : b("rede", "Isolar da rede", () => isolar(m), "r"), b("x", "Encerrar um programa", () => { ls = {}; location.hash = "#maquina/" + m.Id; }), ipFora(i.Origem) && b("bloqueio", "Bloquear " + i.Origem, () => bloquearIp(m, i.Origem, tituloInc(i) + ", incidente " + i.Id)),
          conta && b("gente", "Desativar conta " + conta, () => desativarConta(m, conta)), b("alvo", "Iniciar análise", () => analisar(m)), b("limpeza", "Iniciar limpeza", () => limpar(m)), b("pasta", "Coletar evidências", () => evidencias(m)))),
        painel("Próximos passos", null, passosDe(i).map(([k, t]) => {
          const p = (i.Passos || {})[k], a = auto[k], c = el("input", { type: "checkbox", disabled: fim || !!a, onchange: faz(() => muda("passo", { Passo: k, Feito: c.checked })) }); c.checked = !!(p || a);
          return el("label", { class: "e passo" }, c, el("span", {}, k === "outras" && r.NoCliente > 1 ? "Conferir as outras " + num(r.NoCliente - 1) + " máquinas do cliente" : t, p ? el("span", { class: "mu" }, " " + p.Quem + ", " + curto(p.Quando)) : a ? el("span", { class: "mu" }, " feito pelo SOC") : ""));
        })),
        r.Maquinas.length > 1 && painel("Máquinas no caso", null, r.Maquinas.map(x => el("div", { class: "kv" }, el("a", { href: "#maquina/" + x.Id }, x.Nome), x.Isolada > Date.now() ? selo("cr", "Fora da rede") : selo(x.AoVivo ? "ok" : "in", x.AoVivo ? "Conectada" : "Sem sinal")))))));
}
