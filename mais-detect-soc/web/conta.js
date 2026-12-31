"use strict";
// O acesso de cada pessoa: entrada, códigos de reserva, Meu acesso e Equipe.

// ---- códigos de reserva
function mostraReservas(l) {
  if (!l || !l.length) return;
  const txt = "Mais Detect SOC, códigos de reserva de " + eu.Nome + "\r\nCada um vale uma vez, no lugar do código do celular. A senha continua sendo pedida.\r\n\r\n" + l.join("\r\n") + "\r\n";
  janela("Guarde os seus códigos de reserva", el("div", {}, el("p", {}, "Se perder o celular, entre com a senha e um destes códigos. Cada um vale uma vez só, e eles não aparecem de novo."), el("div", { class: "cod reservas" }, l.map(c => el("span", {}, c))), el("p", { class: "mu" }, "Guarde fora deste computador e fora do celular.")), [
    { t: "Copiar", f: async () => { try { await navigator.clipboard.writeText(txt); } catch { throw new Error("Não consegui copiar. Selecione os códigos acima."); } return false; } },
    { t: "Baixar", f: async () => { baixar("codigos-de-reserva-" + eu.Nome + ".txt", txt, "text/plain"); return false; } }, { t: "Já guardei", c: "p" }]);
}
const ajudaEntrar = () => janela("Não consegue entrar?", el("div", {}, el("ul", {},
  el("li", {}, el("b", {}, "Perdeu só o celular: "), "digite um código de reserva no lugar do código do celular."),
  el("li", {}, el("b", {}, "Sem código de reserva, ou esqueceu a senha: "), "peça a um administrador do SOC. Em Equipe e acesso, ele usa Refazer acesso e manda um link para você."),
  el("li", {}, el("b", {}, "Você é o único administrador: "), "no servidor do SOC, abra o menu Iniciar e clique em Recuperar acesso do Mais Detect SOC."))), [{ t: "Fechar", c: "p" }]);

// ---- entrar
function telaEntrar() {
  clearInterval(relogio); vez++;
  const [u, lu] = campo("Usuário", { autocomplete: "username", autofocus: true });
  const [s, ls] = campo("Senha", { type: "password", autocomplete: "current-password" });
  const [c, lc] = campo("Código do celular", { autocomplete: "one-time-code", maxlength: "14", placeholder: "Ou um código de reserva" });
  const er = el("div", { class: "er", role: "alert" }), b = el("button", { class: "bt p" }, "Entrar");
  app.replaceChildren(el("div", { class: "porta" }, el("form", { onsubmit: async ev => {
    ev.preventDefault(); b.disabled = true; er.textContent = "";
    const reserva = c.value.replace(/[^a-z0-9]/gi, "").length === 10;
    try { eu = await api("entrar", "POST", { Usuario: u.value.trim(), Senha: s.value, Codigo: c.value }); if (reserva) location.hash = "#acesso"; rota(); }
    catch (e) { er.textContent = e.message; c.value = ""; b.disabled = false; }
  } }, marca(), lu, ls, lc, er, b, el("button", { class: "lk ajuda", type: "button", onclick: ajudaEntrar }, "Não consigo entrar"))));
}
const passoQr = v => [el("p", {}, "Leia o código com um aplicativo autenticador, como o Google ou o Microsoft Authenticator."), v.Qr && el("img", { class: "qr", src: v.Qr, alt: "Código para o aplicativo autenticador" }), el("p", { class: "mu" }, "No aplicativo, use a entrada " + v.Conta + "."), el("p", { class: "mu" }, "Sem câmera? Digite esta chave no aplicativo:"), el("div", { class: "cod" }, v.Segredo)];
async function telaConvite(cod) {
  clearInterval(relogio); vez++;
  let v;
  try { v = await api("convite/ver", "POST", { Convite: cod }); }
  catch (e) { app.replaceChildren(el("div", { class: "porta" }, el("form", {}, marca(), el("p", {}, e.message), el("a", { class: "bt", href: "#geral" }, "Ir para a entrada")))); return; }
  const soSenha = v.Refaz === 1, soCel = v.Refaz === 2;
  const [s, ls] = campo(soCel ? "A sua senha de sempre" : "Crie uma senha (12 caracteres ou mais)", { type: "password", autocomplete: soCel ? "current-password" : "new-password" });
  const [s2, ls2] = campo("Repita a senha", { type: "password", autocomplete: "new-password" });
  const [c, lc] = campo(soSenha ? "Código do celular" : "Código que apareceu no celular", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "7" });
  const er = el("div", { class: "er", role: "alert" }), b = el("button", { class: "bt p" }, soCel ? "Ligar o celular e entrar" : soSenha ? "Trocar a senha e entrar" : "Criar acesso e entrar");
  app.replaceChildren(el("div", { class: "porta" }, el("form", { onsubmit: async ev => {
    ev.preventDefault(); er.textContent = "";
    if (!soCel && s.value !== s2.value) { er.textContent = "As senhas estão diferentes."; return; }
    b.disabled = true;
    try { eu = await api("convite/usar", "POST", { Convite: cod, Senha: s.value, Codigo: c.value }); history.replaceState(null, "", "#geral"); await rota(); mostraReservas(eu && eu.Novas); }
    catch (e) { er.textContent = e.message; c.value = ""; b.disabled = false; }
  } }, marca(), el("p", {}, "Olá, ", el("b", {}, v.Usuario), soSenha ? ". Crie uma senha nova. O celular continua o mesmo." : soCel ? ". Ligue o celular novo. A senha continua a mesma." : ". Ligue o celular e crie a sua senha."), soSenha ? "" : passoQr(v), ls, soCel ? "" : ls2, lc, er, b)));
}

// ---- meu acesso
async function telaAcesso(_, primeira, vale) {
  eu = { ...eu, ...await api("eu") }; if (!vale()) return;
  caminho(["Meu acesso"]);
  const cod = (rot, a) => campo(rot, { autocomplete: "one-time-code", maxlength: "14", ...a }), senha = () => campo("Senha atual", { type: "password", autocomplete: "current-password" });
  const trocaSenha = () => {
    const [a, la] = senha(), [n, ln] = campo("Senha nova (12 caracteres ou mais)", { type: "password", autocomplete: "new-password" }), [n2, ln2] = campo("Repita a senha nova", { type: "password", autocomplete: "new-password" }), [c, lc] = cod("Código do celular");
    janela("Trocar a senha", el("div", {}, la, ln, ln2, lc), [{ t: "Cancelar" }, { t: "Trocar a senha", c: "p", f: async () => { if (n.value !== n2.value) throw new Error("As senhas estão diferentes."); await api("eu/senha", "POST", { Atual: a.value, Nova: n.value, Codigo: c.value }); setTimeout(() => janela("Senha trocada", el("p", {}, "Se o SOC estava aberto em outro lugar com o seu usuário, lá ele pede para entrar de novo."), [{ t: "Fechar", c: "p" }]), 50); } }]);
  };
  const trocaCel = () => {
    const [a, la] = senha(), [c, lc] = cod("Código do celular atual, ou um código de reserva");
    janela("Trocar o celular", el("div", {}, el("p", {}, "O celular atual só para de valer depois que o novo for confirmado."), la, lc), [{ t: "Cancelar" }, { t: "Continuar", c: "p", f: async () => {
      const v = await api("eu/celular", "POST", { Atual: a.value, Codigo: c.value }), [k, lk] = cod("Código que apareceu no celular novo", { inputmode: "numeric", maxlength: "7" });
      setTimeout(() => { janela("Ligue o celular novo", el("div", {}, passoQr(v), lk), [{ t: "Cancelar" }, { t: "Confirmar", c: "p", f: async () => { const r = await api("eu/celular/novo", "POST", { Codigo: k.value }); rota(); setTimeout(() => mostraReservas(r.Reservas), 50); } }]); k.focus(); }, 50);
    } }]);
  };
  const gera = () => {
    const [a, la] = senha(), [c, lc] = cod("Código do celular");
    janela("Gerar códigos de reserva", el("div", {}, eu.Reservas > 0 && el("p", {}, "Os códigos antigos param de valer."), la, lc), [{ t: "Cancelar" }, { t: "Gerar códigos", c: "p", f: async () => { const r = await api("eu/reservas", "POST", { Atual: a.value, Codigo: c.value }); rota(); setTimeout(() => mostraReservas(r.Reservas), 50); } }]);
  };
  const p = (t, d, b, f, forte) => el("div", { class: "e acesso" }, el("div", {}, el("b", {}, t), el("div", { class: "mu" }, d)), el("button", { class: forte ? "bt p" : "bt", onclick: f }, b));
  miolo.replaceChildren(painel("Meu acesso", el("span", { class: "mu" }, eu.Nome + ", " + (eu.Admin ? "administrador" : "analista")),
    p("Senha", "Pede a senha atual e o código do celular.", "Trocar a senha", trocaSenha),
    p("Celular", "Trocou de aparelho ou perdeu o antigo? Ligue o novo aqui.", "Trocar o celular", trocaCel),
    p("Códigos de reserva", eu.Reservas ? (eu.Reservas === 1 ? "Resta 1 código." : "Restam " + num(eu.Reservas) + " códigos.") + " Cada um entra uma vez no lugar do celular." : "Você não tem nenhum. Sem eles, quem perde o celular depende de outra pessoa para entrar.", eu.Reservas ? "Gerar novos" : "Gerar códigos", gera, !eu.Reservas)));
}
const avisoReserva = () => eu.Reservas === 0 ? el("div", { class: "faixa ln" }, el("span", {}, "Você ainda não tem códigos de reserva. Eles são o jeito de entrar se perder o celular."), el("span", { class: "fim" }, el("a", { class: "bt", href: "#acesso" }, "Gerar agora"))) : "";

// ---- equipe
function mostraConvite(nome, r) {
  const link = r.Base + "/#convite=" + r.Convite;
  janela("Link para " + nome, el("div", {}, el("p", {}, "Mande este link só para a pessoa. Vale 48 horas e uma vez só."), el("div", { class: "cod" }, link), el("p", { class: "mu" }, "Ela precisa abrir em um computador da mesma rede deste servidor. Na primeira vez, o navegador avisa que não conhece o certificado do SOC: é esperado.")), [{ t: "Copiar link", f: async () => { try { await navigator.clipboard.writeText(link); } catch { throw new Error("Não consegui copiar. Selecione o link acima."); } return false; } }, { t: "Pronto", c: "p" }]);
}
async function telaEquipe(_, primeira, vale) {
  const r = await api("equipe"); if (!vale()) return;
  caminho(["Equipe e acesso"]);
  const novo = () => {
    const [n, ln] = campo("Usuário", { maxlength: "60" }), a = el("input", { type: "checkbox" });
    janela("Convidar pessoa", el("div", {}, ln, el("label", { class: "lin" }, a, "Administrador: cadastra clientes, liga máquinas e cuida da equipe")), [{ t: "Cancelar" }, { t: "Gerar convite", c: "p", f: async () => { const c = await api("equipe", "POST", { Nome: n.value, Admin: a.checked }); rota(); setTimeout(() => mostraConvite(n.value.trim(), c), 50); } }]);
  };
  const refazer = p => {
    const ops = [[0, "A senha e o celular"], [2, "Só o celular", "a senha continua a mesma e é pedida"], [1, "Só a senha", "o celular continua o mesmo e é pedido"]].map(([v, t, d], k) => { const i = el("input", { type: "radio", name: "refaz", value: v }); i.checked = !k; return [i, el("label", { class: "lin" }, i, el("span", {}, el("b", {}, t), d && el("span", { class: "mu" }, " " + d)))]; });
    const novoConvite = p.Pendente && !p.Refaz;
    janela((novoConvite ? "Novo convite para " : "Refazer o acesso de ") + p.Nome, el("div", {}, novoConvite ? el("p", {}, "O link anterior para de valer.") : [el("p", {}, "O que a pessoa perdeu?"), ops.map(o => o[1]), el("p", { class: "mu" }, "O que ela perdeu para de valer agora, e o SOC aberto com esse usuário fecha.")]), [{ t: "Cancelar" }, { t: "Gerar link", c: "p", f: async () => { const c = await api("equipe/" + p.Id + "/convite", "POST", { Refaz: novoConvite ? 0 : Number(ops.find(o => o[0].checked)[0].value) }); rota(); setTimeout(() => mostraConvite(p.Nome, c), 50); } }]);
  };
  const papel = p => janela(p.Admin ? "Tornar " + p.Nome + " analista?" : "Tornar " + p.Nome + " administrador?", el("p", {}, p.Admin ? "A pessoa continua atendendo incidentes e agindo nas máquinas, mas deixa de cuidar de clientes, equipe e sistema." : "A pessoa passa a cadastrar clientes, cuidar da equipe e mudar o sistema."), [{ t: "Cancelar" }, { t: "Mudar", c: "p", f: async () => { await api("equipe/" + p.Id + "/papel", "POST", { Admin: !p.Admin }); rota(); } }]);
  const excluir = p => janela("Excluir o acesso de " + p.Nome + "?", el("p", {}, "A pessoa sai do SOC agora."), [{ t: "Cancelar" }, { t: "Excluir", c: "r", f: async () => { await api("equipe/" + p.Id, "DELETE", {}); rota(); } }]);
  const estado = p => p.Pendente ? selo(p.Vencido ? "cr" : "al", p.Vencido ? "Link vencido" : p.Refaz ? "Refazendo o acesso" : "Convite pendente") : cheio(p.Entrou);
  const adms = r.Pessoas.filter(p => p.Admin && !p.Pendente).length;
  miolo.replaceChildren(adms < 2 ? el("div", { class: "faixa" }, "Só há um administrador. Convide mais um: se um perder a senha ou o celular, o outro refaz o acesso dele.") : "",
    painel("Equipe", el("button", { class: "bt p", onclick: novo }, "Convidar pessoa"), tabela(["Usuário", "Papel", "Última entrada", "Códigos de reserva", ""], r.Pessoas.map(p => ({ c: [el("b", {}, p.Nome), p.Admin ? "Administrador" : "Analista", estado(p), p.Reservas ? num(p.Reservas) : selo("al", "Nenhum"), p.Id === r.Eu ? el("a", { class: "bt", href: "#acesso" }, "Meu acesso") : el("span", { class: "fim" },
      el("button", { class: "bt", onclick: () => refazer(p) }, p.Pendente && !p.Refaz ? "Novo convite" : "Refazer acesso"), el("button", { class: "bt", onclick: () => papel(p) }, "Mudar papel"), el("button", { class: "bt", onclick: () => excluir(p) }, "Excluir"))] })))),
    painel("Quem fez o quê", el("span", { class: "mu" }, "Últimos 100 registros"), tabela(["Quando", "Usuário", "O que fez", "De onde"], r.Historico.map(h => ({ c: [el("span", { class: "nw" }, cheio(h.Quando)), h.Usuario, h.Texto, el("span", { class: "mu" }, h.Ip)] })))));
}
