// Mais Detect - janela propria: telas Recomendacoes e Implantacao em rede.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace MaisDetect {
public partial class Painel {
    // Painel com selo e texto ao lado do titulo e um botao a direita
    static Border PainelCab(string tit, UIElement dir, UIElement corpo, params UIElement[] junto) {
        var p = Ui.Painel(Ui.T(tit, 15, "tx", true), dir, corpo); var cab = (DockPanel)((DockPanel)p.Child).Children[0]; cab.LastChildFill = false; int n = 1; if (dir != null) { cab.Children.Remove(dir); DockPanel.SetDock(dir, Dock.Right); cab.Children.Insert(0, dir); n = 2; }
        foreach (var j in junto) if (j != null) { ((FrameworkElement)j).Margin = new Thickness(0, 0, 9, 0); ((FrameworkElement)j).VerticalAlignment = VerticalAlignment.Center; cab.Children.Insert(n++, j); var tj = j as TextBlock; if (tj != null) { tj.TextWrapping = TextWrapping.NoWrap; tj.TextTrimming = TextTrimming.CharacterEllipsis; } }
        return p;
    }
    static Border Codigo(string t) {
        var x = Ui.T(t, 12, "tx"); x.FontFamily = new FontFamily("Consolas, Courier New"); return new Border { Background = Tema.P("pan"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6), Padding = new Thickness(8, 4, 8, 4), Margin = new Thickness(0, 6, 0, 0), HorizontalAlignment = HorizontalAlignment.Left, Child = x };
    }
    // Icone, texto e botoes; em janela estreita os botoes descem
    static UIElement Item(string icone, string cor, UIElement texto, bool primeiro, params UIElement[] bts) {
        var q = Ui.Quadro(icone, cor, 32, 9); q.VerticalAlignment = VerticalAlignment.Top; q.Margin = new Thickness(0, 1, 12, 0); DockPanel.SetDock(q, Dock.Left);
        var b = Ui.Linha(bts); b.VerticalAlignment = VerticalAlignment.Top; DockPanel.SetDock(b, Dock.Right); foreach (FrameworkElement x in b.Children) x.Margin = new Thickness(0, 4, 8, 0);
        var d = new DockPanel(); d.Children.Add(q); d.Children.Add(b); d.Children.Add(texto); d.SizeChanged += delegate { DockPanel.SetDock(b, d.ActualWidth < 760 ? Dock.Bottom : Dock.Right); };
        return new Border { BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(0, primeiro ? 0 : 1, 0, 0), Padding = new Thickness(14, 12, 14, 12), Child = d };
    }
    static TextBlock ComInicio(string neg, string resto) { var t = Ui.Det(""); t.Inlines.Add(new System.Windows.Documents.Run(neg) { FontWeight = FontWeights.SemiBold }); t.Inlines.Add(new System.Windows.Documents.Run(resto)); t.Margin = new Thickness(0, 3, 0, 0); return t; }

    // ------------------------------------------------ Recomendacoes
    J rec; DateTime recT = DateTime.MinValue; bool recOcup; string recF = "Nova"; Msg recMsg;
    int RecNovas { get { return rec == null ? 0 : rec["Itens"].L.Count(i => i["Estado"].S == "Nova"); } }
    async void CarregarRec(bool procurar) {
        if (!ocupado.Add("rec")) return; if (procurar) { recOcup = true; Render(); }
        try { rec = await Get("api/recomendacoes" + (procurar ? "?procurar=1" : "")); } catch (Exception e) { if (aba == "recomendacoes" || rec == null) rec = SemResposta(e); }
        recT = DateTime.Now; ocupado.Remove("rec"); if (procurar) { recOcup = false; recMsg = rec["Disponivel"].B ? new Msg("ok", RecNovas == 0 ? "Nenhuma sugestão nova" : Ui.Pl(RecNovas, "sugestão nova", "sugestões novas"), null) : null; }
        if (aba == "recomendacoes") RenderAuto(); else MontarMenu();
    }
    async void DecidirRec(J i, string acao) {
        if (recOcup) return;
        if (acao == "Aplicar" && !Dialogo.Confirmar(this, "Aplicar esta sugestão?", i["Titulo"].S, "Aplicar", ComInicio("O que muda: ", i["Efeito"].S), i["Afrouxa"].B ? Ui.Det("Isso diminui a proteção, por isso pede a senha. Dá para desfazer nesta mesma tela.") : Ui.Det("Dá para desfazer nesta mesma tela."))) return;
        recOcup = true; Render(); var r = await Post("api/recomendacoes", new Obj().P("Id", i["Id"].S).P("Acao", acao)); recOcup = false;
        recMsg = new Msg(r["Ok"].B ? "ok" : "er", r["Ok"].B ? r["Titulo"].S : "Nada foi alterado", r["Mensagem"].S); reg = null; Render(); CarregarRec(false);
    }
    static string TrechoRec(J i) { return i["Dados"]["Rotulo"].Ou(i["Tipo"].S == "limite" ? i["Alvo"].S : ""); }
    void TelaRecomendacoes() {
        if (rec == null) { Add(Ui.Vazio("Lendo o que esta máquina aprendeu...")); return; }
        if (!rec["Disponivel"].B) { Add(Ui.Aviso("er", "Recomendações indisponíveis", rec["Motivo"].Ou("Módulo Protect não encontrado."), Ui.Linha(Ui.Btn("Tentar de novo", delegate { CarregarRec(false); })))); return; }
        J a = rec["Aprendizado"]; var l = rec["Itens"].L; Func<string, List<J>> q = e => l.Where(i => i["Estado"].S == e).ToList(); var ap = q("Aplicada"); bool pronto = a["Pronto"].B; int nv = q("Nova").Count; var ini = a["Inicio"].D;
        Add(Ui.Aviso(recMsg));
        Add(PainelCab("O normal desta máquina", Ui.Btn(recOcup ? "Procurando..." : "Procurar sugestões agora", delegate { CarregarRec(true); }, false, !recOcup), Ui.Cartoes(
            Ui.Cartao("Dias aprendidos", a["Dias"].I + " de " + a["De"].I, "tx", a["Ligada"].I + " com a máquina ligada", 24, "relogio"),
            Ui.Cartao("Programas conhecidos", Ui.Num(a["Programas"].I), "tx", Ui.Num(a["NaRede"].I) + " usam a internet", 24, "softwares"),
            Ui.Cartao("Sugestões novas", Ui.Num(nv), "tx", "nada muda sem você aplicar", 24, "recomendacoes", "alerta"),
            Ui.Cartao("Aplicadas", Ui.Num(ap.Count), "tx", "dá para desfazer", 24, "certo", "ok")),
            Ui.Selo(pronto ? "Aprendizado pronto" : a["Falta"].I == 1 ? "Aprendendo, falta 1 dia" : "Aprendendo, faltam " + a["Falta"].I + " dias", pronto ? "ok" : "info"), Ui.Det(ini == null ? "Só nesta máquina" : "Observando desde " + ini.Value.ToString("dd/MM", Ui.Br) + ", só nesta máquina")));
        if (a["Sujo"].B) Add(Ui.Aviso("al", "Houve sinal de ataque há pouco", a["Motivo"].S));
        var vis = recF == "Ignorada" ? q("Ignorada").Concat(q("Desfeita")).ToList() : q(recF); Add(Ui.H3("Sugestões"));
        Add(Ui.Chips(new[] { new[] { "Nova", "Novas " + nv }, new[] { "Adiada", "Adiadas " + q("Adiada").Count }, new[] { "Ignorada", "Ignoradas " + (q("Ignorada").Count + q("Desfeita").Count) } }.Select(x => Ui.Chip(x[1], recF == x[0], delegate { recF = x[0]; Render(); })).ToArray()));
        if (vis.Count == 0) Add(Ui.Vazio(recF != "Nova" ? "Nada aqui." : pronto ? "Nenhuma sugestão agora. O Mais Detect confere de novo todo dia." : "O Mais Detect ainda está aprendendo o normal desta máquina. As sugestões aparecem quando os " + a["De"].I + " dias terminarem."));
        else {
            var p = new StackPanel(); foreach (var it in vis) {
                var i = it; bool fr = i["Afrouxa"].B; string tr = TrechoRec(i); var volta = i["VoltaEm"].D;
                var tx = Ui.Pilha(Ui.Linha(Ui.Neg(i["Titulo"].S), Ui.Selo(fr ? "Diminui a proteção · pede senha" : "Aumenta a proteção", fr ? "alerta" : "ok")), Ui.T(i["Motivo"].S), ComInicio("O que muda: ", i["Efeito"].S), tr == "" ? null : Codigo(tr), recF != "Nova" && volta != null ? Ui.Det("Volta a aparecer em " + volta.Value.ToString("dd/MM/yyyy", Ui.Br) + ".") : null);
                p.Children.Add(Item(i["Tipo"].S == "limite" ? "alertas" : fr ? "regras" : "protecao", fr ? "alerta" : "ok", tx, p.Children.Count == 0, Ui.Btn("Aplicar", delegate { DecidirRec(i, "Aplicar"); }, true, !recOcup), recF == "Nova" ? Ui.Btn("Lembrar depois", delegate { DecidirRec(i, "Adiar"); }, false, !recOcup) : null, recF != "Ignorada" ? Ui.Btn("Ignorar", delegate { DecidirRec(i, "Ignorar"); }, false, !recOcup) : null));
            }
            var c = Ui.Cartela(p); c.Tag = "box"; Add(c);
        }
        Fora(); if (ap.Count == 0) return;
        var pa = new StackPanel(); foreach (var it in ap.OrderByDescending(x => x["Mudada"].S)) { var i = it; pa.Children.Add(Item("certo", "ok", Ui.Pilha(Ui.Neg(i["Titulo"].S), Ui.Det("Aplicada em " + Ui.Data(i["Mudada"]) + ", " + i["Usuario"].Ou("pelo painel").ToLower(Ui.Br) + ".")), pa.Children.Count == 0, Ui.Btn("Desfazer", delegate { DecidirRec(i, "Desfazer"); }, false, !recOcup))); }
        Add(PainelCab("Aplicadas", null, Ui.Cartela(pa), Ui.Det("Tudo o que foi decidido também fica em Logs")));
    }

    // ------------------------------------------------ Implantacao em rede (so aparece no controlador de dominio)
    J imp; DateTime impT = DateTime.MinValue; bool impOcup; string impF = "*", impPasta = "", impConta = ""; Msg impMsg; Obj impCfg; readonly HashSet<string> impSel = new HashSet<string>(StringComparer.OrdinalIgnoreCase); bool impRodava;
    bool Controlador { get { return st != null && st["Controlador"].B; } }
    static readonly Dictionary<string, string> CorSit = new Dictionary<string, string> { { "Instalada", "ok" }, { "Desatualizada", "alerta" }, { "Sem Mais Detect", "info" }, { "Com erro", "critico" }, { "Instalando", "info" }, { "Desinstalando", "info" }, { "Desligada", "alerta" }, { "Sem contato", "mut" } };
    async void CarregarImp(bool forcar) {
        if (!ocupado.Add("imp")) return;
        try { imp = await Get("api/implantacao" + (forcar ? "?atualizar=1" : ""), 60000); } catch (Exception e) { if (imp == null) imp = SemResposta(e); }
        impT = DateTime.Now; ocupado.Remove("imp");
        bool roda = imp["Trabalho"]["Andamento"].B; if (impRodava && !roda) impMsg = new Msg(imp["Trabalho"]["Ok"].B ? "ok" : "er", imp["Trabalho"]["Titulo"].S, imp["Trabalho"]["Mensagem"].S); impRodava = roda;
        if (aba == "implantacao") RenderAuto();
    }
    void LerImpCfg() { J c = imp["Config"]; impCfg = new Obj().P("Cliente", c["Cliente"].S).P("Redes", string.Join("\r\n", c["Redes"].L.Select(x => x.S))); foreach (var k in new[] { "MesmosEstagios", "Central", "Alertas", "Chaves" }) impCfg.P(k, c[k].B); }
    CheckBox CheckImp(string k, string t) { return Ui.Check(t, (bool)impCfg[k], v => impCfg[k] = v); }
    async void AgirImp(string acao, List<string> alvos) {
        if (impOcup || imp["Trabalho"]["Andamento"].B) { Dialogo.Info(this, "Aguarde terminar", "Já existe uma instalação em andamento. Acompanhe o resultado na tabela."); return; }
        string n = Ui.Pl(alvos.Count, "máquina", "máquinas"), quais = string.Join(", ", alvos.Take(8)) + (alvos.Count > 8 ? " e mais " + (alvos.Count - 8) : ""), tit, ok; string[] passos; bool pol = imp["Politica"]["Ligada"].B;
        if (acao == "politica") { tit = "Instalar pela política em " + n; ok = "Criar a política e instalar"; passos = new[] { "O pacote é montado e guardado numa pasta que só os computadores do domínio leem.", "A política \"Mais Detect - Implantação\" é criada ou atualizada para estas máquinas.", "Depois de reiniciar, cada máquina confere o pacote, instala sozinha e responde aqui com o resultado." }; }
        else if (acao == "todas") { tit = "Liberar a política para todas"; quais = "Todos os computadores do domínio, menos os controladores."; ok = "Liberar para todas"; passos = new[] { "A política passa a valer para o domínio inteiro, e não só para o piloto.", "Cada máquina instala sozinha em até 2 horas, ou quando for ligada." }; }
        else if (acao == "direto") { tit = "Instalar agora em " + n; ok = "Instalar agora"; passos = new[] { "O Mais Detect entra em cada máquina pelo PowerShell remoto, 5 por vez.", "O pacote é copiado, conferido e instalado. Leva alguns minutos por máquina.", "O Windows 10 e o 11 costumam vir com esse acesso desligado. Nesses, use a política." }; }
        else if (acao == "atualizar") { tit = pol ? "Atualizar pela política" : "Atualizar " + n; if (pol) quais = "Todas as máquinas que já recebem a política."; ok = "Atualizar"; passos = pol ? new[] { "Um pacote novo é montado com a versão deste servidor.", "As máquinas da política atualizam sozinhas em até 2 horas, mantendo a configuração de cada uma." } : new[] { "As máquinas marcadas recebem agora a versão deste servidor, mantendo a configuração de cada uma." }; }
        else if (acao == "desinstalar") { tit = "Desinstalar de " + n; ok = "Desinstalar"; passos = new[] { "O Mais Detect e a proteção automática saem dessas máquinas.", "Também será pedida a senha de desinstalação do Mais Detect." }; }
        else { tit = "Parar a política"; quais = "Mais Detect - Implantação"; ok = "Parar"; passos = new[] { "A política é apagada do domínio e nenhuma máquina nova instala.", "Quem já tem o Mais Detect continua protegido." }; }
        var conta = new TextBox { Text = impConta, Padding = new Thickness(8, 6, 8, 6), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut") }; System.Windows.Automation.AutomationProperties.SetName(conta, "Administrador do domínio");
        var senha = new PasswordBox { Padding = new Thickness(8, 6, 8, 6), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut") }; System.Windows.Automation.AutomationProperties.SetName(senha, "Senha do administrador do domínio");
        var pas = Ui.Pilha(passos.Select((x, i) => (UIElement)Ui.T((i + 1) + ". " + x)).ToArray()); foreach (FrameworkElement x in pas.Children) x.Margin = new Thickness(0, 2, 0, 3);
        bool sim = Dialogo.Confirmar(this, tit, quais, ok, b => { Action v = delegate { b.IsEnabled = conta.Text.Trim() != "" && senha.Password != ""; }; v(); conta.TextChanged += delegate { v(); }; senha.PasswordChanged += delegate { v(); }; },
            Rotulo("Administrador do domínio", conta), Rotulo("Senha", senha, "Usada só agora. Não fica gravada em arquivo, log nem na política."), Ui.Pilha(Ui.Neg("O que vai acontecer"), pas));
        if (!sim) return; impConta = conta.Text.Trim();
        var c = new Obj().P("Cliente", impCfg["Cliente"]).P("Redes", Regex.Split((string)impCfg["Redes"], @"[\s,;]+").Where(x => x != "").ToArray()); foreach (var k in new[] { "MesmosEstagios", "Central", "Alertas", "Chaves" }) c.P(k, impCfg[k]);
        impOcup = true; impMsg = null; Render(); var r = await Post("api/implantacao", new Obj().P("Acao", acao).P("Alvos", alvos.ToArray()).P("Usuario", impConta).P("Senha", senha.Password).P("Config", c)); senha.Clear(); impOcup = false;
        if (r["Ok"].B) { impRodava = true; impSel.Clear(); } else impMsg = new Msg("er", "Não começou", r["Mensagem"].S); Render(); CarregarImp(false);
    }
    void TelaImplantacao() {
        if (imp == null) { Add(Ui.Vazio("Lendo os computadores do domínio...")); return; }
        if (!imp["Disponivel"].B) { Add(Ui.Aviso("er", "Implantação indisponível", imp["Motivo"].S, Ui.Linha(Ui.Btn("Tentar de novo", delegate { CarregarImp(true); })))); return; }
        if (impCfg == null) LerImpCfg();
        var todas = imp["Computadores"].L; Func<string, int> q = s => todas.Count(c => c["Situacao"].S == s); bool roda = imp["Trabalho"]["Andamento"].B, livre = !roda && !impOcup, pol = imp["Politica"]["Ligada"].B; var em = imp["ListaEm"].D;
        // Coluna principal e coluna da direita, que desce em janela estreita
        var esq = new StackPanel(); var lat = new StackPanel(); var g = new Grid(); g.ColumnDefinitions.Add(new ColumnDefinition()); var cl = new ColumnDefinition { Width = new GridLength(0) }; g.ColumnDefinitions.Add(cl); g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var bl = new Border { BorderBrush = Tema.P("bd"), Child = lat }; g.Children.Add(esq); g.Children.Add(bl); int modo = -1;
        Action<double> arruma = w => { int m = w >= 960 ? 1 : 0; if (m == modo) return; modo = m; cl.Width = new GridLength(m == 1 ? 290 : 0); Grid.SetColumn(bl, m); Grid.SetRow(bl, 1 - m); bl.Margin = new Thickness(m * 18, 0, 0, 0); bl.Padding = new Thickness(m * 18, 0, 0, 0); bl.BorderThickness = new Thickness(m, 0, 0, 0); };
        arruma(rol.ActualWidth > 0 ? rol.ActualWidth - 44 : 900); g.SizeChanged += delegate { arruma(g.ActualWidth); };
        Add(Ui.Aviso(impMsg)); if (imp["Erro"].B) Add(Ui.Aviso("er", "Não consegui ler o domínio", imp["Erro"].S)); if (roda) Add(Ui.Aviso("in", imp["Trabalho"]["Titulo"].S, "Em andamento. O resultado de cada máquina aparece na tabela assim que ela termina."));
        Add(g); destino = esq;
        int inst = todas.Count(c => c["Situacao"].S == "Instalada"), and = q("Instalando") + q("Desinstalando");
        Add(PainelCab("Domínio " + imp["Dominio"].S.ToUpper(Ui.Br), Ui.Btn("Atualizar lista", delegate { CarregarImp(true); }, false, !impOcup), Ui.Cartoes(
            Ui.Cartao("Computadores", Ui.Num(todas.Count), "tx", Ui.Pl(todas.Count(c => c["Tipo"].S != "Estação"), "servidor", "servidores"), 24, "maquina"), Ui.Cartao("Instaladas", Ui.Num(inst), "tx", "na versão " + imp["Versao"].S, 24, "certo", "ok"),
            Ui.Cartao("Desatualizadas", Ui.Num(q("Desatualizada")), "tx", "podem atualizar", 24, "atual", "alerta"), Ui.Cartao("Sem Mais Detect", Ui.Num(q("Sem Mais Detect")), "tx", and > 0 ? and + " em andamento" : null, 24, "updates"), Ui.Cartao("Com erro", Ui.Num(q("Com erro")), "tx", "veja o motivo", 24, "aviso", "critico")),
            Ui.Det(em == null ? "Lendo a lista..." : "Lista atualizada às " + em.Value.ToString("HH:mm", Ui.Br))));
        if (!imp["PilotoOk"].B) Add(Ui.Aviso("in", "Comece por um grupo piloto", "Marque de 1 a 5 máquinas, instale e confira. Depois que uma delas der certo, o botão \"Liberar para todas\" é liberado."));
        var pastas = todas.Select(c => c["OU"].S).Where(x => x != "").Distinct().OrderBy(x => x).ToList(); if (impPasta != "" && !pastas.Contains(impPasta)) impPasta = "";
        var vis = todas.Where(c => (impF == "*" || c["Situacao"].S == impF) && (impPasta == "" || c["OU"].S == impPasta || c["OU"].S.StartsWith(impPasta + " / "))).ToList(); Func<J, bool> pode = c => !c["Esta"].B;
        foreach (var x in impSel.Where(s => !todas.Any(c => c["Nome"].S.Equals(s, StringComparison.OrdinalIgnoreCase))).ToList()) impSel.Remove(x);
        bool est = rol.ActualWidth > 0 && rol.ActualWidth < 860;   // janela estreita: a pasta vai embaixo do nome
        var tab = Ui.Tabela(est ? "|Computador|Windows|Situação|Versão|Detalhe" : "|Computador|Pasta do domínio|Windows|Situação|Versão|Detalhe", est ? "a|1.5*|a|a|a|1.3*" : "a|1.3*|1.2*|a|a|a|1.8*", vis.Select(c => { string n = c["Nome"].S; var ck = Ui.Check("", impSel.Contains(n), v => { if (v) impSel.Add(n); else impSel.Remove(n); Render(); }, pode(c) && livre); System.Windows.Automation.AutomationProperties.SetName(ck, "Marcar " + n);
            string s = c["Situacao"].S, cor; var ln = new List<object> { ck, est ? (object)Ui.Pilha(Ui.Neg(n), Ui.Det(c["OU"].S)) : Ui.Neg(n), Ui.Det(c["OU"].S), Ui.Curto(c["Windows"].S), Ui.Selo(s, CorSit.TryGetValue(s, out cor) && cor != "mut" ? cor : "alerta"), Ui.Curto(c["Versao"].Ou("-")), Ui.Det(c["Detalhe"].S) }; if (est) ln.RemoveAt(2); return ln.ToArray(); }).ToList());
        var gt = ((Border)tab).Child as Grid; if (gt != null) { var mv = vis.Where(c => pode(c) && c["Tipo"].S != "Controlador").Select(c => c["Nome"].S).ToList(); var tk = Ui.Check("", mv.Count > 0 && mv.All(impSel.Contains), v => { foreach (var x in mv) if (v) impSel.Add(x); else impSel.Remove(x); Render(); }, livre && mv.Count > 0); tk.Margin = new Thickness(14, 6, 8, 6); System.Windows.Automation.AutomationProperties.SetName(tk, "Marcar todas da lista, menos os controladores"); gt.Children.Add(tk); }
        var alvos = impSel.OrderBy(x => x).ToList(); bool tem = alvos.Count > 0 && livre;
        var bts = Ui.Linha(Ui.Btn("Instalar pela política (recomendado)", delegate { AgirImp("politica", alvos); }, true, tem && imp["Recurso"].B), Ui.Btn("Instalar agora", delegate { AgirImp("direto", alvos); }, false, tem), Ui.Btn("Atualizar", delegate { AgirImp("atualizar", alvos); }, false, livre && (pol || tem)), Ui.Btn("Desinstalar", delegate { AgirImp("desinstalar", alvos); }, false, tem), Ui.Det("Toda ação pede um administrador do domínio")); bts.Margin = new Thickness(5, 6, 0, 0); ((Button)bts.Children[3]).Foreground = Tema.P("critico");
        var lp = Lista("impPasta", new[] { "Pasta do domínio: todas" }.Concat(pastas).ToArray(), impPasta == "" ? 0 : pastas.IndexOf(impPasta) + 1, i => { impPasta = i <= 0 ? "" : pastas[i - 1]; Render(); }); lp.MaxWidth = 230;
        var fil = Ui.Linha(Ui.Chips(new[] { new[] { "*", "Todas " + todas.Count }, new[] { "Sem Mais Detect", "Sem Mais Detect " + q("Sem Mais Detect") }, new[] { "Com erro", "Com erro " + q("Com erro") } }.Select(x => Ui.Chip(x[1], impF == x[0], delegate { impF = x[0]; Render(); })).ToArray()), lp); fil.Margin = new Thickness(5, 0, 0, 4); ((FrameworkElement)tab).Margin = new Thickness(0);
        Add(PainelCab("Computadores do domínio", null, Ui.Pilha(fil, tab, bts), alvos.Count > 0 ? Ui.Selo(Ui.Pl(alvos.Count, "marcada", "marcadas"), "info") : null));
        // O que vai no pacote
        destino = lat; Fora(); var cli = Campo("impCli", (string)impCfg["Cliente"], v => impCfg["Cliente"] = v); var red = Campo("impRed", (string)impCfg["Redes"], v => impCfg["Redes"] = v, 420, true, true); foreach (var x in new[] { cli, red }) { x.Width = double.NaN; x.HorizontalAlignment = HorizontalAlignment.Stretch; } red.Height = 54;
        Add(Ui.Box(Ui.T("O que vai no pacote", 15, "tx", true), Rotulo("Nome do cliente", cli), Rotulo("Redes liberadas", red), CheckImp("MesmosEstagios", "Mesmos estágios das regras deste servidor"), CheckImp("Central", "Enviar para a Mais Detect Central"), CheckImp("Alertas", "Alertas por e-mail, Telegram e WhatsApp"), CheckImp("Chaves", "Chaves do AbuseIPDB e VirusTotal"),
            Ui.Det("Os três últimos vêm desmarcados: um administrador de qualquer máquina do domínio consegue ler o que vai no pacote."))); Fora();
        J P = imp["Politica"]; bool gl = P["Modo"].S == "todas";
        var cp = Ui.Cartela(Ui.Pilha(Ui.T(!pol ? "Nenhuma política criada." : gl ? "Vale para todos os computadores do domínio." : "Vale para o grupo piloto, " + Ui.Pl(P["Maquinas"].I, "máquina", "máquinas") + "."), Ui.Det(!pol ? "Marque as máquinas do piloto e use Instalar pela política." : gl ? "Instala sozinha em até 2 horas com a máquina ligada. Quem estava desligado instala depois." : "Instala sozinha quando cada máquina reiniciar. Quem estava desligado instala depois."),
            pol ? Ui.Linha(gl ? null : Ui.Btn("Liberar para todas", delegate { AgirImp("todas", new List<string>()); }, false, livre && imp["PilotoOk"].B), Ui.Btn("Parar", delegate { AgirImp("parar", new List<string>()); }, false, livre)) : null)); cp.Padding = new Thickness(16, 13, 16, 14);
        Add(PainelCab("Política do domínio", null, cp, Ui.Selo(pol ? "Ligada" : "Desligada", pol ? "ok" : "info")));
        string av = E == null ? "" : E["Relatorio"]["Inventario"]["Defender"]["Antivirus"].S; Func<bool, string, UIElement> it = (ok, t) => { var ic = (FrameworkElement)Ui.Icone(ok ? "certo" : "aviso", Tema.P(ok ? "ok" : "alerta"), 15); ic.Margin = new Thickness(0, 2, 9, 0); ic.VerticalAlignment = VerticalAlignment.Top; var d = new DockPanel { Margin = new Thickness(0, 3, 0, 4) }; d.Children.Add(ic); d.Children.Add(Ui.T(t)); return d; };
        Add(Ui.Box(Ui.T("Antes de começar", 15, "tx", true), it(true, "Este servidor é o controlador"), it(imp["Recurso"].B, imp["Recurso"].B ? "Recurso de políticas instalado" : "Falta o recurso Gerenciamento de Política de Grupo. Ative em Gerenciador do Servidor, Adicionar recursos."), it(!Regex.IsMatch(av, "Trellix|McAfee", RegexOptions.IgnoreCase), Regex.IsMatch(av, "Trellix|McAfee", RegexOptions.IgnoreCase) ? "Trellix no domínio: crie a exclusão no ePO antes" : "Se as máquinas usam Trellix, crie a exclusão no ePO antes")));
        destino = C; Fora();
    }
}
}
