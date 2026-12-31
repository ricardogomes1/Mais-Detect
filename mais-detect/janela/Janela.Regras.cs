// Mais Detect - janela propria: abas Regras e Logs, detalhes do achado e lista Ignorados.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace MaisDetect {
public partial class Painel {
    // ------------------------------------------------ Detalhes do achado e falso positivo
    // A opcao fica fechada dentro dos detalhes, de proposito: nao e para clicar sem pensar.
    Msg ignMsg; bool ignOcup; string ignRascunho = "";
    static bool Grave(J a) { return a["Status"].S == "Critico" || a["Status"].S == "Alerta"; }
    static string SemPerfil(string item) { return Regex.Replace(item, @"^Perfil \S+", ""); }
    void AbrirAchado(J a) {
        var irmaos = a["Categoria"].S != "Firewall" ? new List<J>() : E["Relatorio"]["Achados"].L.Where(x => x["Categoria"].S == "Firewall" && x["Item"].S != a["Item"].S && SemPerfil(x["Item"].S) == SemPerfil(a["Item"].S) && Grave(x)).ToList();
        List<J> marcar = null; string motivo = "";
        Dialogo.Detalhe(this, a["Item"].S, fechar => {
            var topo = Ui.Linha(Ui.Tag(a["Status"].S), Ui.Det(a["Categoria"].S)); var txt = Ui.T(a["Detalhe"].Ou("Sem mais detalhes.")); txt.Margin = new Thickness(0, 8, 0, 0); var p = Ui.Pilha(topo, txt);
            if (a["Recomendacao"].B) { var r = Ui.Det("O que fazer: " + a["Recomendacao"].S); r.Margin = new Thickness(0, 9, 0, 0); p.Children.Add(r); }
            if (!Grave(a)) return p;
            var mot = new TextBox { Text = ignRascunho, MaxLength = 300, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, Height = 58, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(6, 5, 6, 5), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx") };
            System.Windows.Automation.AutomationProperties.SetName(mot, "Motivo");
            var tb = irmaos.Count == 0 ? null : Ui.Check("Marcar também: " + string.Join(", ", irmaos.Select(x => x["Item"].S)), true, null);
            var ok = Ui.Btn("Marcar como falso positivo", delegate { motivo = mot.Text.Trim(); marcar = new List<J> { a }; if (tb != null && tb.IsChecked == true) marcar.AddRange(irmaos); fechar(); }, false, mot.Text.Trim().Length >= 5); ok.Margin = new Thickness(0, 10, 0, 0);
            mot.TextChanged += delegate { ignRascunho = mot.Text; ok.IsEnabled = mot.Text.Trim().Length >= 5; };
            var area = Ui.Pilha(Ui.Det("Marque como falso positivo para tirar este achado da lista, da pontuação e dos avisos, só nesta máquina. Pede a senha, fica registrado nos Logs e volta sozinho se a situação mudar. Os bloqueios da proteção continuam funcionando."),
                Rotulo("Motivo", mot, "Ex.: o firewall fica desligado por causa do sistema X"), tb, ok); area.Visibility = Visibility.Collapsed; area.Margin = new Thickness(0, 9, 0, 0);
            var abre = Ui.Mini("Não é um problema nesta máquina?", delegate { area.Visibility = area.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible; if (area.Visibility == Visibility.Visible) mot.Focus(); }); abre.Margin = new Thickness(0, 18, 0, 0);
            p.Children.Add(abre); p.Children.Add(area); return p;
        });
        if (marcar != null) Ignorar(marcar, motivo);
    }
    async void Ignorar(List<J> l, string motivo) {
        ignOcup = true; var r = await Post("api/ignorar", new Obj().P("Itens", l.Select(x => new Obj().P("Categoria", x["Categoria"].S).P("Item", x["Item"].S)).ToArray()).P("Motivo", motivo)); ignOcup = false;
        ignMsg = r["Ok"].B ? new Msg("ok", "Marcado como falso positivo", r["Mensagem"].S) : new Msg("er", "Não foi marcado", r["Mensagem"].S); if (r["Ok"].B) ignRascunho = "";
        Render(); await Recarregar();
    }
    async Task Recarregar() { await Task.Delay(1300); await CarregarEstado(); await Task.Delay(2200); await CarregarEstado(); }
    async void VoltarAvisar(string id) {
        if (ignOcup) return; ignOcup = true; Render(); var r = await Post("api/ignorar/voltar", new Obj().P("Id", id)); ignOcup = false;
        ignMsg = new Msg(r["Ok"].B ? "ok" : "er", r["Mensagem"].S, null); Render(); await Recarregar();
    }
    void TabelaIgnorados(List<J> l) {
        Add(Ui.Sub("Achados marcados como falso positivo nesta máquina. Não entram na pontuação nem nos avisos. Se a situação mudar (outro programa na porta, conta nova, piora), o achado volta sozinho para a lista."));
        Add(Ui.Tabela("Status|Achado|Motivo|Desde|Situação|", "a|3*|2*|a|a|a", l.Select(a => new object[] { Ui.Tag(a["Status"].S), Ui.NegDet(a["Item"].S, a["Categoria"].S + " · " + a["Detalhe"].S), Ui.Det(a["Motivo"].S), Ui.Curto(Ui.Data(a["Em"])), Ui.Det(a["Presente"].B ? "continua igual" : "não aparece mais"), Ui.Mini("Voltar a avisar", delegate { VoltarAvisar(a["Id"].S); }, !ignOcup) }).ToList()));
    }

    // ------------------------------------------------ Regras
    J reg, regTeste; DateTime regT; string regF = "*", regEss, regWp, regWd, regWa, regMem; Msg regMsg; bool regOcup;
    static readonly string[][] Estagios = { new[] { "Ativado", "ok" }, new[] { "Observar", "alerta" }, new[] { "Desligado", "critico" } };
    async void CarregarReg() { if (!ocupado.Add("reg")) return; try { reg = await Get("api/regras"); } catch (Exception e) { reg = SemResposta(e); } regT = DateTime.Now; ocupado.Remove("reg"); if (aba == "regras" || aba == "logs") RenderAuto(); }
    UIElement FazAgora(J r) {
        string e = r["Estagio"].S, a = r["Acao"].S; if (e == "Desligado") return Ui.T("Não faz nada", 13, "critico"); if (e != "Observar") return Ui.T(a);
        return Ui.Pilha(Ui.T("Só avisa", 13, "alerta"), a == "Avisa" || a == "" ? null : Ui.Det("se ativada: " + a.Substring(0, 1).ToLower(Ui.Br) + a.Substring(1)));
    }
    UIElement BotoesEstagio(J r) {
        var p = new StackPanel { Orientation = Orientation.Horizontal };
        foreach (var x in Estagios) {
            var e = x[0]; bool on = r["Estagio"].S == e; string id = r["Id"].S;
            var b = Ui.Mini(e, delegate { if (!on) SalvarReg(new Obj().P("Estagios", new Obj().P(id, e)), "Regra " + id + ": " + e); }, !regOcup); b.Margin = new Thickness(0, 0, 4, 0);
            if (on) { b.Background = Tema.P(x[1] + "s"); b.Foreground = Tema.P(x[1]); b.BorderBrush = Tema.P(x[1]); b.FontWeight = FontWeights.SemiBold; }
            System.Windows.Automation.AutomationProperties.SetName(b, "Regra " + id + ": " + e + (on ? " (atual)" : "")); p.Children.Add(b);
        }
        return p;
    }
    static UIElement Legenda(string c, string nome, string texto) { return Ui.Linha(Ui.Selo(nome, c), Ui.T(texto)); }
    void TelaRegras() {
        if (reg == null) { Add(Ui.Vazio("Lendo as regras...")); return; }
        if (!reg["Disponivel"].B) { Add(Ui.Aviso("er", "Regras indisponíveis", reg["Motivo"].Ou("Módulo Protect não encontrado."), Ui.Linha(Ui.Btn("Tentar de novo", CarregarReg)))); return; }
        var l = reg["Regras"].L; Func<string, int> q = e => l.Count(r => r["Estagio"].S == e);
        Add(Ui.Box(Legenda("ok", "Ativado", "Detecta, avisa e bloqueia onde a regra prevê bloqueio."), Legenda("alerta", "Observar", "Detecta e avisa, mas nunca bloqueia."), Legenda("critico", "Desligado", "Não faz nada.")));
        Add(Ui.Aviso(regMsg)); if (!reg["Instalada"].B) Add(Ui.Aviso("al", "A proteção não está instalada nesta máquina", "As regras só funcionam com ela. Instale na aba Proteção."));
        Add(Ui.Chips(new[] { new[] { "*", "Todas " + l.Count }, new[] { "Ativado", "Ativadas " + q("Ativado") }, new[] { "Observar", "Observando " + q("Observar") }, new[] { "Desligado", "Desligadas " + q("Desligado") } }.Select(x => Ui.Chip(x[1], regF == x[0], delegate { regF = x[0]; Render(); })).ToArray()));
        var rf = reg["Reforco"]; bool ref1 = rf["Ligado"].B;
        Add(Ui.Box(Ui.Linha(Ui.Neg("Modo reforçado"), Ui.Selo(ref1 ? "Ligado" : "Desligado", ref1 ? "alerta" : "mut")),
            Ui.Det(ref1 ? "Até " + Ui.Data(rf["Ate"]) + ", as regras em Observar agem como Ativadas." + (rf["Sozinho"].B ? " Ligou sozinho: " + rf["Motivo"].S + "." : "") : "Por 24 horas, as regras em Observar passam a agir como Ativadas. Liga sozinho quando o Mais Detect retira uma infecção confirmada. Use quando desconfiar de um ataque."),
            Ui.Linha(Ui.Btn(ref1 ? "Desligar agora" : "Reforçar por 24 horas", delegate { SalvarReg(new Obj().P("Reforco", !ref1), ref1 ? "Modo reforçado desligado" : "Modo reforçado ligado"); }, !ref1, !regOcup))));
        var lin = new List<object[]>();
        foreach (var g in l.GroupBy(r => r["Grupo"].S)) {
            var rs = g.Where(r => regF == "*" || r["Estagio"].S == regF).ToList(); if (rs.Count == 0) continue; lin.Add(new object[] { Ui.Neg(g.Key) });
            foreach (var r in rs) {
                int n = r["Em30Dias"].I; string id = r["Id"].S;
                lin.Add(new object[] { Ui.T(id, 13, "mut", true, false), Ui.Pilha(Ui.Neg(r["Titulo"].S), Ui.Det(r["Descricao"].S), r["Nota"].B ? Ui.Det(r["Nota"].S, "alerta") : null), FazAgora(r),
                    n > 0 ? (UIElement)Ui.Mini(Ui.Num(n), delegate { lgPer = 2; lgTipo = lgGrav = 0; lgTexto = ""; lgRegra = Int(id, 0); LimparLg(); Ir("logs"); }) : Ui.T("0", 13, "mut"), BotoesEstagio(r) });
            }
        }
        Add(lin.Count == 0 ? Ui.Vazio("Nenhuma regra neste estágio.") : Ui.Tabela("Nº|Regra|O que faz agora|30 dias|Estágio", "a|3*|1.6*|a|a", lin));
        var fora = l.Where(r => r["Estagio"].S != r["Padrao"].S).ToList();
        Add(Ui.Sub("Diminuir uma regra (de Ativado para Observar ou Desligado) pede a senha de desinstalação. A mudança vale só nesta máquina, em até 30 segundos, e fica nos Logs."));
        if (fora.Count > 0) Add(Ui.Linha(Ui.Mini("Voltar " + (fora.Count == 1 ? "1 regra" : fora.Count + " regras") + " ao padrão", delegate { var e = new Obj(); foreach (var r in fora) e.P(r["Id"].S, r["Padrao"].S); SalvarReg(new Obj().P("Estagios", e), "Regras no padrão"); }, !regOcup)));
        var es = reg["Essenciais"].L; var auto = es.Where(x => !x["Manual"].B).Select(x => x["Ip"].S + " (" + x["Motivo"].S + ")").ToList();
        Add(Ui.H3("Máquinas essenciais"));
        Add(Ui.Box(Ui.Det("Nunca são bloqueadas sozinhas: se uma delas se comportar mal, você recebe um alerta crítico e decide na tela Logs. Achadas nesta rede: " + (auto.Count == 0 ? "nenhuma" : string.Join(", ", auto)) + "."),
            Rotulo("Outras, um IP por linha", Campo("rgEss", regEss ?? string.Join("\r\n", es.Where(x => x["Manual"].B).Select(x => x["Ip"].S)), v => regEss = v, 300, true, true)),
            Ui.Linha(Ui.Btn("Salvar máquinas essenciais", delegate { SalvarReg(new Obj().P("Essenciais", Regex.Split(((TextBox)campos["rgEss"]).Text, @"[\s,;]+").Where(x => x != "").ToArray()), "Máquinas essenciais salvas"); }, false, !regOcup))));
        var wt = reg["Winthor"]; var ach = wt["Achadas"].L.Select(x => x.S).ToList(); Func<string, string> hora = c => wt[c].B && wt[c].I >= 0 ? wt[c].S : "";
        Add(Ui.H3("Winthor (regra 59)"));
        Add(Ui.Box(Ui.Det("A regra 59 avisa quando um programa da pasta do Winthor é trocado ou aparece um novo. Achadas nesta máquina: " + (ach.Count == 0 ? "nenhuma" : string.Join(", ", ach)) + ". Dentro do horário de atualização, a troca só fica registrada nos Logs. Mudar aqui pede a senha."),
            Rotulo("Pastas, uma por linha (vazio: usa as achadas)", Campo("rgWp", regWp ?? string.Join("\r\n", wt["Pastas"].L.Select(x => x.S)), v => regWp = v, 300, true, true)),
            Ui.Linha(Ui.T("Atualização das"), Campo("rgWd", regWd ?? hora("De"), v => regWd = v, 56), Ui.T("às"), Campo("rgWa", regWa ?? hora("Ate"), v => regWa = v, 56), Ui.T("horas"), Ui.Btn("Salvar", SalvarWt, false, !regOcup))));
        Add(Ui.H3("Exame da memória (recurso 114)"));
        Add(Ui.Box(Ui.Det("Uma vez por dia, procura famílias de malware conhecidas na memória dos programas, um por vez e em prioridade baixa. Mudar o horário pede a senha."),
            Ui.Linha(Ui.T("Todos os dias às"), Campo("rgMem", regMem ?? reg["HoraMemoria"].S, v => regMem = v, 56), Ui.T("horas"), Ui.Btn("Salvar", delegate { int h; SalvarReg(new Obj().P("HoraMemoria", int.TryParse(((TextBox)campos["rgMem"]).Text.Trim(), out h) ? h : 99), "Horário do exame da memória salvo"); }, false, !regOcup))));
        bool and = Testando; var it = regTeste == null ? new List<J>() : regTeste["Itens"].L;
        Add(Ui.H3("Teste inofensivo"));
        Add(Ui.Box(Ui.Det("Confere se o monitor enxerga os ataques nesta máquina: roda comandos que não fazem nada e simula um ataque de senha com endereço de exemplo. Ninguém é bloqueado. Leva até 90 segundos."), Ui.Linha(Ui.Btn(and ? "Testando..." : "Testar as regras", TestarReg, true, !and))));
        if (regTeste != null && regTeste["Mensagem"].B) Add(Ui.Aviso("er", "O teste não rodou", regTeste["Mensagem"].S));
        if (it.Count > 0) Add(Ui.Tabela("Regra|Resultado|Tempo|Detalhe", "2*|a|a|3*", it.Select(i => { string v = i["Resultado"].S; return new object[] { i["Rotulo"].S, v == "Pego" ? Ui.Selo("Pego", "ok") : v == "Falhou" ? Ui.Selo("Não pegou", "critico") : v == "Barrado" ? Ui.Selo("Outro programa agiu", "alerta") : Ui.Selo("Aguardando", "info"), Ui.Curto(v != "" && i["Segundos"].B ? i["Segundos"].S + " s" : "-"), Ui.Det(i["Detalhe"].S) }; }).ToList()));
    }
    static int HoraWt(string t) { int n; t = (t ?? "").Trim(); return t == "" ? -1 : int.TryParse(t, out n) && n >= 0 ? n : 99; }
    void SalvarWt() {
        SalvarReg(new Obj().P("Winthor", new Obj().P("Pastas", Regex.Split(((TextBox)campos["rgWp"]).Text, @"\r?\n").Select(x => x.Trim()).Where(x => x != "").ToArray()).P("De", HoraWt(((TextBox)campos["rgWd"]).Text)).P("Ate", HoraWt(((TextBox)campos["rgWa"]).Text))), "Pasta e horário do Winthor salvos");
    }
    bool Testando { get { return regTeste != null && regTeste["Andamento"].B; } }
    async void SalvarReg(Obj corpo, string tit) {
        if (regOcup) return; regOcup = true; Render(); var r = await Post("api/regras", corpo); regOcup = false; if (r["Ok"].B && corpo.ContainsKey("Essenciais")) regEss = null; if (r["Ok"].B && corpo.ContainsKey("Winthor")) regWp = regWd = regWa = null; if (r["Ok"].B && corpo.ContainsKey("HoraMemoria")) regMem = null;
        regMsg = new Msg(r["Ok"].B ? "ok" : "er", r["Ok"].B ? tit : "Não foi alterado", r["Mensagem"].S); Render(); CarregarReg();
    }
    async void TestarReg() {
        if (Testando) return; regTeste = new J(new Obj().P("Andamento", true)); Render(); regTeste = await Post("api/regras/testar", null); if (aba == "regras") RenderAuto(); int erros = 0;
        while (Testando) {
            await Task.Delay(3000);
            try { regTeste = await Get("api/regras/testar", 30000); erros = 0; } catch (Exception e) { if (++erros >= 5) regTeste = new J(new Obj().P("Andamento", false).P("Mensagem", ErroRede(e))); }
            if (aba == "regras") RenderAuto();
        }
        regT = DateTime.MinValue;
    }

    // ------------------------------------------------ Logs
    J lg; DateTime lgT; Msg lgMsg; bool lgOcup; int lgPer = 1, lgTipo, lgGrav, lgRegra, lgN = 200; string lgDe = "", lgAte = "", lgTexto = "", lgMarca = ""; DispatcherTimer lgEspera;
    static readonly string[] LgPer = { "Hoje", "7 dias", "30 dias", "90 dias", "Escolher datas" }; static readonly int[] LgDias = { 1, 7, 30, 90 };
    static readonly string[] LgTipos = { "", "Regra", "Força bruta", "Listas", "Ransomware", "Mineração", "Autoproteção", "Antivírus", "Porta aberta", "Verificação", "Recursos", "Bloqueio", "Ação", "Configuração", "Instalacao", "Auditoria", "Teste" };
    static readonly string[] LgGravs = { "", "Critico", "Alerta", "Info" };
    static string NomeTipoLg(string t) { return t == "Instalacao" ? "Instalação" : t; }
    static string TipoLg(J x) { return x["Regra"].I > 0 && x["Tipo"].S != "Configuração" ? "Regra " + x["Regra"].S : NomeTipoLg(x["Tipo"].S); }
    static string AcaoLg(J x) { return x["Acao"].S == "Configuração" ? "Alterou a configuração" : x["Acao"].Ou("-"); }
    static string QuandoLg(J x) { var d = x["Quando"].D; return d == null ? x["Quando"].S : d.Value.ToString("dd/MM, HH:mm:ss", Ui.Br); }
    static DateTime? DiaLg(string t) { DateTime d; return DateTime.TryParseExact(t.Trim(), new[] { "d/M/yyyy", "d/M/yy" }, Ui.Br, System.Globalization.DateTimeStyles.None, out d) ? d : (DateTime?)null; }
    void PeriodoLg(out DateTime de, out DateTime ate) {
        ate = DateTime.Today; if (lgPer < 4) { de = ate.AddDays(1 - LgDias[lgPer]); return; }
        ate = DiaLg(lgAte) ?? ate; de = DiaLg(lgDe) ?? ate.AddDays(-6);
    }
    string RotaLg(int n) {
        DateTime de, ate; PeriodoLg(out de, out ate); var iv = System.Globalization.CultureInfo.InvariantCulture;
        string u = "api/logs?De=" + de.ToString("yyyy-MM-dd", iv) + "&Ate=" + ate.ToString("yyyy-MM-dd", iv) + "&Quantos=" + n;
        if (lgTipo > 0) u += "&Tipo=" + Uri.EscapeDataString(LgTipos[lgTipo]); if (lgGrav > 0) u += "&Gravidade=" + LgGravs[lgGrav]; if (lgRegra > 0) u += "&Regra=" + lgRegra; if (lgTexto.Trim() != "") u += "&Texto=" + Uri.EscapeDataString(lgTexto.Trim()); return u;
    }
    void LimparLg() { lg = null; lgN = 200; lgMsg = null; lgMarca = ""; }
    async void CarregarLg() {
        if (!ocupado.Add("lg")) return; string rota = RotaLg(lgN);
        J n; try { n = await Get(rota, 60000); } catch (Exception e) { n = new J(new Obj().P("Erro", ErroRede(e))); }
        ocupado.Remove("lg"); lgT = DateTime.Now; if (rota != RotaLg(lgN)) { CarregarLg(); return; }   // mudou o filtro enquanto lia
        var it = n["Itens"].L; string marca = rota + "|" + n["Total"].S + "|" + n["Erro"].S + "|" + (it.Count > 0 ? it[0]["Id"].S : ""); bool igual = lg != null && marca == lgMarca; lg = n; lgMarca = marca; if (!igual && aba == "logs") RenderAuto();
    }
    // Mudou um filtro: espera a pessoa parar de digitar e busca de novo
    void FiltrarLg(bool desenha) {
        lgN = 200; lgMsg = null; if (desenha) Dispatcher.BeginInvoke(new Action(Render));
        if (lgEspera == null) { lgEspera = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(450) }; lgEspera.Tick += delegate { lgEspera.Stop(); CarregarLg(); }; }
        lgEspera.Stop(); lgEspera.Start();
    }
    void TelaLogs() {
        Add(Ui.Sub("Tudo o que o Mais Detect viu e fez nesta máquina, do mais novo para o mais antigo. Guarda 90 dias."));
        // O numero da regra nao e a posicao na lista: ha numeros que ainda nao existem.
        var regs = reg != null && reg["Disponivel"].B ? reg["Regras"].L : null; var ids = new List<int> { 0 }; var nr = new List<string> { "Todas" };
        if (regs == null) for (int i = 1; i <= 117; i++) { ids.Add(i); nr.Add("Regra " + i); } else foreach (var x in regs) { ids.Add(x["Id"].I); nr.Add(x["Id"].S + ". " + x["Titulo"].S); }
        var f = Ui.Linha(Rotulo("Período", Lista("lgPer", LgPer, lgPer, i => { lgPer = i; FiltrarLg(true); })),
            lgPer == 4 ? Rotulo("De (dia/mês/ano)", Campo("lgDe", lgDe, v => { lgDe = v; FiltrarLg(false); }, 110)) : null, lgPer == 4 ? Rotulo("Até", Campo("lgAte", lgAte, v => { lgAte = v; FiltrarLg(false); }, 110)) : null,
            Rotulo("Tipo", Lista("lgTipo", LgTipos.Select(t => t == "" ? "Todos" : NomeTipoLg(t)).ToArray(), lgTipo, i => { lgTipo = i; FiltrarLg(false); })), Rotulo("Gravidade", Lista("lgGrav", LgGravs.Select(g => g == "" ? "Todas" : Ui.NomeSt[g]).ToArray(), lgGrav, i => { lgGrav = i; FiltrarLg(false); })),
            Rotulo("Regra", Lista("lgRegra", nr.ToArray(), Math.Max(0, ids.IndexOf(lgRegra)), i => { lgRegra = ids[i]; FiltrarLg(false); }, 230)), Rotulo("Procurar IP, usuário ou programa", Campo("lgTexto", lgTexto, v => { lgTexto = v; FiltrarLg(false); }, 230)));
        Add(Ui.Box(f, Ui.Linha(Ui.Btn("Exportar CSV", LogsCsv, false, !lgOcup), Ui.Btn("Exportar PDF", LogsPdf, false, !lgOcup))));
        Add(Ui.Aviso(lgMsg));
        if (lg == null) { Add(Ui.Vazio("Lendo os Logs...")); return; }
        if (lg["Erro"].B) { Add(Ui.Aviso("er", "Não consegui ler os Logs", lg["Erro"].S, Ui.Linha(Ui.Btn("Tentar de novo", CarregarLg)))); return; }
        var it = lg["Itens"].L; int tot = lg["Total"].I;
        Add(Ui.Sub((lg["Cortado"].B ? "Mais de " : "") + Ui.Pl(tot, "registro", "registros") + (it.Count < tot ? ", mostrando " + Ui.Num(it.Count) : "")));
        Add(Ui.Tabela("Quando|Gravidade|Tipo|O que aconteceu|O que foi feito", "a|a|a|*|a", it.Select(x => { IPAddress ip; string o = x["Origem"].S;
            return new object[] { Ui.Curto(QuandoLg(x)), Ui.Tag(x["Gravidade"].S), Ui.Curto(TipoLg(x)), Ui.Pilha(Ui.T(x["Mensagem"].S), o == "" && !x["Usuario"].B ? null : Ui.Det(Ui.Junta(" · ", o == "" ? "" : "Origem: " + o, x["Usuario"].B ? "Usuário: " + x["Usuario"].S : ""))),
                x["Acao"].S == "Aguarda decisão" && IPAddress.TryParse(o, out ip) ? (UIElement)Ui.Pilha(Ui.T(AcaoLg(x)), Ui.Mini("Bloquear agora", delegate { BloquearLg(x); }, !lgOcup)) : Ui.T(AcaoLg(x)) }; }).ToList()));
        if (it.Count < tot && lgN < 5000) Add(Ui.Linha(Ui.Btn("Buscar mais antigos", delegate { lgN = Math.Min(5000, lgN + 500); CarregarLg(); })));
    }
    async void BloquearLg(J x) {
        string ip = x["Origem"].S; if (!Dialogo.Confirmar(this, "Bloquear a máquina " + ip + "?", x["Mensagem"].S + "\n\nEla deixa de falar com esta máquina. Se for um servidor de que esta máquina depende, serviços podem parar. Para liberar depois, use a aba Proteção, botão Desbloquear.", "Bloquear agora")) return;
        lgOcup = true; Render(); var r = await Post("api/logs/bloquear", new Obj().P("Ip", ip).P("Regra", x["Regra"].I)); lgOcup = false; prot = null; lgMsg = new Msg(r["Ok"].B ? "ok" : "er", r["Mensagem"].S, null); Render(); CarregarLg();
    }
    async Task<J> TudoLg(int n) {
        lgOcup = true; lgMsg = new Msg("in", "Preparando o arquivo...", null); Render(); J r = null; string erro = null; try { r = await Get(RotaLg(n), 120000); erro = r["Erro"].S; } catch (Exception e) { erro = ErroRede(e); }
        lgOcup = false; lgMsg = string.IsNullOrEmpty(erro) ? null : new Msg("er", "Não consegui exportar", erro); if (lgMsg == null && r["Total"].I > r["Itens"].L.Count) lgMsg = new Msg("al", "Exportados os " + Ui.Num(r["Itens"].L.Count) + " registros mais recentes", "Para o resto, escolha um período menor."); if (aba == "logs") Render(); return string.IsNullOrEmpty(erro) ? r : null;
    }
    string NomeLg() { return "MaisDetect_Logs_" + (E == null ? Environment.MachineName : E["Relatorio"]["Maquina"].S) + "_" + DateTime.Now.ToString("yyyy-MM-dd"); }
    // Celula que comeca com = + - @ viraria formula no Excel
    static string Csv(string v) { v = (v ?? "").Replace("\r", "").Replace('\n', ' '); if (Regex.IsMatch(v, @"^[=+\-@\t]")) v = "'" + v; return "\"" + v.Replace("\"", "\"\"") + "\""; }
    async void LogsCsv() {
        var r = await TudoLg(5000); if (r == null) return; var s = new StringBuilder("\"Quando\";\"Gravidade\";\"Regra\";\"Tipo\";\"O que aconteceu\";\"O que foi feito\";\"Origem\";\"Usuário\"\r\n");
        foreach (var x in r["Itens"].L) { var d = x["Quando"].D; string g; if (!Ui.NomeSt.TryGetValue(x["Gravidade"].S, out g)) g = x["Gravidade"].S; s.Append(string.Join(";", new[] { d == null ? x["Quando"].S : d.Value.ToString("dd/MM/yyyy HH:mm:ss", Ui.Br), g, x["Regra"].I > 0 ? x["Regra"].S : "", NomeTipoLg(x["Tipo"].S), x["Mensagem"].S, AcaoLg(x), x["Origem"].S, x["Usuario"].S }.Select(Csv))).Append("\r\n"); }
        var dl = new Microsoft.Win32.SaveFileDialog { FileName = Regex.Replace(NomeLg(), @"[^\w.-]+", "-") + ".csv", Filter = "Planilha CSV|*.csv", DefaultExt = "csv", AddExtension = true, InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Title = "Salvar Logs" };
        if (dl.ShowDialog(this) != true) return;
        try { File.WriteAllText(dl.FileName, s.ToString(), new UTF8Encoding(true)); if (Dialogo.Confirmar(this, "Logs salvos", dl.FileName, "Abrir a pasta")) Process.Start("explorer.exe", "/select,\"" + dl.FileName + "\""); }
        catch (Exception e) { Log("CSV: " + e); Dialogo.Info(this, "Não consegui salvar o arquivo", e.Message); }
    }
    async void LogsPdf() {
        if (lgOcup) return; DateTime de, ate; PeriodoLg(out de, out ate); var r = await TudoLg(1000); if (r == null) return; J R = E == null ? J.Vazio : E["Relatorio"]; var it = r["Itens"].L;
        SalvarPdf(NomeLg(), delegate {
            var p = new Pdf(LogoJpg(), "Mais Detect · Mais Dados · Logs da máquina"); p.Cabecalho("Logs da máquina", "Cliente " + R["Cliente"].Ou("-") + " · Máquina " + R["Maquina"].Ou(Environment.MachineName) + "\nDe " + de.ToString("dd/MM/yyyy") + " a " + ate.ToString("dd/MM/yyyy") + " · Emitido em " + DateTime.Now.ToString("dd/MM/yyyy HH:mm"), null, null);
            p.Texto(Ui.Pl(it.Count, "registro", "registros") + (r["Total"].I > it.Count ? ", os mais recentes de " + (r["Cortado"].B ? "mais de " : "") + Ui.Num(r["Total"].N) : "") + ".");
            p.Tabela("Gravidade|Quando|Tipo|O que aconteceu|O que foi feito", "12|16|14|42|16", it.Select(x => new[] { x["Gravidade"].S, QuandoLg(x), TipoLg(x), x["Mensagem"].S, AcaoLg(x) }), true); return p;
        });
    }
}
}
