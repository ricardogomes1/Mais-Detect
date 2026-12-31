// Mais Detect - janela propria: abas de monitoramento, inventario, correcoes, portas, rede, alertas e sistema.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Controls.Primitives;

namespace MaisDetect {
public partial class Painel {
    void Desenhar(J R) {
        J I = R["Inventario"];
        if (E == null && (aba == "achados" || aba == "eventos" || aba == "portas" || aba == "softwares" || aba == "updates" || aba == "inventario" || aba == "sistema")) {
            Add(Ui.Vazio(offline ? "Ainda não há resultado para mostrar." : "Aguardando a primeira verificação. Os resultados aparecem em instantes...")); return;
        }
        switch (aba) {
            case "achados": TelaGeral(R, I); break;
            case "eventos":
                Add(Ui.Sub("Eventos de segurança do Windows e mudanças entre verificações, do mais novo para o mais antigo."));
                Add(Ui.Tabela("Quando|Status|Tipo|Detalhe", "a|a|a|*", Enumerable.Reverse(Eventos).Select(e => new object[] { Ui.Curto(Ui.Data(e["Data"])), Ui.Tag(e["Status"].S), e["Tipo"].S, Ui.Det(e["Mensagem"].S) }).ToList())); break;
            case "portas": TelaPortas(I); break;
            case "softwares": TelaSoftwares(R, I); break;
            case "updates":
                var u = InfoUpdates(R); Add(Ui.Aviso(u));
                if (I["AtualizacoesPendentes"].L.Count > 0) Add(Ui.Tabela("Atualização|Severidade|KB", "*|a|a", I["AtualizacoesPendentes"].L.Select(x => new object[] { x["Titulo"].S, x["Severidade"].S, x["KB"].S }).ToList())); break;
            case "inventario": TelaInventario(I); break;
            case "correcoes": TelaCorrecoes(); break;
            case "protecao": TelaProtecao(); break;
            case "regras": TelaRegras(); break;
            case "recomendacoes": TelaRecomendacoes(); break;
            case "implantacao": TelaImplantacao(); break;
            case "logs": TelaLogs(); break;
            case "bloqueio": TelaBloqueio(); break;
            case "rede": TelaRede(); break;
            case "limpeza": TelaLimpeza(); break;
            case "alertas": TelaAlertas(); break;
            default: TelaSistema(I); break;
        }
    }
    // Chamado a cada 2 s: carrega ou renova o que a aba aberta precisa
    void TarefasDaAba() {
        if (offline) return;
        var ag = DateTime.Now;
        if ((aba == "correcoes" || aba == "portas") && (corr == null || (ag - corrT).TotalSeconds > 60)) CarregarCorr();
        if ((aba == "protecao" || aba == "bloqueio") && (prot == null || (ag - protT).TotalSeconds > 30)) CarregarProt();
        if (aba == "achados" && E != null && (prot == null || (ag - protT).TotalSeconds > 300)) CarregarProt();   // lista de IPs bloqueados
        if (aba == "sistema" && !contasOcup && (contas == null || (ag - contasT).TotalSeconds > 60)) CarregarContas();
        if (aba == "alertas" && alr == null) CarregarAlr();
        if (aba == "regras" ? !regOcup && !Testando && (reg == null || (ag - regT).TotalSeconds > 30) : aba == "logs" && reg == null) CarregarReg();
        if (aba == "logs" && !lgOcup && (lg == null || (lgN == 200 && (ag - lgT).TotalSeconds > 15))) CarregarLg();
        if (!recOcup && (rec == null || (ag - recT).TotalSeconds > (aba == "recomendacoes" ? 60 : 900))) CarregarRec(false);   // o menu mostra quantas sugestoes novas existem
        if (aba == "implantacao" && !impOcup && (imp == null || (ag - impT).TotalSeconds > (imp["Lendo"].B || imp["Trabalho"]["Andamento"].B ? 3 : 20))) CarregarImp(false);
        if (rede == null ? aba == "rede" : rede["Rodando"].B) CarregarRede(rede == null);
        if (limp == null ? aba == "limpeza" : (limp["Rodando"].B || (aba == "limpeza" && (ag - limpT).TotalSeconds > 15))) CarregarLimp();
    }
    static readonly HashSet<string> ocupado = new HashSet<string>();
    static J SemResposta(Exception e) { return new J(new Obj().P("Disponivel", false).P("Motivo", ErroRede(e))); }

    // ------------------------------------------------ Visao geral
    string filtro = "*"; double gPer = 168;
    void TelaGeral(J R, J I) {
        J S = I["Sistema"], Q = R["Resumo"]; int cr = Q["Critico"].I, al = Q["Alerta"].I; double nota = R["Pontuacao"].N; var ev = Eventos; var e24 = Eventos24();
        var ach = R["Achados"].L.OrderBy(a => Ui.Peso(a["Status"].S)).ThenBy(a => a["Categoria"].S, StringComparer.Create(Ui.Br, true)).ToList();
        Func<string, int> qt = s => ach.Count(a => a["Status"].S == s);
        // Coluna principal e coluna da direita. Em janela estreita, os três painéis ficam lado a lado logo abaixo dos números: nunca no fim, onde ninguém via
        var esq = new StackPanel(); var lat = Lado(new[] { PainelSaude(R, I, S, qt("OK"), ach.Count), PainelEventos(ev), PainelIps() });
        var g = new Grid(); g.ColumnDefinitions.Add(new ColumnDefinition()); var cl = new ColumnDefinition { Width = new GridLength(0) }; g.ColumnDefinitions.Add(cl); g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var bl = new Border { BorderBrush = Tema.P("bd"), Child = lat.Item1 }; g.Children.Add(esq); g.Children.Add(bl); int modo = -1;
        Action<double> arruma = w => {
            int m = w >= 1080 ? 3 : w >= 880 ? 2 : w >= 600 ? 1 : 0; if (m == modo) return; modo = m; bool larga = m >= 2; double folga = m == 3 ? 18 : 12;
            if (larga && bl.Parent != g) { esq.Children.Remove(bl); g.Children.Add(bl); } else if (!larga && bl.Parent == g) { g.Children.Remove(bl); esq.Children.Insert(1, bl); }
            cl.Width = new GridLength(m == 3 ? 306 : m == 2 ? 264 : 0); Grid.SetColumn(bl, larga ? 1 : 0); bl.Margin = new Thickness(larga ? folga : 0, 0, 0, 0); bl.Padding = new Thickness(larga ? folga : 0, 0, 0, 0); bl.BorderThickness = new Thickness(larga ? 1 : 0, 0, 0, 0); lat.Item2(m == 1);
        };
        Add(g); destino = esq;
        // Postura e numeros
        string nv = cr > 0 ? "critico" : (al > 0 || nota < 80) ? "alerta" : "ok"; int evc = e24.Count(e => e["Status"].S == "Critico");
        var tit = Ui.T("Postura de segurança", 15, "tx", true, false); var cab = new DockPanel(); var selo = (FrameworkElement)Ui.Selo(nv == "critico" ? "Crítica" : nv == "alerta" ? "Atenção" : "Protegida", nv); selo.Margin = new Thickness(0, 0, 9, 0);
        var quando = Ui.T("Última verificação " + Ui.Data(R["DataColeta"]) + (R["UltimaCompleta"].B ? " · completa " + Ui.Data(R["UltimaCompleta"]) : ""), 12, "mut", false, false); quando.TextTrimming = TextTrimming.CharacterEllipsis; quando.ToolTip = quando.Text; cab.SizeChanged += delegate { quando.Visibility = cab.ActualWidth < 560 ? Visibility.Collapsed : Visibility.Visible; };
        DockPanel.SetDock(acoes, Dock.Right); cab.Children.Add(selo); cab.Children.Add(acoes); cab.Children.Add(quando);
        var hist = E["Historico"].L.Where(x => x["Data"].D != null && x["Data"].D.Value > DateTime.Now.AddDays(-7)).ToList(); string antes = hist.Count > 1 && hist[0]["Pontuacao"].N != nota ? "era " + hist[0]["Pontuacao"].S + " em " + hist[0]["Data"].D.Value.ToString("dd/MM") : qt("OK") + " em ordem";
        var pp = Ui.Painel(tit, cab, Ui.Cartoes(Ui.Cartao("Pontuação", nota.ToString("0"), "tx", (nota >= 80 ? "Boa" : nota >= 50 ? "Regular" : "Ruim") + " · " + antes, 25, "alvo"),
            Ui.Cartao("Críticos", cr.ToString(), "tx", cr > 0 ? "pedem ação imediata" : "nenhum item crítico", 25, "aviso", "critico"),
            Ui.Cartao("Alertas", al.ToString(), "tx", Ui.Pl(qt("Info"), "informativo", "informativos") + " · " + qt("Erro") + " sem leitura", 25, "sino", "alerta"),
            Ui.Cartao("Eventos 24 h", e24.Count.ToString(), "tx", Ui.Pl(evc, "crítico", "críticos") + " · " + ev.Count + " no histórico", 25, "eventos"))); cab.HorizontalAlignment = HorizontalAlignment.Stretch; ((FrameworkElement)((DockPanel)pp.Child).Children[1]).Margin = new Thickness(0); Add(pp);
        arruma(rol.ActualWidth > 0 ? rol.ActualWidth - 44 : 900); g.SizeChanged += delegate { arruma(g.ActualWidth); };
        // Historico e situacao lado a lado
        var par = new Grid(); var c2 = new ColumnDefinition { Width = new GridLength(1.05, GridUnitType.Star), MinWidth = 0 }; par.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.9, GridUnitType.Star) }); par.ColumnDefinitions.Add(c2); par.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); par.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var ph = PainelHistorico(); var ps = PainelSituacao(ach.Count, qt, cr, al); par.Children.Add(ph); par.Children.Add(ps);
        bool? junto = null; Action<double> lado = w => { bool j = w >= 640; if (junto == j) return; junto = j; c2.Width = new GridLength(j ? 1.05 : 0, GridUnitType.Star); Grid.SetColumn(ps, j ? 1 : 0); Grid.SetRow(ps, j ? 0 : 1); ps.Margin = new Thickness(j ? 16 : 0, 0, 0, 16); }; lado(700); par.SizeChanged += delegate { lado(par.ActualWidth); }; Add(par);
        // Achados
        var chips = new[] { "*", "Critico", "Alerta", "Info", "OK", "Erro" }.Where(s => s == "*" || qt(s) > 0).Select(s => Ui.Chip((s == "*" ? "Todos " + ach.Count : Ui.NomeSt[s] + " " + qt(s)), filtro == s, delegate { filtro = s; ignMsg = null; Render(); })).ToList();
        var ign = R["Ignorados"].L; if (ign.Count > 0) chips.Add(Ui.Chip("Ignorados " + ign.Count, filtro == "ign", delegate { filtro = "ign"; ignMsg = null; Render(); })); else if (filtro == "ign") filtro = "*";
        Add(Ui.H3("Achados")); Add(Ui.Chips(chips.ToArray())); Add(Ui.Aviso(ignMsg)); var vis = ach.Where(a => filtro == "*" || a["Status"].S == filtro).ToList();
        if (filtro == "ign") TabelaIgnorados(ign);
        else Add(Ui.Tabela("Status|Categoria|Achado|Recomendação", "a|a|3*|2*", vis.Select(a => new object[] { Ui.Tag(a["Status"].S), a["Categoria"].S, Ui.NegDet(a["Item"].S, a["Detalhe"].S), Ui.Det(a["Recomendacao"].S) }).ToList(), i => AbrirAchado(vis[i])));
        Add(Ui.Det("Agente v" + R["Agente"].S + " · Pontuação = 100 - 10 por crítico (até 50) - 2 por alerta (até 40)"));
    }
    // Os tres paineis da direita: um embaixo do outro, ou lado a lado quando descem para o fim
    static Tuple<Grid, Action<bool>> Lado(Border[] ps) {
        var g = new Grid(); foreach (var p in ps) { g.ColumnDefinitions.Add(new ColumnDefinition()); g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); g.Children.Add(p); }
        Action<bool> a = deitado => { for (int i = 0; i < ps.Length; i++) { Grid.SetColumn(ps[i], deitado ? i : 0); Grid.SetRow(ps[i], deitado ? 0 : i); Grid.SetColumnSpan(ps[i], deitado ? 1 : ps.Length); ps[i].Margin = new Thickness(deitado && i > 0 ? 16 : 0, 0, 0, 16); } };
        a(false); return Tuple.Create(g, a);
    }
    static TextBlock TitPainel(string t) { return Ui.T(t, 15, "tx", true, false); }
    static Border Corpo(double lados, double alto, params UIElement[] f) { var c = Ui.Cartela(Ui.Pilha(f)); c.Padding = new Thickness(lados, alto, lados, alto); return c; }
    Border PainelSaude(J R, J I, J S, int ok, int total) {
        var barras = new StackPanel(); Action pinta = delegate {
            barras.Children.Clear(); J q = st != null ? st["Recursos"] : J.Vazio; if (q.Nulo) q = I["Recursos"]; if (q.Nulo) return;
            barras.Children.Add(Ui.Barra("CPU em uso", q["Cpu"].N, q["Cpu"].S + "%", q["CpuAlta"].B ? "gcr" : q["Cpu"].N >= q["LimiteCpu"].N ? "gal" : "gin"));
            barras.Children.Add(Ui.Barra("Memória em uso", q["Ram"].N, q["Ram"].S + "%", q["RamAlta"].B ? "gcr" : q["Ram"].N >= q["LimiteRam"].N ? "gal" : "gin"));
        };
        pinta(); aoVivo = pinta;
        var dk = I["Discos"].L; J c = dk.FirstOrDefault(x => x["Unidade"].S.StartsWith("C", StringComparison.OrdinalIgnoreCase)) ?? dk.FirstOrDefault();
        double okp = Math.Round(100.0 * ok / Math.Max(1, total)); string lig = "-"; var b = S["UltimoBoot"].D; if (b != null) { double h = (DateTime.Now - b.Value).TotalHours; if (h > 0) lig = h < 48 ? h.ToString("0.0", Ui.Br) + " h" : Math.Floor(h / 24) + " dias"; }
        return Ui.Painel(TitPainel("Saúde da máquina"), Ui.Link("Inventário", delegate { Ir("inventario"); }), Corpo(14, 11, barras,
            c == null ? null : Ui.Barra("Disco " + c["Unidade"].S + " em uso", 100 - c["PctLivre"].N, (100 - c["PctLivre"].N).ToString("0.#", Ui.Br) + "%", c["PctLivre"].N < 10 ? "gcr" : c["PctLivre"].N < 20 ? "gal" : "gin"), Ui.Barra("Itens em ordem", okp, okp + "%", "gok"),
            Ui.Det(Ui.Junta(" · ", "Ligada há " + lig, S["MemoriaGB"].Nulo ? "" : S["MemoriaGB"].S + " GB de memória", S["Dominio"].B ? "Domínio " + S["Dominio"].S : "", S["Modelo"].S))));
    }
    static string Curta(J d) { var x = d.D; return x == null ? "" : x.Value.ToString(x.Value.Date == DateTime.Today ? "HH:mm" : "dd/MM", Ui.Br); }
    static string Encurta(string t, int max) { if (t.Length <= max) return t; int k = t.LastIndexOf(' ', max - 1); return t.Substring(0, k > max / 2 ? k : max - 1).TrimEnd(' ', ',', '.', ';') + "…"; }
    Border PainelEventos(List<J> ev) {
        var l = Enumerable.Reverse(ev).Take(4).ToList(); var g = new Grid(); g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); g.ColumnDefinitions.Add(new ColumnDefinition()); g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        for (int i = 0; i < l.Count; i++) {
            string s = l[i]["Status"].S, c = Ui.CorSt(s); g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            if (i < l.Count - 1) { var r = new Border { Width = 1, Background = Tema.P("bd"), Margin = new Thickness(0, 27, 0, 0), HorizontalAlignment = HorizontalAlignment.Center }; Grid.SetRow(r, i); g.Children.Add(r); }
            var q = Ui.Quadro(s == "Critico" || s == "Erro" ? "aviso" : s == "Alerta" ? "sino" : s == "OK" ? "protecao" : "info", c, 26, 13); q.BorderBrush = Tema.Suave(c, 150); q.BorderThickness = new Thickness(1); q.VerticalAlignment = VerticalAlignment.Top;
            string msg = l[i]["Mensagem"].S; var m = Ui.Det(Encurta(msg, 58)); m.ToolTip = msg; m.VerticalAlignment = VerticalAlignment.Top; var tx = Ui.Pilha(Ui.Neg(l[i]["Tipo"].S), m); tx.Margin = new Thickness(10, 0, 8, i < l.Count - 1 ? 11 : 0);
            var h = Ui.Det(Curta(l[i]["Data"])); h.VerticalAlignment = VerticalAlignment.Top; h.Margin = new Thickness(0, 1, 0, 0); Grid.SetColumn(tx, 1); Grid.SetColumn(h, 2); foreach (var x in new UIElement[] { q, tx, h }) { Grid.SetRow(x, i); g.Children.Add(x); }
        }
        return Ui.Painel(TitPainel("Últimos eventos"), Ui.Link("Ver todos", delegate { Ir("eventos"); }), Corpo(13, 12, l.Count == 0 ? (UIElement)Ui.Det("Nenhum evento registrado ainda.") : g));
    }
    Border PainelIps() {
        J S = prot == null ? J.Vazio : prot["Status"]; var p = new StackPanel(); var l = Enumerable.Reverse(S["Bloqueios"].L).Take(3).ToList(); int n = S["Bloqueios"].L.Count;
        foreach (var b in l) {
            var h = Ui.Det(Curta(b["CriadoEm"])); h.Margin = new Thickness(8, 0, 0, 0); DockPanel.SetDock(h, Dock.Right); var m = Ui.T(b["Motivo"].Ou("Bloqueado"), 12, "mut", false, false); m.TextTrimming = TextTrimming.CharacterEllipsis; m.ToolTip = b["Motivo"].S;
            var d = new DockPanel(); d.Children.Add(h); d.Children.Add(Ui.Pilha(Ui.Neg(b["Ip"].S), m)); p.Children.Add(new Border { BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(0, p.Children.Count == 0 ? 0 : 1, 0, 0), Padding = new Thickness(13, 6, 13, 7), Child = d });
        }
        if (l.Count == 0) { var v = Ui.Det(prot == null ? "Consultando a proteção..." : S.Nulo ? "Não consegui consultar a proteção." : !S["Instalada"].B ? "A proteção não está instalada nesta máquina." : "Nenhum IP bloqueado agora."); v.Margin = new Thickness(13, 11, 13, 12); p.Children.Add(v); }
        return Ui.Painel(TitPainel("IPs bloqueados" + (n > 3 ? " (" + n + ")" : "")), Ui.Link(l.Count == 0 ? "Ver proteção" : "Ver todos", delegate { Ir("protecao"); }), Ui.Cartela(p));
    }
    Border PainelSituacao(int total, Func<string, int> qt, int cr, int al) {
        var ps = new[] { Tuple.Create("Críticos", qt("Critico"), "gcr"), Tuple.Create("Alertas", qt("Alerta"), "gal"), Tuple.Create("Informativos", qt("Info"), "gin"), Tuple.Create("Em ordem", qt("OK"), "gok"), Tuple.Create("Sem leitura", qt("Erro"), "ger") }.Where(x => x.Item2 > 0 || x.Item3 != "ger").ToList();
        var anel = new Grid { Width = 156, Height = 156, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 12, 0, 12) }; const double r = 70, m = 78; double ini = 0; int cheias = ps.Count(x => x.Item2 > 0);
        if (cheias < 2) { var u = ps.FirstOrDefault(x => x.Item2 > 0); anel.Children.Add(new Ellipse { Width = 2 * r + 14, Height = 2 * r + 14, Stroke = Tema.P(u == null ? "trk" : u.Item3), StrokeThickness = 14 }); }
        else foreach (var x in ps.Where(x => x.Item2 > 0)) {
            double tam = 2 * Math.PI * x.Item2 / total, folga = Math.Min(0.03, tam / 4), a = ini + folga, b = ini + tam - folga; ini += tam;
            var f = new PathFigure { StartPoint = new Point(m + r * Math.Sin(a), m - r * Math.Cos(a)), IsFilled = false }; f.Segments.Add(new ArcSegment(new Point(m + r * Math.Sin(b), m - r * Math.Cos(b)), new Size(r, r), 0, b - a > Math.PI, SweepDirection.Clockwise, true));
            anel.Children.Add(new Path { Data = new PathGeometry(new[] { f }), Stroke = Tema.P(x.Item3), StrokeThickness = 14 });
        }
        var tx = Ui.Pilha(Ui.Det("Itens verificados"), Ui.T(total.ToString(), 25, "tx", true)); foreach (TextBlock t in tx.Children) t.HorizontalAlignment = HorizontalAlignment.Center; tx.VerticalAlignment = VerticalAlignment.Center; anel.Children.Add(tx);
        var leg = new Grid(); foreach (var w in new[] { GridLength.Auto, new GridLength(1, GridUnitType.Star), GridLength.Auto, new GridLength(42) }) leg.ColumnDefinitions.Add(new ColumnDefinition { Width = w });
        for (int i = 0; i < ps.Count; i++) {
            leg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); var pc = Ui.Det(Math.Round(100.0 * ps[i].Item2 / Math.Max(1, total)) + "%"); pc.HorizontalAlignment = HorizontalAlignment.Right;
            var cs = new UIElement[] { new Ellipse { Width = 9, Height = 9, Fill = Tema.P(ps[i].Item3), Margin = new Thickness(0, 1, 9, 0) }, Ui.T(ps[i].Item1), Ui.Neg(ps[i].Item2.ToString()), pc }; for (int k = 0; k < 4; k++) { Grid.SetRow(cs[k], i); Grid.SetColumn(cs[k], k); if (k > 0) ((FrameworkElement)cs[k]).Margin = new Thickness(0, 3, 0, 3); leg.Children.Add(cs[k]); }
        }
        string cor = cr > 0 ? "critico" : al > 0 ? "alerta" : "ok"; var ic = (FrameworkElement)Ui.Icone(cor == "ok" ? "protecao" : "aviso", Tema.P(cor), 16); ic.Margin = new Thickness(0, 0, 8, 0); var av = new DockPanel(); av.Children.Add(ic);
        if (cor != "ok") { var lk = Ui.Link(cr > 0 ? "Corrigir" : "Ver", delegate { if (cr > 0) Ir("correcoes"); else { filtro = "Alerta"; Render(); } }); lk.Foreground = Tema.P(cor); DockPanel.SetDock(lk, Dock.Right); av.Children.Add(lk); }
        av.Children.Add(Ui.T(cr > 0 ? Ui.Pl(cr, "item crítico", "itens críticos") : al > 0 ? Ui.Pl(al, "alerta para revisar", "alertas para revisar") : "Nada para corrigir"));
        var ba = new Border { Background = Tema.P(cor + "s"), CornerRadius = new CornerRadius(9), Padding = new Thickness(11, 5, 6, 6), Margin = new Thickness(10, 0, 10, 10), Child = av }; var bl = new Border { BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(14, 8, 14, 9), Child = leg };
        var d = new DockPanel(); DockPanel.SetDock(ba, Dock.Bottom); DockPanel.SetDock(bl, Dock.Bottom); d.Children.Add(ba); d.Children.Add(bl); d.Children.Add(anel); return Ui.Painel(TitPainel("Achados por situação"), null, Ui.Cartela(d));
    }
    // ------------------------------------------------ Grafico da pontuacao
    List<Tuple<DateTime, double>> PontosGrafico() {
        var ps = E["Historico"].L.Where(x => x["Data"].D != null).Select(x => Tuple.Create(x["Data"].D.Value, x["Pontuacao"].N)); if (gPer > 0) { var lim = DateTime.Now.AddHours(-gPer); ps = ps.Where(p => p.Item1 >= lim); }
        var l = ps.ToList(); return l.Count > 300 ? l.Skip(l.Count - 300).ToList() : l;
    }
    static UIElement LegendaLinha(string t, string c, bool tracejada) {
        var l = new Line { X1 = 0, X2 = 16, Y1 = 8, Y2 = 8, Stroke = Tema.P(c), StrokeThickness = tracejada ? 1.5 : 2, Margin = new Thickness(16, 1, 6, 0) }; if (tracejada) l.StrokeDashArray = new DoubleCollection(new double[] { 2.5, 2 });
        var p = new StackPanel { Orientation = Orientation.Horizontal }; p.Children.Add(l); p.Children.Add(Ui.Det(t)); return p;
    }
    Border PainelHistorico() {
        var l = PontosGrafico(); Func<Func<double>, string> nm = f => l.Count == 0 ? "-" : f().ToString("0"); var mini = new UniformGrid { Rows = 1, Margin = new Thickness(0, 10, 0, 9) };
        foreach (var x in new[] { Tuple.Create("Agora", nm(() => l[l.Count - 1].Item2)), Tuple.Create("Mais baixa", nm(() => l.Min(p => p.Item2))), Tuple.Create("Mais alta", nm(() => l.Max(p => p.Item2))) }) mini.Children.Add(new Border { BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(mini.Children.Count == 0 ? 0 : 1, 0, 0, 0), Padding = new Thickness(mini.Children.Count == 0 ? 0 : 14, 0, 0, 0), Child = Ui.Pilha(Ui.Det(x.Item1), Ui.T(x.Item2, 17, "tx", true)) });
        var bm = new Border { BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(0, 0, 0, 1), Margin = new Thickness(14, 0, 14, 0), Child = mini }; var leg = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 7, 14, 4) }; leg.Children.Add(LegendaLinha("Pontuação", "link", false)); leg.Children.Add(LegendaLinha("Nível bom (80)", "mut", true));
        var tela = new Canvas { MinHeight = 215, ClipToBounds = true, Background = Brushes.Transparent, Margin = new Thickness(14, 0, 14, 8) }; tela.SizeChanged += delegate { Grafico(tela, l); };
        var d = new DockPanel(); DockPanel.SetDock(bm, Dock.Top); DockPanel.SetDock(leg, Dock.Top); d.Children.Add(bm); d.Children.Add(leg); d.Children.Add(tela);
        var per = Ui.Chips(new[] { Tuple.Create("24 h", 24.0), Tuple.Create("7 dias", 168.0), Tuple.Create("Tudo", 0.0) }.Select(p => Ui.Chip(p.Item1, gPer == p.Item2, delegate { gPer = p.Item2; Render(); })).ToArray()); per.Margin = new Thickness(0);
        return Ui.Painel(TitPainel("Pontuação ao longo do tempo"), per, Ui.Cartela(d));
    }
    void Grafico(Canvas g, List<Tuple<DateTime, double>> l) {
        g.Children.Clear(); double W = g.ActualWidth, H = g.ActualHeight; if (W < 60 || H < 60) return;
        Action<string, double, double> tx = (s, x, y) => { var t = Ui.T(s, 11, "mut", false, false); Canvas.SetLeft(t, x); Canvas.SetTop(t, y); g.Children.Add(t); };
        if (l.Count < 2) { tx(gPer > 0 && E["Historico"].L.Count > 1 ? "Poucas verificações neste período." : "O gráfico aparece a partir da segunda verificação.", 8, H / 2 - 10); return; }
        double pl = 30, pr = 6, pt = 8, pb = 24; Func<int, double> X = i => pl + (W - pl - pr) * i / (l.Count - 1); Func<double, double> Y = v => pt + (H - pt - pb) * (1 - Math.Max(0, Math.Min(100, v)) / 100);
        foreach (var v in new[] { 0, 25, 50, 75, 100 }) { g.Children.Add(new Line { X1 = pl, X2 = W - pr, Y1 = Y(v), Y2 = Y(v), Stroke = Tema.P("bd"), StrokeThickness = 1 }); tx(v.ToString(), 2, Y(v) - 8); }
        // Curva suave entre os pontos, sem passar dos valores reais; com muitos pontos, linha reta
        Func<bool, Geometry> traco = area => {
            var f = new PathFigure { StartPoint = new Point(X(0), Y(l[0].Item2)), IsClosed = area, IsFilled = area };
            for (int i = 1; i < l.Count; i++) { var b = new Point(X(i), Y(l[i].Item2)); double mx = (X(i - 1) + X(i)) / 2; if (l.Count > 80) f.Segments.Add(new LineSegment(b, true)); else f.Segments.Add(new BezierSegment(new Point(mx, Y(l[i - 1].Item2)), new Point(mx, b.Y), b, true)); }
            if (area) { f.Segments.Add(new LineSegment(new Point(X(l.Count - 1), Y(0)), false)); f.Segments.Add(new LineSegment(new Point(X(0), Y(0)), false)); } var p = new PathGeometry(new[] { f }); p.Freeze(); return p;
        };
        g.Children.Add(new Path { Data = traco(true), Fill = Tema.P("link"), Opacity = 0.14 }); g.Children.Add(new Line { X1 = pl, X2 = W - pr, Y1 = Y(80), Y2 = Y(80), Stroke = Tema.P("mut"), StrokeThickness = 1.5, StrokeDashArray = new DoubleCollection(new double[] { 2.5, 2 }) });
        g.Children.Add(new Path { Data = traco(false), Stroke = Tema.P("link"), StrokeThickness = 2, StrokeLineJoin = PenLineJoin.Round });
        // Datas: sem repetir o mesmo texto
        bool dias = (l[l.Count - 1].Item1 - l[0].Item1).TotalDays > 3; int n = Math.Min(l.Count, Math.Max(2, (int)(W / (dias ? 80 : 110)))); string ult = ""; for (int k = 0; k < n; k++) { int i = (int)Math.Round(k * (l.Count - 1.0) / (n - 1)); string s = l[i].Item1.ToString(gPer == 24 ? "HH:mm" : dias ? "dd/MM" : "dd/MM HH:mm"); if (s == ult) continue; ult = s; double m = s.Length * 5.8; tx(s, Math.Min(W - m - 2, Math.Max(pl, X(i) - m / 2)), H - 18); }
        // Ponto mais perto do mouse, com data e valor
        var bola = new Ellipse { Width = 9, Height = 9, Fill = Tema.P("card"), Stroke = Tema.P("link"), StrokeThickness = 2, IsHitTestVisible = false, Visibility = Visibility.Collapsed }; TextBlock t1 = Ui.T("", 12, "tx", true, false), t2 = Ui.T("", 12, "mut", false, false);
        var dica = new Border { Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), Padding = new Thickness(10, 5, 10, 6), Child = Ui.Pilha(t1, t2), IsHitTestVisible = false, Visibility = Visibility.Collapsed }; g.Children.Add(bola); g.Children.Add(dica);
        Action<double> mostra = x => {
            int i = Math.Max(0, Math.Min(l.Count - 1, (int)Math.Round((x - pl) / (W - pl - pr) * (l.Count - 1)))); t1.Text = l[i].Item1.ToString("dd/MM 'às' HH:mm"); t2.Text = "Pontuação: " + l[i].Item2.ToString("0"); bola.Visibility = dica.Visibility = Visibility.Visible; dica.Measure(new Size(400, 200));
            Canvas.SetLeft(bola, X(i) - 4.5); Canvas.SetTop(bola, Y(l[i].Item2) - 4.5); double lw = dica.DesiredSize.Width, lh = dica.DesiredSize.Height; Canvas.SetLeft(dica, X(i) + 12 + lw > W ? X(i) - 12 - lw : X(i) + 12); Canvas.SetTop(dica, Math.Max(0, Math.Min(H - lh - 2, Y(l[i].Item2) + 8)));
        };
        g.Tag = mostra; if (graficoLigado == g) return; graficoLigado = g;
        g.MouseMove += delegate(object s, System.Windows.Input.MouseEventArgs e) { var f = g.Tag as Action<double>; if (f != null) f(e.GetPosition(g).X); };
        g.MouseLeave += delegate { foreach (UIElement e in g.Children) if ((e is Border) || (e is Ellipse)) e.Visibility = Visibility.Collapsed; };
    }
    Canvas graficoLigado;

    // ------------------------------------------------ Softwares, atualizacoes, inventario, sistema
    void TelaSoftwares(J R, J I) {
        var d = I["SoftwaresDesatualizados"].L; var ach = R["Achados"].L;
        var res = ach.FirstOrDefault(a => a["Categoria"].S == "Softwares" && new[] { "Softwares desatualizados", "Verificação de versões indisponível", "winget não respondeu" }.Contains(a["Item"].S));
        if (d.Count > 0) Add(Ui.Aviso("al", d.Count + " programa(s) com versão nova disponível", "Atualize com: winget upgrade --all"));
        else if (ach.Any(a => a["Categoria"].S == "Softwares desatualizados" && a["Item"].S == "Aguardando verificação completa")) Add(Ui.Aviso("in", "Aguardando a verificação completa", "As versões são consultadas na verificação completa."));
        else if (res != null) Add(res["Status"].S == "OK" ? Ui.Aviso("ok", "Programas atualizados", "O winget não encontrou versões novas.") : Ui.Aviso("in", res["Item"].S, res["Detalhe"].S));
        Add(Ui.H3("Desatualizados (" + d.Count + ")")); Add(Ui.Tabela("Programa|Versão|Disponível", "*|a|a", d.Select(s => new object[] { s["Nome"].S, s["Versao"].S, s["Disponivel"].S }).ToList()));
        var l = I["Softwares"].L; Add(Ui.H3("Instalados (" + l.Count + ")")); Add(Ui.Tabela("Programa|Versão|Fabricante", "3*|a|2*", l.Select(s => new object[] { s["Nome"].S, s["Versao"].S, Ui.Det(s["Fabricante"].S) }).ToList()));
    }
    static Msg InfoUpdates(J R) {
        var ach = R["Achados"].L; var pend = R["Inventario"]["AtualizacoesPendentes"].L; Func<Func<J, bool>, J> acha = f => ach.FirstOrDefault(f);
        var erro = acha(a => (a["Categoria"].S == "Windows Update" || a["Categoria"].S == "Atualizações") && a["Status"].S == "Erro"); var ag = acha(a => a["Categoria"].S == "Windows Update" && a["Item"].S == "Aguardando verificação completa");
        var res = acha(a => a["Item"].S == "Atualizações pendentes"); var ult = acha(a => a["Item"].S == "Última atualização instalada");
        string q = Ui.Data(R["UltimaCompleta"]), x = ult == null ? "" : " Última atualização instalada: " + ult["Detalhe"].S + ".";
        if (pend.Count > 0) return new Msg(res != null && res["Status"].S == "Critico" ? "er" : "al", pend.Count + " atualização(ões) pendente(s)", "Consultado no Windows Update em " + q + "." + x);
        if (erro != null) return new Msg("er", "Não foi possível consultar o Windows Update", erro["Detalhe"].Ou(erro["Item"].S) + x);
        if (ag != null) return new Msg("in", "Aguardando a verificação completa", "As atualizações são consultadas na verificação completa, que roda logo após a primeira verificação." + x);
        if (res != null && res["Status"].S == "OK") return new Msg("ok", "Sistema atualizado", "Nenhuma atualização pendente no Windows Update (consultado em " + q + ")." + x);
        return new Msg("in", "Situação das atualizações ainda desconhecida", x.Trim());
    }
    static string DataIso(string s) { return string.IsNullOrEmpty(s) ? "-" : string.Join("/", s.Split('-').Reverse()); }
    void TelaInventario(J I) {
        J H = I["Hardware"], S = I["Sistema"];
        Add(Ui.Sub("Hardware, discos e rede desta máquina. O hardware é lido na verificação completa; o espaço em disco, em toda verificação."));
        Add(Ui.H3("Espaço em disco")); Add(Ui.Tabela("Unidade|Uso|Livre|Tamanho", "a|*|a|a", I["Discos"].L.Select(d => { double p = d["PctLivre"].N; string c = p < 5 ? "critico" : p < 10 ? "alerta" : "ok"; return new object[] { Ui.Neg(d["Unidade"].S + " " + d["Rotulo"].S), Ui.Pilha(Ui.Medidor(100 - p, c), Ui.Det((100 - p).ToString("0.#", Ui.Br) + "% usado")), Ui.T(d["LivreGB"].S + " GB (" + d["PctLivre"].S + "%)", 13, p < 10 ? c : "tx", true, false), Ui.Curto(d["TamanhoGB"].S + " GB") }; }).ToList()));
        J q = st != null && !st["Recursos"].Nulo ? st["Recursos"] : I["Recursos"];
        if (!q.Nulo) {
            Add(Ui.H3("CPU e memória")); Add(Ui.Sub("Resumo " + (q["Horas"].N >= 23 ? "das últimas 24 h" : "desde que o monitor ligou") + ". Muitos minutos no limite indicam máquina com pouco recurso. Limites: CPU " + q["LimiteCpu"].S + "% e memória " + q["LimiteRam"].S + "%, na média de " + q["Minutos"].S + " min (mude na aba Alertas)."));
            Func<string, string, object[]> ln = (n, k) => new object[] { Ui.Neg(n), q[k].S + "%", q[k + "Media"].S + "%", q[k + "Max"].S + "%", q[k + "MinLimite"].S + " min", q[k + "Alta"].B ? Ui.Linha(Ui.Tag("Alerta"), Ui.Det("desde " + Ui.Data(q[k + "Desde"]))) : Ui.Tag("OK") };
            Add(Ui.Tabela("Recurso|Agora|Média|Pico|Tempo no limite|Situação", "*|a|a|a|a|*", new List<object[]> { ln("CPU", "Cpu"), ln("Memória", "Ram") }));
        }
        Fora(); if (H.Nulo) { Add(Ui.Aviso("in", "Hardware ainda não lido", "Aparece depois da primeira verificação completa, que começa logo após a primeira verificação.")); return; }
        Add(Ui.Cartoes(Ui.Cartao("Tipo", H["Tipo"].Ou("-"), "tx", null, 18), Ui.Cartao("Memória", H["MemoriaGB"].S + " GB", "tx", null, 18), Ui.Cartao("Núcleos / threads", H["Nucleos"].S + " / " + H["Threads"].S, "tx", null, 18), Ui.Cartao("Programas instalados", I["Softwares"].L.Count.ToString(), "tx", null, 18)));
        Add(Ui.H3("Equipamento")); Add(Ui.Box(Ui.Kv("Fabricante", H["Fabricante"].Ou("-"), "Modelo", H["Modelo"].Ou("-"), "Número de série", Ui.Neg(H["NumeroSerie"].Ou("-")), "Processador", H["Processador"].Ou("-"), "Placa-mãe", H["PlacaMae"].Ou("-"), "BIOS", H["BIOS"].S + (H["BIOSData"].B ? " de " + DataIso(H["BIOSData"].S) : ""), "Vídeo", H["Video"].Ou("-"), "TPM", H["TPM"].Ou("-"), "Windows instalado em", DataIso(H["WindowsInstaladoEm"].S), "Sistema", S["SO"].S + " " + S["Versao"].S)));
        J G = H["Garantia"]; string lk = G["Link"].S; Add(Ui.Aviso("in", "Garantia", G["Observacao"].S + " Número de série: " + G["NumeroSerie"].Ou("-") + ".", lk.StartsWith("https://") ? Ui.Linha(Ui.Btn("Consultar garantia no site " + G["Fabricante"].Ou("do fabricante") + " (abre o navegador)", delegate { AbrirLink(lk); })) : null));
        Add(Ui.H3("Discos físicos")); Add(Ui.Tabela("Disco|Tipo|Tamanho|Saúde", "*|a|a|a", H["DiscosFisicos"].L.Select(d => { string s = d["Saude"].S; bool ok = s == "" || s == "Healthy" || s == "OK"; return new object[] { d["Nome"].S, (d["Tipo"].S == "Unspecified" ? "-" : d["Tipo"].S) + " " + d["Barramento"].S, d["TamanhoGB"].S + " GB", ok ? Ui.Tag("OK") : Ui.Selo(s, "critico") }; }).ToList()));
        Add(Ui.H3("Memória")); Add(Ui.Tabela("Slot|Tamanho|Velocidade|Fabricante", "*|a|a|*", H["Memorias"].L.Select(m => new object[] { m["Slot"].S, m["GB"].S + " GB", m["MHz"].B ? m["MHz"].S + " MHz" : "-", Ui.Det(m["Fabricante"].S) }).ToList()));
        Add(Ui.H3("Rede (conectadas)")); Add(Ui.Tabela("Placa|IP|MAC|Velocidade", "2*|2*|a|a", H["Rede"].L.Select(n => new object[] { Ui.NegDet(n["Nome"].S, n["Descricao"].S), n["IPs"].S, n["MAC"].S, n["Velocidade"].S }).ToList()));
    }

    J contas; DateTime contasT; bool contasOcup; Msg contasMsg; readonly Dictionary<string, bool> contasMud = new Dictionary<string, bool>();
    async void CarregarContas() { if (!ocupado.Add("contas")) return; try { contas = await Get("api/contas"); } catch (Exception e) { contas = SemResposta(e); } contasT = DateTime.Now; ocupado.Remove("contas"); if (aba == "sistema") RenderAuto(); }
    static readonly Dictionary<string, string> NomeInv = new Dictionary<string, string> { { "Maquina", "Máquina" }, { "Dominio", "Domínio" }, { "ParteDeDominio", "Faz parte de domínio" }, { "SO", "Windows" }, { "Versao", "Versão" }, { "UltimoBoot", "Ligada desde" }, { "MemoriaGB", "Memória (GB)" }, { "Antivirus", "Antivírus" }, { "TempoReal", "Tempo real" }, { "ProtecaoAdulteracao", "Proteção contra adulteração" }, { "IdadeAssinaturas", "Idade das assinaturas (dias)" }, { "UltimaVarreduraDias", "Última varredura (dias)" } };
    void TelaSistema(J I) {
        Func<J, UIElement> kv = o => Ui.Kv(o.Pares.SelectMany(p => { string n; return new object[] { NomeInv.TryGetValue(p.Key, out n) ? n : p.Key, Regex.IsMatch(p.Value.S ?? "", @"^\d{4}-\d\d-\d\dT") ? Ui.Data(p.Value) : p.Value.Ou("-") }; }).ToArray());
        Add(Ui.Aviso(saMsg)); if (st != null) {
            // Enquanto o pedido não termina, a chave fica onde a pessoa deixou: a tela se redesenha sozinha a cada verificação
            var ch = Ui.Chave("Pedir a senha para abrir o Mais Detect nesta máquina", saQuer != null ? "Aplicando..." : "Ligar ou desligar pede a senha. Desligada, a tela abre direto, mas toda mudança pede a senha.", saQuer ?? !st["SenhaAbrir"].Falso, SenhaAbrir); ch.IsEnabled = saQuer == null;
            Add(Ui.Box(Ui.T("Senha para abrir", 15, "tx", true), ch));
            PainelSoc(st["Soc"]);
        }
        Add(Ui.Box(Ui.T("Sistema", 15, "tx", true), kv(I["Sistema"]))); Add(Ui.Box(Ui.T("Defender", 15, "tx", true), kv(I["Defender"])));
        Add(Ui.H3("Firewall")); Add(Ui.Tabela("Perfil|Ativo|Entrada padrão", "*|*|*", I["Firewall"].L.Select(f => new object[] { f["Perfil"].S, f["Ativo"].B ? Ui.T("Sim") : Ui.T("Não", 13, "critico", true), f["EntradaPadrao"].S }).ToList()));
        Add(Ui.Box(Ui.T("Administradores", 15, "tx", true), Ui.T(I["Administradores"].Ou("-")))); Add(Ui.H3("Contas locais"));
        if (contas == null || contas["Disponivel"].Falso) {
            if (contas != null) Add(Ui.Aviso("in", "Não dá para desabilitar contas aqui", contas["Motivo"].S));
            Add(Ui.Tabela("Conta|Ativa|Último logon", "*|a|a", I["Contas"].L.Select(c => new object[] { c["Nome"].S, c["Ativa"].B ? "Sim" : "Não", Ui.Data(c["UltimoLogon"]) }).ToList())); return;
        }
        var l = contas["Contas"].L; foreach (var s in contasMud.Keys.ToList()) { var c = l.FirstOrDefault(x => x["Sid"].S == s); if (c == null || c["Ativa"].B == contasMud[s]) contasMud.Remove(s); }
        Add(Ui.Sub("Marque a caixinha para desabilitar o usuário e clique em Aplicar. Desmarque para habilitar de novo. Nada é apagado.")); Add(Ui.Aviso(contasMsg));
        Add(Ui.Tabela("Desabilitar|Conta|Situação|Último logon", "a|*|a|a", l.Select(c => { string sid = c["Sid"].S; bool ativa = contasMud.ContainsKey(sid) ? contasMud[sid] : c["Ativa"].B; return new object[] { Ui.Check("", !ativa, v => { contasMud[sid] = !v; contasMsg = null; Render(); }, !c["Trava"].B && !contasOcup), Ui.NegDet(c["Nome"].S, Ui.Junta(" · ", c["Admin"].B ? "Administrador" : "", c["Sessao"].B ? "Com sessão aberta agora" : "", c["Servicos"].B ? "Usada pelos serviços: " + c["Servicos"].S : "", c["Trava"].S)), c["Ativa"].B ? Ui.Selo("Ativa", "ok") : Ui.Selo("Desabilitada", "info"), Ui.Data(c["UltimoLogon"]) }; }).ToList()));
        if (contasMud.Count > 0) {
            var des = l.Where(c => contasMud.ContainsKey(c["Sid"].S) && c["Ativa"].B).ToList(); var hab = l.Where(c => contasMud.ContainsKey(c["Sid"].S) && !c["Ativa"].B).ToList(); Func<List<J>, string> nm = x => string.Join(", ", x.Select(c => c["Nome"].S));
            var av = des.Where(c => c["Sessao"].B).Select(c => c["Nome"].S + " está com sessão aberta: ela continua até sair, depois não entra mais.").Concat(des.Where(c => c["Servicos"].B).Select(c => "Os serviços que usam " + c["Nome"].S + " param de iniciar: " + c["Servicos"].S + ".")).ToList(); if (des.Count > 0) av.Add("Quem estiver desabilitado não entra mais nesta máquina, nem pela Área de Trabalho Remota.");
            Add(Ui.Aviso("al", Ui.Junta(" · ", des.Count > 0 ? "Desabilitar: " + nm(des) : "", hab.Count > 0 ? "Habilitar: " + nm(hab) : ""), string.Join("\n", av), Ui.Linha(Ui.Btn(contasOcup ? "Aplicando..." : "Aplicar", AplicarContas, true, !contasOcup), Ui.Btn("Cancelar", delegate { contasMud.Clear(); Render(); }, false, !contasOcup))));
        }
    }
    // ---- Envio ao Mais Detect SOC: so o endereco; a maquina entra no cliente com o nome dado na instalacao
    Msg socMsg; bool socOcup; string socEnd = "", marcaSoc = "";
    void PainelSoc(J s) {
        Add(Ui.Aviso(socMsg));
        if (!s["Ligado"].B) {
            var c = Campo("socEnd", socEnd, v => socEnd = v, 300, !socOcup); System.Windows.Automation.AutomationProperties.SetName(c, "Endereço do SOC");
            c.KeyDown += (o, e) => { if (e.Key == System.Windows.Input.Key.Enter) LigarSoc(); };
            Add(Ui.Box(Ui.T("Mais Detect SOC", 15, "tx", true), Ui.Det("Para acompanhar esta máquina pelo SOC, informe o IP ou o nome do servidor dele. Exemplo: 200.10.20.30. Ela entra no cliente com o nome dado na instalação."), Ui.Linha(c, Ui.Btn(socOcup ? "Ligando..." : "Ligar ao SOC", LigarSoc, true, !socOcup)))); return;
        }
        if (s["Isolada"].B) Add(Ui.Aviso("er", "Esta máquina está fora da rede", "Isolada pela equipe do SOC (" + s["IsoladaPor"].S + "). Volta sozinha em " + Ui.Data(s["Isolada"]) + ".", Ui.Btn(socOcup ? "Voltando..." : "Voltar à rede agora", delegate { EnviarSoc(new Obj().P("Voltar", true), "De volta à rede"); }, false, !socOcup)));
        string sit = s["Erro"].B ? "Sem enviar: " + s["Erro"].S : s["Aguardando"].B ? "Esperando a equipe do SOC aceitar" : s["UltimoOk"].B ? "Enviando. Último envio em " + Ui.Data(s["UltimoOk"]) : "Ligado, primeiro envio em até 1 minuto";
        Add(Ui.Box(Ui.T("Mais Detect SOC", 15, "tx", true), Ui.Kv("Endereço", s["Url"].S.Replace("https://", ""), "Cliente", s["Cliente"].Ou("-"), "Situação", sit), s["Codigo"].B ? Ui.Kv("Código de conferência", s["Codigo"].S + " (igual ao da ficha desta máquina no SOC)") : null, Ui.Linha(Ui.Btn(socOcup ? "Aguarde..." : "Desligar do SOC", delegate { EnviarSoc(new Obj().P("Desligar", true), "Desligada do SOC"); }, false, !socOcup), Ui.Check("Aceitar ações pedidas pelo SOC", !s["RecusarAcoes"].B, v => EnviarSoc(new Obj().P("Aceitar", v), v ? "O SOC pode agir nesta máquina" : "O SOC só recebe informações"), !socOcup))));
    }
    void LigarSoc() { if (socEnd.Trim() != "" && !socOcup) EnviarSoc(new Obj().P("Endereco", socEnd), "Ligada ao SOC"); }
    async void EnviarSoc(Obj corpo, string bom) {
        socOcup = true; socMsg = null; Render(); var r = await Post("api/soc", corpo); socMsg = new Msg(r["Ok"].B ? "ok" : "er", r["Ok"].B ? bom : "Nada foi alterado", r["Mensagem"].S);
        if (r["Ok"].B) socEnd = ""; try { st = await Get("api/status", 30000); } catch (Exception e) { Log("SOC: " + e.Message); } socOcup = false; Render();
    }
    Msg saMsg; bool? saQuer;
    async void SenhaAbrir(bool v) {
        saQuer = v; saMsg = null; Render(); var r = await Post("api/senhaabrir", new Obj().P("Ligada", v)); saMsg = new Msg(r["Ok"].B ? "ok" : "er", r["Ok"].B ? (v ? "Senha para abrir ligada" : "Senha para abrir desligada") : "Nada foi alterado", r["Mensagem"].S);
        try { st = await Get("api/status", 30000); } catch (Exception e) { Log("Senha para abrir: " + e.Message); } saQuer = null; if (st["Trancado"].B) { saMsg = null; Trancar(true); } Render();
    }
    async void AplicarContas() {
        contasOcup = true; Render(); var r = await Post("api/contas/alterar", new Obj().P("Contas", contasMud.Select(p => new Obj().P("Sid", p.Key).P("Ativa", p.Value)).ToArray()));
        contasMsg = r["Ok"].B ? new Msg("ok", "Pronto", r["Feitas"].S) : new Msg("er", "Não foi possível alterar", Ui.Junta("\n", r["Mensagem"].S, r["Feitas"].B ? "Feito: " + r["Feitas"].S : ""));
        contasOcup = false; if (r["Ok"].B || r["Feitas"].B) contasMud.Clear(); contasT = DateTime.MinValue; Render(); CarregarContas();
    }

    // ------------------------------------------------ Correcoes
    J corr; DateTime corrT; Msg corrMsg, portMsg; HashSet<string> corrSel; bool corrOcup, portOcup;
    async void CarregarCorr() {
        if (!ocupado.Add("corr")) return; try { corr = await Get("api/correcoes"); } catch (Exception e) { corr = SemResposta(e); } corrT = DateTime.Now; ocupado.Remove("corr");
        if (corrSel == null) corrSel = new HashSet<string>(corr["Reforcos"].L.Where(r => r["Conforme"].Falso).Select(r => r["Reforco"].S));
        if (aba == "correcoes" || aba == "portas") RenderAuto();
    }
    void TelaCorrecoes() {
        if (corr == null) { Add(Ui.Vazio("Verificando o que pode ser corrigido...")); return; }
        if (!corr["Disponivel"].B) { Add(Ui.Aviso("er", "Correções indisponíveis", corr["Motivo"].S)); return; }
        var rf = corr["Reforcos"].L; var pend = rf.Where(r => r["Conforme"].Falso).ToList(); var sel = pend.Where(r => corrSel != null && corrSel.Contains(r["Reforco"].S)).ToList();
        if (pend.Count == 0) Add(Ui.Aviso("ok", "Nada para corrigir", "Todas as configurações que o Mais Detect sabe corrigir já estão corretas."));
        Add(Ui.Sub("Cada correção muda uma configuração do Windows, fica registrada e pode ser desfeita abaixo. Portas abertas não são fechadas aqui, só avisadas, porque podem estar abertas de propósito.")); Add(Ui.Aviso(corrMsg));
        Add(Ui.Tabela("|Correção|Situação atual|Status", "a|3*|2*|a", rf.Select(r => { string k = r["Reforco"].S; return new object[] { r["Conforme"].Falso ? Ui.Check("", corrSel != null && corrSel.Contains(k), v => { if (v) corrSel.Add(k); else corrSel.Remove(k); Render(); }, !corrOcup) : null, Ui.NegDet(r["Titulo"].S, r["Descricao"].S), Ui.Det(r["Atual"].S), r["Conforme"].Verdade ? Ui.Selo("Correto", "ok") : r["Conforme"].Falso ? Ui.Selo("Pendente", "alerta") : Ui.Selo("Não verificado", "erro") }; }).ToList()));
        if (pend.Count > 0) Add(Ui.Linha(Ui.Btn(corrOcup ? "Aplicando..." : "Aplicar correções selecionadas (" + sel.Count + ")", delegate { if (Dialogo.Confirmar(this, "Aplicar " + sel.Count + " correção(ões)?", "Vai alterar nesta máquina:\n\n• " + string.Join("\n• ", sel.Select(r => r["Titulo"].S)) + "\n\nTudo pode ser desfeito depois.", "Sim, aplicar")) AplicarCorr(sel.Select(r => r["Reforco"].S).ToArray()); }, true, sel.Count > 0 && !corrOcup)));
        var ac = corr["Acoes"].L; var nomes = rf.GroupBy(r => r["Reforco"].S).ToDictionary(g => g.Key, g => g.First()["Titulo"].S); Add(Ui.H3("Correções aplicadas (" + ac.Count + ")"));
        Add(Ui.Tabela("Quando|Ação|Por|", "a|*|a|a", Enumerable.Reverse(ac).Select(a => { string al = a["Alvo"].S, id = a["Id"].S, n = nomes.ContainsKey(al) ? nomes[al] : a["Tipo"].S == "BloqueioPorta" ? "Porta " + al + " fechada" : al; return new object[] { Ui.Curto(Ui.Data(a["CriadoEm"])), Ui.NegDet(n, Ui.Junta(" · ", a["Tipo"].S, a["Motivo"].S)), Ui.Det(a["Usuario"].S), Ui.Mini("Desfazer", delegate { Desfazer(id, "Desfazer \"" + n + "\"?", "A configuração volta ao valor anterior.", "Desfazer", "Desfeito", "A configuração voltou ao valor anterior."); }) }; }).ToList()));
    }
    static Msg MsgResultados(J r, string feito, string falhou, string dica, string campo) {
        var l = r["Resultados"].L; if (l.Count == 0) return new Msg(r["Ok"].B ? "ok" : "er", r["Ok"].B ? "Pronto" : "Não deu certo", r["Mensagem"].S);
        int ok = l.Count(x => x["Ok"].B), fal = l.Count - ok; return new Msg(fal > 0 ? "er" : "ok", Ui.Junta(" · ", ok > 0 ? ok + " " + feito : "", fal > 0 ? fal + " " + falhou : ""), Ui.Junta("\n", ok > 0 ? dica : "", string.Join("\n", l.Where(x => !x["Ok"].B).Select(x => x[campo].S + ": " + x["Mensagem"].S))));
    }
    async void AplicarCorr(string[] l) { corrOcup = true; Render(); var r = await Post("api/corrigir", new Obj().P("Reforcos", l)); corrMsg = MsgResultados(r, "correção(ões) aplicada(s)", "não aplicada(s)", "Uma nova verificação foi iniciada para atualizar os achados.", "Reforco"); corrOcup = false; corrSel = null; Render(); CarregarCorr(); }
    async void Desfazer(string id, string tit, string texto, string botao, string feito, string det) {
        if (!Dialogo.Confirmar(this, tit, texto, botao)) return; string onde = aba; var r = await Post("api/desfazer", new Obj().P("Id", id));
        var m = r["Ok"].B ? new Msg("ok", feito, det) : new Msg("er", "Não foi possível desfazer", r["Mensagem"].S);
        if (onde == "portas") portMsg = m; else if (onde == "correcoes") corrMsg = m; else protMsg = m;
        if (onde == "portas" || onde == "correcoes") { corrSel = null; CarregarCorr(); } else CarregarProt(); Render();
    }

    // ------------------------------------------------ Portas
    static readonly Dictionary<int, string> NomePorta = new Dictionary<int, string> { { 21, "FTP" }, { 22, "SSH" }, { 23, "Telnet" }, { 53, "DNS" }, { 69, "TFTP" }, { 80, "HTTP" }, { 135, "RPC do Windows" }, { 137, "NetBIOS" }, { 138, "NetBIOS" }, { 139, "NetBIOS/SMB" }, { 161, "SNMP" }, { 443, "HTTPS" }, { 445, "Compartilhamento de arquivos (SMB)" }, { 1433, "SQL Server" }, { 1434, "SQL Browser" }, { 1900, "SSDP/UPnP" }, { 3306, "MySQL" }, { 3389, "Área de Trabalho Remota (RDP)" }, { 5353, "mDNS" }, { 5355, "LLMNR" }, { 5357, "Descoberta de rede (WSD)" }, { 5432, "PostgreSQL" }, { 5900, "VNC" }, { 5985, "WinRM (gerenciamento remoto)" }, { 5986, "WinRM HTTPS" }, { 7680, "Otimização de Entrega do Windows" } };
    static readonly HashSet<int> PortaRisco = new HashSet<int> { 21, 23, 69, 135, 137, 138, 139, 161, 445, 1433, 1434, 1900, 3306, 3389, 5357, 5432, 5900, 5985, 5986 };
    static readonly Dictionary<int, string> PortaRemota = new Dictionary<int, string> { { 22, "SSH" }, { 3389, "Área de Trabalho Remota" }, { 5900, "VNC" }, { 5985, "WinRM" }, { 5986, "WinRM" } };
    static readonly Dictionary<int, string> PortaRede = new Dictionary<int, string> { { 135, "serviços do Windows na rede" }, { 139, "compartilhamento de arquivos" }, { 445, "compartilhamento de arquivos e impressoras" } };
    class PG { public string K, Prot, Acao = ""; public int Porta; public SortedSet<string> Proc = new SortedSet<string>(), End = new SortedSet<string>(); public bool Bloq; }
    readonly HashSet<string> portSel = new HashSet<string>();
    void TelaPortas(J I) {
        var gs = new Dictionary<string, PG>(); var ac = corr == null ? new List<J>() : corr["Acoes"].L.Where(a => a["Tipo"].S == "BloqueioPorta").ToList(); bool pode = corr != null && corr["Disponivel"].B;
        foreach (var p in I["Portas"].L) { string k = p["Protocolo"].S + "/" + p["Porta"].S; PG g; if (!gs.TryGetValue(k, out g)) gs[k] = g = new PG { K = k, Prot = p["Protocolo"].S, Porta = p["Porta"].I }; if (p["Processo"].B) g.Proc.Add(p["Processo"].S); g.End.Add(p["Endereco"].S); if (p["Bloqueada"].B) { g.Bloq = true; if (g.Acao == "") g.Acao = p["AcaoId"].S; } }
        // Porta fechada cujo programa parou continua na lista, para poder reabrir
        foreach (var a in ac) if (!gs.ContainsKey(a["Alvo"].S)) { var x = a["Alvo"].S.Split('/'); int n; if (x.Length == 2 && int.TryParse(x[1], out n)) gs[a["Alvo"].S] = new PG { K = a["Alvo"].S, Prot = x[0], Porta = n }; }
        if (pode) foreach (var g in gs.Values) { var a = ac.LastOrDefault(x => x["Alvo"].S == g.K); g.Bloq = a != null; g.Acao = a == null ? "" : a["Id"].S; }
        var l = gs.Values.OrderByDescending(g => PortaRisco.Contains(g.Porta)).ThenBy(g => g.Prot).ThenBy(g => g.Porta).ToList();
        Add(Ui.Sub("Portas que recebem conexões da rede. Fechar cria uma regra de bloqueio de entrada no Firewall do Windows: o programa continua rodando, mas ninguém de fora consegue se conectar. Dá para desfazer a qualquer momento."));
        if (corr != null && !pode) Add(Ui.Aviso("er", "Fechar portas indisponível", corr["Motivo"].S));
        var off = I["Firewall"].L.Where(f => !f["Ativo"].B).Select(f => f["Perfil"].S).ToList(); if (off.Count > 0) Add(Ui.Aviso("er", "Firewall desligado (" + string.Join(", ", off) + ")", "Com o firewall desligado, a porta fechada não fica bloqueada nesses perfis. Ligue o firewall na aba Correções."));
        Add(Ui.Aviso(portMsg));
        var sel = l.Where(g => portSel.Contains(g.K) && !g.Bloq).ToList();
        if (pode) Add(Ui.Linha(Ui.Btn(portOcup ? "Fechando..." : "Fechar portas selecionadas (" + sel.Count + ")", delegate { ConfirmarPortas(sel); }, true, sel.Count > 0 && !portOcup)));
        Add(Ui.Tabela("|Porta|Serviço|Processo|Endereços|Situação", "a|a|3*|2*|2*|a", l.Select(g => {
            string rem, rd, nome; NomePorta.TryGetValue(g.Porta, out nome); UIElement serv = Ui.T(nome); if (PortaRemota.TryGetValue(g.Porta, out rem)) serv = Ui.Pilha(serv, Ui.Det("Acesso remoto: fechar pode cortar seu acesso a esta máquina.", "critico")); else if (PortaRede.TryGetValue(g.Porta, out rd)) serv = Ui.Pilha(serv, Ui.Det("Usada para " + rd + ".", "alerta"));
            UIElement sit = g.Bloq ? (UIElement)Ui.Pilha(Ui.Selo("Fechada no firewall", "ok"), g.Acao != "" && pode ? Reabrir(g) : null) : PortaRisco.Contains(g.Porta) ? Ui.Selo("Aberta · risco", "alerta") : Ui.Selo("Aberta", "info");
            return new object[] { !g.Bloq && pode ? Ui.Check("", portSel.Contains(g.K), v => { if (v) portSel.Add(g.K); else portSel.Remove(g.K); Render(); }, !portOcup) : null, Ui.T(g.Prot + " " + g.Porta, 13, "tx", true, false), serv, Ui.Det(string.Join(", ", g.Proc)), Ui.Det(string.Join(", ", g.End)), sit };
        }).ToList()));
    }
    UIElement Reabrir(PG g) { var b = Ui.Mini("Reabrir", delegate { Desfazer(g.Acao, "Reabrir a porta " + g.K + "?", "A regra de bloqueio sai do firewall e a porta volta a receber conexões.", "Reabrir", "Desfeito", "A porta foi reaberta no firewall."); }); b.Margin = new Thickness(0, 6, 0, 0); return b; }
    async void ConfirmarPortas(List<PG> sel) {
        var rem = sel.Where(g => PortaRemota.ContainsKey(g.Porta)).ToList(); var rd = sel.Where(g => PortaRede.ContainsKey(g.Porta)).ToList(); Button bt = null; CheckBox ck = null;
        if (rem.Count > 0) ck = Ui.Check("Entendo que posso perder o acesso remoto a esta máquina.", false, v => bt.IsEnabled = v);
        bool ok = Dialogo.Confirmar(this, "Fechar " + sel.Count + " porta(s)?", "Vai bloquear a entrada em: " + string.Join("; ", sel.Select(g => g.K + (NomePorta.ContainsKey(g.Porta) ? " (" + NomePorta[g.Porta] + ")" : ""))) + ". Tudo pode ser desfeito depois.", "Sim, fechar", b => { bt = b; b.IsEnabled = rem.Count == 0; },
            rem.Count > 0 ? Ui.Aviso("er", "Atenção: " + string.Join(", ", rem.Select(g => g.K + " (" + PortaRemota[g.Porta] + ")")) + " é usada para acesso remoto", "Se você estiver acessando esta máquina por ela, a conexão cai e só volta desfazendo pela própria máquina.") : null, rd.Count > 0 ? Ui.T(string.Join(", ", rd.Select(g => g.K)) + ": outras máquinas deixam de acessar pastas e impressoras compartilhadas desta máquina.", 13, "alerta") : null, ck);
        if (!ok) return; portOcup = true; Render(); var r = await Post("api/fecharportas", new Obj().P("Portas", sel.Select(g => new Obj().P("Protocolo", g.Prot).P("Porta", g.Porta)).ToArray()));
        portMsg = MsgResultados(r, "porta(s) fechada(s) no firewall", "não foram fechadas", "Para voltar atrás, use \"Reabrir\" na linha da porta.", "Porta"); portOcup = false; portSel.Clear(); Render(); CarregarCorr();
    }

    // ------------------------------------------------ Analise da rede
    J rede; string redeFaixas; bool redeTodas, redeIni; string redeFiltro = "*", redeVer = "vuln"; Msg redeMsg; readonly HashSet<string> redeAb = new HashSet<string>();
    async void CarregarRede(bool comRes) {
        if (!ocupado.Add("rede")) return; J r, ant = rede; try { r = await Get("api/rede" + (comRes ? "?resultado=1" : "")); } catch (Exception e) { r = SemResposta(e); } ocupado.Remove("rede");
        if (r["Disponivel"].Falso && ant != null && !ant["Disponivel"].Falso) return;   // falha passageira: tenta de novo em 2 s
        bool fim = ant != null && ant["Rodando"].B && !r["Rodando"].B; if (!comRes && ant != null) r["Resultado"] = ant["Resultado"];
        rede = r; if (redeFaixas == null && r["Sugeridas"].B) redeFaixas = string.Join("\r\n", r["Sugeridas"].L.Select(x => x.S));
        if (fim) { redeMsg = null; redeAb.Clear(); CarregarRede(true); return; } if (aba == "rede") RenderAuto();
    }
    static double IpNum(string ip) { var p = (ip ?? "").Split('.'); if (p.Length != 4) return -1; double r = 0; foreach (var x in p) { int n; if (!int.TryParse(x, out n) || n < 0 || n > 255) return -1; r = r * 256 + n; } return r; }
    static List<J> RedeDisps(J R) { return R["Dispositivos"].L.OrderBy(d => Ui.Peso(d["Pior"].S)).ThenBy(d => d["Portas"].L.Count > 0 ? 0 : 1).ThenBy(d => IpNum(d["IP"].S)).ToList(); }
    static string Hosts(J h, int max) { var l = h.L; return string.Join("\n", l.Take(max).Select(x => x.S)) + (l.Count > max ? "\ne mais " + (l.Count - max) : ""); }
    void TelaRede() {
        if (rede == null) { Add(Ui.Vazio("Carregando...")); return; } if (rede["Disponivel"].Falso) { Add(Ui.Aviso("er", "Análise da rede indisponível", rede["Motivo"].S)); return; }
        J R = rede["Resultado"]; bool run = rede["Rodando"].B, livre = !run && !redeIni;
        Add(Ui.Aviso("in", "Análise do ambiente de rede", "A partir desta máquina, procura os outros aparelhos da rede (computadores, servidores, impressoras, câmeras, roteadores...) e mostra as vulnerabilidades encontradas. Só analisa: não muda nada nos aparelhos, não bloqueia nada e não tenta senhas. Só verifica redes internas. Leva de 1 a alguns minutos; o antivírus ou o firewall de outros aparelhos pode registrar a varredura, então avise o cliente antes."));
        double p = Math.Max(2, rede["Progresso"].N);
        Add(Ui.Box(Rotulo("Redes a analisar", Campo("redeFaixas", redeFaixas, v => redeFaixas = v, 440, livre, true), "Já vem com a rede desta máquina. Uma por linha, como 192.168.0.0/24, 192.168.0.10-50 ou um IP."), Ui.Check("Verificar mais portas (mais lento)", redeTodas, v => redeTodas = v, livre),
            Ui.Linha(run ? Ui.Btn("Parar análise", async delegate { await Post("api/rede/parar", null); CarregarRede(false); }) : Ui.Btn(redeIni ? "Começando..." : R.Nulo ? "Analisar a rede" : "Analisar de novo", IniciarRede, true, livre), R.Nulo || run ? null : Ui.Btn("Exportar relatório (PDF)", ExportarRedePdf)),
            run ? Ui.Pilha(Ui.Sub(rede["Etapa"].Ou("Analisando") + "... " + p.ToString("0") + "%"), Ui.Medidor(p, "acc")) : null, Ui.Aviso(redeMsg), rede["Erro"].B && !run ? Ui.Aviso("er", "A última análise não terminou", rede["Erro"].S) : null));
        if (R.Nulo) { if (!run) Add(Ui.Vazio("Nenhuma análise feita ainda. Clique em \"Analisar a rede\".")); return; }
        var ds = RedeDisps(R); var ach = R["Achados"].L; int cr = ach.Count(a => a["Status"].S == "Critico"), al = ach.Count(a => a["Status"].S == "Alerta");
        Add(Ui.Cartoes(Ui.Cartao("Pontuação da rede", R["Pontuacao"].S, Ui.CorNota(R["Pontuacao"].N)), Ui.Cartao("Dispositivos", ds.Count.ToString()), Ui.Cartao("Vulnerabilidades críticas", cr.ToString(), cr > 0 ? "critico" : "tx"), Ui.Cartao("Alertas", al.ToString(), al > 0 ? "alerta" : "tx"), Ui.Cartao("Analisada em", Ui.Data(R["Fim"]), "tx", null, 17)));
        if (R["Cancelada"].B) Add(Ui.Aviso("al", "Análise interrompida antes do fim", "O resultado está incompleto."));
        Add(Ui.Sub("Redes: " + R["Faixas"].S + " · " + R["EnderecosVerificados"].S + " endereços verificados · " + ds.Count(d => d["Portas"].L.Count > 0) + " aparelho(s) com serviços abertos · duração " + Math.Round(R["Segundos"].N) + " s · feita a partir de " + R["Maquina"].S + "."));
        if (R["Avisos"].L.Count > 0) Add(Ui.Aviso("al", "Observações", string.Join("\n", R["Avisos"].L.Select(x => x.S))));
        Add(Ui.Chips(Ui.Chip("Vulnerabilidades (" + ach.Count + ")", redeVer == "vuln", delegate { redeVer = "vuln"; Render(); }), Ui.Chip("Dispositivos (" + ds.Count + ")", redeVer == "disp", delegate { redeVer = "disp"; Render(); })));
        if (redeVer == "vuln") {
            if (ach.Count == 0) { Add(Ui.Aviso("ok", "Nenhuma vulnerabilidade encontrada", "Nada inseguro apareceu nos aparelhos encontrados.")); return; }
            Add(Ui.Chips(new[] { "*", "Critico", "Alerta", "Info" }.Where(s => s == "*" || ach.Any(a => a["Status"].S == s)).Select(s => Ui.Chip(s == "*" ? "Todas " + ach.Count : Ui.NomeSt[s] + " " + ach.Count(a => a["Status"].S == s), redeFiltro == s, delegate { redeFiltro = s; Render(); })).ToArray()));
            Add(Ui.Tabela("Status|Vulnerabilidade|Dispositivos|Recomendação", "a|3*|a|2*", ach.Where(a => redeFiltro == "*" || a["Status"].S == redeFiltro).Select(a => new object[] { Ui.Tag(a["Status"].S), Ui.NegDet(a["Titulo"].S, a["Detalhe"].S), Ui.Det(Hosts(a["Hosts"], 6)), Ui.Det(a["Recomendacao"].S) }).ToList())); return;
        }
        Add(Ui.Sub("Clique num dispositivo para ver os serviços e as vulnerabilidades dele.")); var lin = new List<object[]>(); var ips = new List<string>();
        foreach (var d in ds) {
            string ip = d["IP"].S; bool ab = redeAb.Contains(ip); var sv = d["Servicos"].L.OrderBy(s => s["Porta"].N).ToList(); var da = d["Achados"].L.OrderBy(a => Ui.Peso(a["Status"].S)).ToList();
            lin.Add(new object[] { da.Count > 0 ? Ui.Tag(d["Pior"].S) : d["Portas"].L.Count > 0 ? Ui.Tag("OK") : Ui.Det("-"), Ui.NegDet(ip, d["EstaMaquina"].B ? "esta máquina" : d["Gateway"].B ? "gateway" : ""), Ui.NegDet(d["Nome"].Ou("sem nome"), d["Dominio"].S), d["Tipo"].S, Ui.Det(Ui.Junta("\n", d["SO"].S, d["Fabricante"].S, d["Descricao"].B && d["SO"].S.IndexOf(d["Descricao"].S, StringComparison.OrdinalIgnoreCase) < 0 ? d["Descricao"].S : "", d["MAC"].S)), Ui.Det(sv.Count == 0 ? "nenhuma" : string.Join(", ", sv.Select(s => s["Porta"].S))), Ui.Det((da.Count > 0 ? da.Count + " achado(s) " : "") + (ab ? "▲" : "▼")) }); ips.Add(ip);
            if (ab) { lin.Add(new object[] { Ui.Pilha(sv.Count > 0 ? Ui.Tabela("Porta|Serviço|Detalhes", "a|a|*", sv.Select(s => new object[] { s["Porta"].S, s["Nome"].S, Ui.Det(s["Detalhe"].S) }).ToList()) : Ui.Det("Nenhuma porta aberta entre as verificadas."), da.Count > 0 ? Ui.Tabela("Status|Vulnerabilidade|Recomendação", "a|3*|2*", da.Select(a => new object[] { Ui.Tag(a["Status"].S), Ui.NegDet(a["Titulo"].S, a["Detalhe"].S), Ui.Det(a["Recomendacao"].S) }).ToList()) : null) }); ips.Add(null); }
        }
        Add(Ui.Tabela("Status|IP|Nome|Tipo|Sistema / fabricante|Portas abertas|", "a|a|2*|a|2*|2*|a", lin, i => { if (ips[i] == null) return; if (!redeAb.Remove(ips[i])) redeAb.Add(ips[i]); Render(); }));
    }
    async void IniciarRede() { redeIni = true; redeMsg = null; Render(); var r = await Post("api/rede/iniciar", new Obj().P("Faixas", redeFaixas ?? "").P("Todas", redeTodas)); redeIni = false; if (!r["Ok"].B) redeMsg = new Msg("er", "Não foi possível iniciar", r["Mensagem"].S); else rede["Rodando"] = new J(true); Render(); CarregarRede(false); }

    // ------------------------------------------------ Alertas
    J alr; Obj fa; Msg alrMsg; List<J> alrTeste; bool alrOcup;
    static readonly string[][] TiposAl = { new[] { "ForcaBruta", "Força bruta (muitas senhas erradas)" }, new[] { "Administrador", "Novo administrador criado" }, new[] { "Defender", "Defender desligado ou ameaça detectada" }, new[] { "Ransomware", "Suspeita de ransomware (proteção automática)" }, new[] { "Mineracao", "Mineração de criptomoeda (proteção automática)" }, new[] { "Recursos", "CPU ou memória no limite (máquina com pouco recurso)" }, new[] { "Regras", "Regras de ataque (senha, execução remota, pivô; aba Regras)" }, new[] { "Criticos", "Qualquer outro problema crítico novo" }, new[] { "Alertas", "Também problemas de nível Alerta (mais mensagens)" } };
    async void CarregarAlr() { if (!ocupado.Add("alr")) return; try { alr = await Get("api/alertas"); } catch (Exception e) { alr = new J(new Obj().P("Erro", ErroRede(e))); } ocupado.Remove("alr"); fa = null; if (aba == "alertas") RenderAuto(); }
    void LerFormAlertas() {
        J c = alr["Config"]; fa = new Obj().P("aAtivo", c["Ativo"].B).P("sil", c["SilencioMinutos"].I).P("rCpu", c["Recursos"]["Cpu"].S).P("rRam", c["Recursos"]["Ram"].S).P("rMin", c["Recursos"]["Minutos"].S).P("eAtivo", c["Email"]["Ativo"].B).P("eServ", c["Email"]["Servidor"].S).P("ePorta", c["Email"]["Porta"].S).P("eSsl", c["Email"]["Ssl"].B).P("eUser", c["Email"]["Usuario"].S).P("eSenha", "").P("eDe", c["Email"]["De"].S).P("ePara", c["Email"]["Para"].S)
            .P("tAtivo", c["Telegram"]["Ativo"].B).P("tToken", "").P("tChat", c["Telegram"]["ChatId"].S).P("wAtivo", c["WhatsApp"]["Ativo"].B).P("wHook", c["WhatsApp"]["Modo"].S == "webhook").P("wFone", c["WhatsApp"]["Telefone"].S).P("wKey", "").P("wUrl", "");
        foreach (var t in TiposAl) fa["T" + t[0]] = c["Tipos"][t[0]].B;
    }
    static Control CampoL(Control c) { if (double.IsNaN(c.Width)) c.HorizontalAlignment = HorizontalAlignment.Stretch; return c; }
    UIElement Canal(string k, string nome, string texto, params UIElement[] campos) {
        bool on = (bool)fa[k]; var ch = Ui.Chave(nome, texto, on, v => { fa[k] = v; Dispatcher.BeginInvoke(new Action(Render)); }); if (!on) return ch; ch.Margin = new Thickness(0);
        var b = Ui.Box(campos); b.CornerRadius = new CornerRadius(0, 0, 10, 10); b.Margin = new Thickness(6, -1, 6, 14); return Ui.Pilha(ch, b);
    }
    UIElement CpA(string k, string rot, double larg = double.NaN) { return Rotulo(rot, CampoL(Campo(k, (string)fa[k], v => fa[k] = v, larg))); }
    UIElement SnA(string k, string rot, string salvo) { return Rotulo(rot + (alr["Salvos"][salvo].B ? " (salvo; deixe em branco para manter)" : ""), CampoL(CampoSenha(k, (string)fa[k], v => fa[k] = v, double.NaN))); }
    CheckBox CkA(string k, string rot, bool neg = false) { return Ui.Check(rot, (bool)fa[k], v => fa[k] = v, true, neg); }
    void TelaAlertas() {
        if (alr == null) { Add(Ui.Vazio("Carregando...")); return; }
        if (alr["Erro"].B) { Add(Ui.Aviso("er", "Não consegui ler a configuração", alr["Erro"].S, Ui.Linha(Ui.Btn("Tentar de novo", CarregarAlr)))); return; } if (fa == null) LerFormAlertas();
        Add(Ui.Sub("Avisa você na hora quando algo grave acontece nesta máquina. Junta tudo o que aconteceu em cada verificação numa mensagem só e não repete o mesmo aviso dentro do intervalo escolhido. Cada máquina guarda a própria configuração, então dá para usar contatos diferentes para cada cliente."));
        if (alr["Ultimo"].B) Add(Ui.Aviso("in", "Último envio", alr["Ultimo"].S));
        int[] sil = { 15, 30, 60, 180, 720, 1440 };
        var p = new List<UIElement> { Ui.Chave("Enviar alertas desta máquina", alr["Cliente"].S + " · " + alr["Maquina"].S, (bool)fa["aAtivo"], v => fa["aAtivo"] = v), Ui.Secao("Avisar sobre") };
        p.Add(Ui.Duas(Ui.Pilha(TiposAl.Take(5).Select(t => (UIElement)CkA("T" + t[0], t[1])).ToArray()), Ui.Pilha(TiposAl.Skip(5).Select(t => (UIElement)CkA("T" + t[0], t[1])).ToArray()))); p.Add(Ui.Secao("Limites"));
        p.Add(Ui.Linha(Ui.T("Avisar quando a CPU passar de"), Campo("rCpu", (string)fa["rCpu"], v => fa["rCpu"] = v, 48), Ui.T("% ou a memória de"), Campo("rRam", (string)fa["rRam"], v => fa["rRam"] = v, 48), Ui.T("%, na média de"), Campo("rMin", (string)fa["rMin"], v => fa["rMin"] = v, 48), Ui.T("minutos")));
        p.Add(Ui.Linha(Ui.T("Não repetir o mesmo aviso por"), Lista("sil", sil.Select(v => v < 60 ? v + " min" : v / 60 + " h").ToArray(), Array.IndexOf(sil, (int)fa["sil"]), i => fa["sil"] = sil[i]))); Add(Ui.Box(p.ToArray()));
        Add(Ui.H3("Por onde avisar"));
        Add(Canal("eAtivo", "E-mail", "Envia pelo seu servidor de e-mail (SMTP).",
            Ui.Duas(Ui.Pilha(CpA("eServ", "Servidor SMTP (ex.: smtp.gmail.com)"), CpA("eUser", "Usuário"), CpA("eDe", "Remetente (vazio = o usuário)")), Ui.Pilha(CpA("ePorta", "Porta (587 com STARTTLS; 465 não funciona)"), SnA("eSenha", "Senha", "Email.Senha"), CpA("ePara", "Destinatários, separados por vírgula"))),
            CkA("eSsl", "Usar criptografia (STARTTLS)"), Ui.Det("No Gmail e no Microsoft 365, use uma senha de app.")));
        Add(Canal("tAtivo", "Telegram", "Envia por um bot seu.", Ui.Det("Crie um bot com o @BotFather e copie o token. Mande uma mensagem para o bot (ou adicione-o ao grupo) e pegue o chat ID, por exemplo com o @userinfobot."), Ui.Duas(SnA("tToken", "Token do bot", "Telegram.Token"), CpA("tChat", "Chat ID (número, ou @canal)"))));
        bool wh = (bool)fa["wHook"];
        Add(Canal("wAtivo", "WhatsApp", "Envia pelo CallMeBot ou pelo seu próprio serviço.", Rotulo("Como enviar", Lista("wModo", new[] { "CallMeBot (gratuito, só para o seu próprio número)", "Meu serviço de WhatsApp (URL que recebe um POST)" }, wh ? 1 : 0, i => { fa["wHook"] = i == 1; Dispatcher.BeginInvoke(new Action(Render)); })),
            Ui.Det(wh ? "O Mais Detect faz um POST com JSON {\"phone\": telefone, \"message\": texto} nessa URL." : "No callmebot.com, siga o passo a passo para liberar o seu número e receber a apikey. O WhatsApp não tem API oficial gratuita; para mandar a vários números, use um serviço pago (Z-API, Twilio, etc.) na outra opção."),
            Ui.Duas(CpA("wFone", wh ? "Telefone de destino (opcional, vai no campo phone)" : "Telefone com DDI e DDD (ex.: +5511999998888)"), wh ? SnA("wUrl", "URL (https://)", "WhatsApp.Url") : SnA("wKey", "apikey do CallMeBot", "WhatsApp.ApiKey"))));
        Fora(); Add(Ui.Linha(Ui.Btn("Salvar", delegate { EnviarAlr("salvar"); }, true, !alrOcup), Ui.Btn("Enviar mensagem de teste", delegate { EnviarAlr("testar"); }, false, !alrOcup))); Add(Ui.Aviso(alrMsg));
        if (alrTeste != null) Add(Ui.Tabela("Canal|Resultado|Detalhe", "a|a|*", alrTeste.Select(r => new object[] { r["Canal"].S == "Email" ? "E-mail" : r["Canal"].S, r["Ok"].B ? Ui.Selo("Enviado", "ok") : Ui.Selo("Falhou", "critico"), Ui.Det(r["Mensagem"].S) }).ToList()));
        Add(Ui.Sub("Senhas, tokens e chaves ficam cifrados nesta máquina e só administradores leem o arquivo. Para o teste, os dados do formulário são usados mesmo antes de salvar."));
    }
    static int Int(object v, int p) { int n; return int.TryParse(Convert.ToString(v).Trim(), out n) ? n : p; }
    async void EnviarAlr(string rota) {
        Func<string, string> s = k => ((string)fa[k]).Trim(); var tipos = new Obj(); foreach (var t in TiposAl) tipos[t[0]] = fa["T" + t[0]];
        var corpo = new Obj().P("Ativo", fa["aAtivo"]).P("SilencioMinutos", fa["sil"]).P("Tipos", tipos).P("Recursos", new Obj().P("Cpu", Int(fa["rCpu"], 0)).P("Ram", Int(fa["rRam"], 0)).P("Minutos", Int(fa["rMin"], 0)))
            .P("Email", new Obj().P("Ativo", fa["eAtivo"]).P("Servidor", s("eServ")).P("Porta", Int(fa["ePorta"], 587)).P("Ssl", fa["eSsl"]).P("Usuario", s("eUser")).P("Senha", fa["eSenha"]).P("De", s("eDe")).P("Para", s("ePara")))
            .P("Telegram", new Obj().P("Ativo", fa["tAtivo"]).P("Token", s("tToken")).P("ChatId", s("tChat"))).P("WhatsApp", new Obj().P("Ativo", fa["wAtivo"]).P("Modo", (bool)fa["wHook"] ? "webhook" : "callmebot").P("Telefone", s("wFone")).P("ApiKey", s("wKey")).P("Url", s("wUrl")));
        alrOcup = true; alrTeste = null; alrMsg = new Msg("in", rota == "testar" ? "Enviando mensagem de teste..." : "Salvando...", null); Render(); var r = await Post("api/alertas/" + rota, corpo); alrOcup = false;
        if (rota == "testar") { if (r["Ok"].B) { alrTeste = r["Resultados"].L; int f = alrTeste.Count(x => !x["Ok"].B); alrMsg = f > 0 ? new Msg("er", f + " canal(is) falharam. Veja abaixo.", null) : new Msg("ok", "Mensagem de teste enviada. Confira se chegou.", null); } else alrMsg = new Msg("er", r["Mensagem"].Ou("Falha no teste."), null); }
        else { alrMsg = new Msg(r["Ok"].B ? "ok" : "er", r["Mensagem"].Ou(r["Ok"].B ? "Salvo." : "Falha ao salvar."), null); if (r["Ok"].B) CarregarAlr(); }
        Render();
    }
}
}
