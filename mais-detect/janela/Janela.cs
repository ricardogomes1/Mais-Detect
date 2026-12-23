// Mais Detect - janela propria (WPF). Mostra o painel sem depender de navegador.
// C# 5 e .NET 4.5 (Windows Server 2012 em diante). Compilado na hora pelo MaisDetect.Janela.ps1.
// So conversa com o Mais Detect desta maquina (http://localhost:porta); nao altera nada por conta propria.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace MaisDetect {

// ---------------------------------------------------------------- JSON
public class J {
    readonly object o;
    public static readonly J Vazio = new J(null);
    public J(object v) { o = v; }
    public static J Ler(string t) {
        var s = new JavaScriptSerializer(); s.MaxJsonLength = int.MaxValue; s.RecursionLimit = 200;
        return new J(s.DeserializeObject(t));
    }
    public static string Texto(object v) {
        var s = new JavaScriptSerializer(); s.MaxJsonLength = int.MaxValue;
        return s.Serialize(v);
    }
    public object Bruto { get { return o; } }
    public J this[string k] {
        get { var d = o as IDictionary<string, object>; object v; return d != null && d.TryGetValue(k, out v) ? new J(v) : Vazio; }
        set { var d = o as IDictionary<string, object>; if (d != null) d[k] = value.o; }
    }
    public bool Nulo { get { return o == null; } }
    public bool Objeto { get { return o is IDictionary<string, object>; } }
    public string S {
        get {
            if (o == null) return "";
            if (o is DateTime) return ((DateTime)o).ToString("o");
            if (o is bool) return (bool)o ? "Sim" : "Não";
            var l = o as object[]; if (l != null) return string.Join(", ", L.Select(x => x.S));
            if (o is double || o is decimal || o is float) return Convert.ToDouble(o, CultureInfo.InvariantCulture).ToString("0.##", Ui.Br);
            return Convert.ToString(o, CultureInfo.InvariantCulture);
        }
    }
    public string Ou(string p) { var s = S; return s.Length == 0 ? p : s; }
    public double N {
        get {
            if (o == null) return 0;
            if (o is bool) return (bool)o ? 1 : 0;
            double d;
            if (o is string) return double.TryParse((string)o, NumberStyles.Any, CultureInfo.InvariantCulture, out d) ? d : 0;
            try { return Convert.ToDouble(o, CultureInfo.InvariantCulture); } catch { return 0; }
        }
    }
    public int I { get { return (int)Math.Round(N); } }
    public bool B { get { if (o == null) return false; if (o is bool) return (bool)o; if (o is string) return ((string)o).Length > 0; if (o is ValueType && !(o is DateTime)) return N != 0; return true; } }
    // Falso escrito de proposito (diferente de "nao veio")
    public bool Falso { get { return o is bool && !(bool)o; } }
    public bool Verdade { get { return o is bool && (bool)o; } }
    public List<J> L {
        get {
            var r = new List<J>(); if (o == null) return r;
            var a = o as object[]; if (a != null) { foreach (var x in a) r.Add(new J(x)); return r; }
            r.Add(this); return r;
        }
    }
    public IEnumerable<KeyValuePair<string, J>> Pares {
        get { var d = o as IDictionary<string, object>; if (d == null) yield break; foreach (var p in d) yield return new KeyValuePair<string, J>(p.Key, new J(p.Value)); }
    }
    public DateTime? D {
        get {
            if (o == null) return null;
            if (o is DateTime) return ((DateTime)o).ToLocalTime();
            DateTime d;
            if (DateTime.TryParse(S, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out d)) return d.Kind == DateTimeKind.Utc ? d.ToLocalTime() : d;
            return null;
        }
    }
}

public class Obj : Dictionary<string, object> {
    public Obj P(string k, object v) { this[k] = v; return this; }
}

// ---------------------------------------------------------------- Cores (mesma paleta do painel)
public static class Tema {
    public static bool Escuro;
    static readonly Dictionary<string, Brush> C = new Dictionary<string, Brush>();
    public static readonly Dictionary<string, string> Hex = new Dictionary<string, string>();
    public static void Carregar(bool escuro) {
        Escuro = escuro; C.Clear(); Hex.Clear();
        string claro = "bg #f1f4fa;card #ffffff;tx #14203d;mut #5d6b87;bd #dfe5f0;acc #1e44d8;sel #eaf0ff;th #f6f8fc;hv #f4f7fe;critico #d92d20;alerta #b54f02;info #1e6fd9;ok #0b8542;erro #7a5af8;criticos #feeceb;alertas #fff3e2;infos #e8f1fd;oks #e5f7ed;erros #f0ecff;lado #0a1235;ladotx #c9d3ee;ladomut #8d9ac0;ladoon #1b2a63;botao #ffffff;rol #c3cbdc";
        string esc = "bg #0a0f1e;card #10182c;tx #e7ecf7;mut #9aa7c4;bd #1d2843;acc #3d68ff;sel #18264d;th #0d1426;hv #141e36;critico #f97066;alerta #fdb022;info #53a5f5;ok #32d583;erro #a48afb;criticos #35171c;alertas #33260f;infos #10274a;oks #0d2f22;erros #251f45;lado #080d1d;ladotx #c9d3ee;ladomut #8290b8;ladoon #172554;botao #16203a;rol #33405f";
        foreach (var p in (escuro ? esc : claro).Split(';')) {
            var a = p.Split(' '); Hex[a[0]] = a[1];
            var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(a[1])); b.Freeze(); C[a[0]] = b;
        }
    }
    public static Brush P(string n) { Brush b; return C.TryGetValue(n, out b) ? b : Brushes.Gray; }
    public static bool WindowsEscuro() {
        try {
            var v = Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1);
            return v is int && (int)v == 0;
        } catch { return false; }
    }
}

public class Msg { public string Tipo, Titulo, Texto; public Msg(string t, string a, string b) { Tipo = t; Titulo = a; Texto = b; } }

// ---------------------------------------------------------------- Pecas da tela
public static class Ui {
    public static readonly CultureInfo Br = CultureInfo.GetCultureInfo("pt-BR");
    public static readonly Dictionary<string, string> NomeSt = new Dictionary<string, string> { { "Critico", "Crítico" }, { "Alerta", "Alerta" }, { "Info", "Info" }, { "OK", "OK" }, { "Erro", "Erro" } };
    static readonly string[] ordem = { "Critico", "Erro", "Alerta", "Info", "OK" };
    public static int Peso(string s) { int i = Array.IndexOf(ordem, s); return i < 0 ? 9 : i; }
    static readonly Dictionary<string, string> cor = new Dictionary<string, string> { { "Critico", "critico" }, { "Alerta", "alerta" }, { "Info", "info" }, { "OK", "ok" }, { "Erro", "erro" } };
    public static string CorSt(string s) { string c; return cor.TryGetValue(s ?? "", out c) ? c : "info"; }
    public static string CorNota(double n) { return n >= 80 ? "ok" : n >= 50 ? "alerta" : "critico"; }

    static Style estBotao, estPri, estNav, estChip, estRol;
    public static Style EstNav { get { return estNav; } }
    static string Hx(string n) { return Tema.Hex[n]; }
    static Style Ler(string x) { return (Style)XamlReader.Parse(x.Replace("<Style ", "<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' ")); }
    static string EstiloBotao(string fundo, string texto, string borda, string sobre, string raio, string recuo) {
        return "<Style TargetType='Button'><Setter Property='Background' Value='" + fundo + "'/><Setter Property='Foreground' Value='" + texto + "'/><Setter Property='BorderBrush' Value='" + borda + "'/><Setter Property='Padding' Value='" + recuo + "'/><Setter Property='Cursor' Value='Hand'/>" +
            "<Setter Property='FocusVisualStyle'><Setter.Value><Style TargetType='Control'><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Control'><Rectangle Margin='-2' StrokeThickness='2' RadiusX='8' RadiusY='8' Stroke='#19b8e6'/></ControlTemplate></Setter.Value></Setter></Style></Setter.Value></Setter>" +
            "<Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Button'><Border x:Name='b' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='1' CornerRadius='" + raio + "' Padding='{TemplateBinding Padding}'><ContentPresenter HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}' VerticalAlignment='Center'/></Border>" +
            "<ControlTemplate.Triggers><Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='" + sobre + "'/></Trigger><Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.45'/></Trigger></ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>";
    }
    public static void Estilos() {
        estBotao = Ler(EstiloBotao(Hx("botao"), Hx("tx"), Hx("bd"), Hx("sel"), "7", "13,7,13,7"));
        estPri = Ler(EstiloBotao(Hx("acc"), "#ffffff", Hx("acc"), "#2f57ea", "7", "13,7,13,7"));
        estChip = Ler(EstiloBotao(Hx("card"), Hx("tx"), Hx("bd"), Hx("sel"), "14", "12,4,12,5"));
        estNav = Ler(EstiloBotao("#00000000", Hx("ladotx"), "#00000000", Hx("ladoon"), "7", "10,8,10,8"));
        estRol = Ler("<Style TargetType='ScrollBar'><Setter Property='Width' Value='11'/><Setter Property='MinWidth' Value='11'/><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='ScrollBar'><Grid Background='Transparent'><Track x:Name='PART_Track' IsDirectionReversed='True'><Track.DecreaseRepeatButton><RepeatButton Command='ScrollBar.PageUpCommand' Opacity='0' Focusable='False'/></Track.DecreaseRepeatButton><Track.IncreaseRepeatButton><RepeatButton Command='ScrollBar.PageDownCommand' Opacity='0' Focusable='False'/></Track.IncreaseRepeatButton><Track.Thumb><Thumb><Thumb.Template><ControlTemplate TargetType='Thumb'><Border Background='" + Hx("rol") + "' CornerRadius='4' Margin='2,0,2,0'/></ControlTemplate></Thumb.Template></Thumb></Track.Thumb></Track></Grid></ControlTemplate></Setter.Value></Setter></Style>");
    }
    public static ScrollViewer Rolagem(UIElement c) {
        var s = new ScrollViewer { Content = c, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = false };
        s.Resources[typeof(ScrollBar)] = estRol; return s;
    }
    public static TextBlock T(string t, double tam = 13, string c = "tx", bool neg = false, bool quebra = true) {
        return new TextBlock { Text = t ?? "", FontSize = tam, Foreground = Tema.P(c), FontWeight = neg ? FontWeights.SemiBold : FontWeights.Normal, TextWrapping = quebra ? TextWrapping.Wrap : TextWrapping.NoWrap, VerticalAlignment = VerticalAlignment.Center };
    }
    public static TextBlock Det(string t, string c = "mut") { return T(t, 12, c); }
    public static TextBlock Neg(string t) { return T(t, 13, "tx", true); }
    public static TextBlock Curto(string t) { return T(t, 13, "tx", false, false); }
    public static TextBlock H3(string t) { var x = T(t, 15, "tx", true); x.Margin = new Thickness(0, 18, 0, 8); return x; }
    public static TextBlock Sub(string t) { var x = T(t, 13, "mut"); x.Margin = new Thickness(0, 0, 0, 10); return x; }
    public static StackPanel Pilha(params UIElement[] f) { var p = new StackPanel(); foreach (var x in f) if (x != null) p.Children.Add(x); return p; }
    public static UIElement NegDet(string a, string b, string c = "mut") { if (string.IsNullOrEmpty(b)) return Neg(a); return Pilha(Neg(a), Det(b, c)); }
    public static WrapPanel Linha(params UIElement[] f) {
        var p = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        foreach (var x in f) if (x != null) { var e = x as FrameworkElement; if (e != null) e.Margin = new Thickness(e.Margin.Left, 3, 8, 3); p.Children.Add(x); }
        return p;
    }
    public static UIElement Selo(string texto, string c) {
        var p = new StackPanel { Orientation = Orientation.Horizontal };
        p.Children.Add(new Ellipse { Width = 6, Height = 6, Fill = Tema.P(c), Margin = new Thickness(0, 1, 6, 0), VerticalAlignment = VerticalAlignment.Center });
        p.Children.Add(T(texto, 12, c, true, false));
        return new Border { Background = Tema.P(c + "s"), CornerRadius = new CornerRadius(9), Padding = new Thickness(8, 2, 9, 3), Child = p, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
    }
    public static UIElement Tag(string st) { string n; return Selo(NomeSt.TryGetValue(st ?? "", out n) ? n : st, CorSt(st)); }
    public static Button Btn(string t, Action a, bool pri = false, bool ligado = true) {
        var b = new Button { Content = t, Style = pri ? estPri : estBotao, IsEnabled = ligado, FontSize = 13, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
        b.Click += delegate { a(); }; return b;
    }
    public static Button Mini(string t, Action a, bool ligado = true) { var b = Btn(t, a, false, ligado); b.Padding = new Thickness(9, 3, 9, 4); b.FontSize = 12; return b; }
    public static Button Chip(string t, bool on, Action a) {
        var b = new Button { Content = t, Style = estChip, FontSize = 12.5, Margin = new Thickness(0, 0, 7, 6) };
        if (on) { b.Background = Tema.P("acc"); b.Foreground = Brushes.White; b.BorderBrush = Tema.P("acc"); }
        b.Click += delegate { a(); }; return b;
    }
    public static WrapPanel Chips(params Button[] bs) { var p = new WrapPanel { Margin = new Thickness(0, 2, 0, 8) }; foreach (var b in bs) if (b != null) p.Children.Add(b); return p; }
    public static CheckBox Check(string t, bool v, Action<bool> a, bool ligado = true, bool neg = false) {
        var c = new CheckBox { IsChecked = v, IsEnabled = ligado, Foreground = Tema.P("tx"), VerticalAlignment = VerticalAlignment.Center, VerticalContentAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 4, 0, 4) };
        if (!string.IsNullOrEmpty(t)) { var x = T(t, 13, "tx", neg); x.Margin = new Thickness(4, 0, 0, 0); c.Content = x; System.Windows.Automation.AutomationProperties.SetName(c, t); }
        if (a != null) c.Click += delegate { a(c.IsChecked == true); };
        return c;
    }
    public static Border Box(params UIElement[] f) {
        return new Border { Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(16, 13, 16, 13), Margin = new Thickness(0, 0, 0, 12), Child = Pilha(f) };
    }
    static readonly Dictionary<string, string> corAviso = new Dictionary<string, string> { { "er", "critico" }, { "al", "alerta" }, { "ok", "ok" }, { "in", "info" } };
    public static Border Aviso(string tipo, string titulo, string texto, params UIElement[] mais) {
        string c = corAviso[tipo]; var p = new StackPanel();
        p.Children.Add(T(titulo, 13.5, c, true));
        if (!string.IsNullOrEmpty(texto)) { var d = T(texto, 12.5, "tx"); d.Margin = new Thickness(0, 3, 0, 0); p.Children.Add(d); }
        foreach (var x in mais) if (x != null) p.Children.Add(x);
        return new Border { Background = Tema.P(c + "s"), BorderBrush = Tema.P(c), BorderThickness = new Thickness(4, 0, 0, 0), CornerRadius = new CornerRadius(5), Padding = new Thickness(13, 10, 14, 11), Margin = new Thickness(0, 0, 0, 12), Child = p };
    }
    public static UIElement Aviso(Msg m) { return m == null ? null : Aviso(m.Tipo, m.Titulo, m.Texto); }
    public static UIElement Vazio(string t) { var x = T(t, 13, "mut"); x.TextAlignment = TextAlignment.Center; return new Border { Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(20, 24, 20, 24), Margin = new Thickness(0, 0, 0, 12), Child = x }; }
    public static Border Cartao(string rot, string val, string c = "tx", string sub = null, double tam = 24, string faixa = null) {
        var p = new StackPanel(); p.Children.Add(T(rot, 12, "mut", false, true));
        var v = T(val, tam, string.IsNullOrEmpty(c) ? "tx" : c, true); v.Margin = new Thickness(0, 4, 0, 0); p.Children.Add(v);
        if (!string.IsNullOrEmpty(sub)) p.Children.Add(Det(sub));
        return new Border { Background = Tema.P("card"), BorderBrush = Tema.P(faixa ?? "bd"), BorderThickness = new Thickness(1, faixa == null ? 1 : 3, 1, 1), CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 11, 12, 11), Child = p };
    }
    public static UIElement Cartoes(params UIElement[] f) {
        var g = new UniformGrid { Rows = 0, Margin = new Thickness(-5, 0, -5, 8) };
        int n = 0; foreach (var x in f) if (x != null) { ((FrameworkElement)x).Margin = new Thickness(5); g.Children.Add(x); n++; }
        g.Columns = Math.Max(1, n);
        g.SizeChanged += delegate { int c = Math.Max(1, Math.Min(n, (int)(g.ActualWidth / 165))); if (g.Columns != c) g.Columns = c; };
        return g;
    }
    public static Grid Kv(params object[] v) {
        var g = new Grid(); g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(210) }); g.ColumnDefinitions.Add(new ColumnDefinition());
        for (int i = 0; i + 1 < v.Length; i += 2) {
            if (v[i] == null || v[i + 1] == null) continue;
            int r = g.RowDefinitions.Count; g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var a = T((string)v[i], 13, "mut"); a.VerticalAlignment = VerticalAlignment.Top; a.Margin = new Thickness(0, 3, 12, 3);
            var b = v[i + 1] as UIElement ?? T(v[i + 1].ToString()); ((FrameworkElement)b).Margin = new Thickness(0, 3, 0, 3);
            Grid.SetRow(a, r); Grid.SetRow(b, r); Grid.SetColumn(b, 1); g.Children.Add(a); g.Children.Add(b);
        }
        return g;
    }
    public static UIElement Medidor(double pct, string c, double alt = 8) {
        pct = Math.Max(0, Math.Min(100, pct));
        var g = new Grid { Height = alt, MinWidth = 90 };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(pct, GridUnitType.Star) }); g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(100 - pct, GridUnitType.Star) });
        var f = new Border { Background = Tema.P("bd"), CornerRadius = new CornerRadius(alt / 2) }; Grid.SetColumnSpan(f, 2);
        g.Children.Add(f); if (pct > 0) g.Children.Add(new Border { Background = Tema.P(c), CornerRadius = new CornerRadius(alt / 2) }); return g;
    }
    public static UIElement Barra(string n, double v, string txt, string c) {
        var d = new DockPanel { Margin = new Thickness(0, 0, 0, 4) }; var r = T(txt, 12.5, "tx", true, false); DockPanel.SetDock(r, Dock.Right); d.Children.Add(r); d.Children.Add(T(n, 12.5, "mut"));
        var p = Pilha(d, Medidor(v, c, 7)); p.Margin = new Thickness(0, 0, 0, 11); return p;
    }
    // Tabela: colunas "a" (tamanho do texto) ou "2*" (divide o espaco). Botao direito copia.
    public static UIElement Tabela(string cab, string cols, List<object[]> linhas, Action<int> clique = null) {
        if (linhas.Count == 0) return Vazio("Nada para mostrar.");
        var g = new Grid(); string[] cs = cols.Split('|'), hs = cab.Split('|');
        foreach (var c in cs) g.ColumnDefinitions.Add(new ColumnDefinition { Width = c == "a" ? GridLength.Auto : new GridLength(c == "*" ? 1 : double.Parse(c.TrimEnd('*'), CultureInfo.InvariantCulture), GridUnitType.Star) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var fc = new Border { Background = Tema.P("th"), CornerRadius = new CornerRadius(9, 9, 0, 0) }; Grid.SetColumnSpan(fc, cs.Length); g.Children.Add(fc);
        for (int i = 0; i < hs.Length; i++) { var h = T(hs[i], 12, "mut", true, false); h.Margin = new Thickness(i == 0 ? 14 : 8, 8, 8, 8); Grid.SetColumn(h, i); g.Children.Add(h); }
        int feitas = 0; const int lote = 200; Button mais = null; Action por = null;
        por = delegate {
            if (mais != null) { g.Children.Remove(mais); g.RowDefinitions.RemoveAt(g.RowDefinitions.Count - 1); mais = null; }
            int fim = Math.Min(linhas.Count, feitas + lote);
            for (; feitas < fim; feitas++) {
                int r = feitas + 1, n = feitas; g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var f = new Border { BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(0, 1, 0, 0), Background = Brushes.Transparent }; Grid.SetRow(f, r); Grid.SetColumnSpan(f, cs.Length); g.Children.Add(f);
                if (clique != null) { f.Cursor = Cursors.Hand; f.MouseEnter += delegate { f.Background = Tema.P("hv"); }; f.MouseLeave += delegate { f.Background = Brushes.Transparent; }; f.MouseLeftButtonUp += delegate { clique(n); }; }
                var l = linhas[feitas];
                if (l.Length == 1) { var u = (FrameworkElement)l[0]; u.Margin = new Thickness(14, 10, 14, 12); Grid.SetRow(u, r); Grid.SetColumnSpan(u, cs.Length); f.Background = Tema.P("bg"); g.Children.Add(u); continue; }
                for (int i = 0; i < l.Length && i < cs.Length; i++) {
                    if (l[i] == null) continue;
                    var e = l[i] as FrameworkElement; if (e == null) e = T(l[i].ToString());
                    if (cs[i] == "a") e.MaxWidth = 300;
                    e.Margin = new Thickness(i == 0 ? 14 : 8, 8, 8, 9); e.VerticalAlignment = VerticalAlignment.Top;
                    if (clique != null && !(e is ButtonBase)) e.IsHitTestVisible = false;   // o clique passa para a linha
                    Grid.SetRow(e, r); Grid.SetColumn(e, i); g.Children.Add(e);
                }
            }
            if (feitas < linhas.Count) {
                g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                mais = Mini("Mostrar mais (" + (linhas.Count - feitas).ToString("N0", Br) + " restantes)", por); mais.Margin = new Thickness(14, 10, 0, 12);
                Grid.SetRow(mais, g.RowDefinitions.Count - 1); Grid.SetColumnSpan(mais, cs.Length); g.Children.Add(mais);
            }
        };
        por();
        g.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs ev) {
            double y = ev.GetPosition(g).Y, soma = 0; int lin = -1;
            for (int i = 0; i < g.RowDefinitions.Count; i++) { soma += g.RowDefinitions[i].ActualHeight; if (y < soma) { lin = i; break; } }
            var m = new ContextMenu(); var a = new MenuItem { Header = "Copiar linha" }; var b = new MenuItem { Header = "Copiar tabela inteira" };
            a.Click += delegate { Copiar(lin == 0 ? hs.Aggregate((p, q) => p + "\t" + q) : lin > 0 && lin <= linhas.Count ? TextoLinha(linhas[lin - 1]) : ""); };
            b.Click += delegate { Copiar(string.Join("\t", hs) + "\r\n" + string.Join("\r\n", linhas.Select(TextoLinha))); };
            m.Items.Add(a); m.Items.Add(b); m.PlacementTarget = g; m.Placement = PlacementMode.MousePoint; m.IsOpen = true; ev.Handled = true;
        };
        return new Border { Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Child = g, Margin = new Thickness(0, 0, 0, 12) };
    }
    public static void Copiar(string t) { for (int i = 0; i < 4; i++) { try { Clipboard.SetDataObject(t, true); return; } catch { Thread.Sleep(60); } } }
    static string TextoLinha(object[] l) { return string.Join("\t", l.Select(x => TextoDe(x).Replace("\r", " ").Replace("\n", " "))); }
    static string TextoDe(object x) {
        if (x == null) return ""; if (x is string) return (string)x;
        if (x is TextBlock) return ((TextBlock)x).Text;
        if (x is Button) return "";
        if (x is Border) return TextoDe(((Border)x).Child);
        if (x is Panel) return string.Join(" ", ((Panel)x).Children.Cast<object>().Select(TextoDe).Where(s => s.Length > 0));
        if (x is ContentControl) return TextoDe(((ContentControl)x).Content);
        return "";
    }
    public static string Data(J d) { var x = d.D; if (x == null) return d.Ou("-"); return x.Value.ToString("dd/MM, HH:mm", Br); }
    public static string Num(double n) { return n.ToString("N0", Br); }
    public static string Pl(double n, string um, string varios) { return Num(n) + " " + (n == 1 ? um : varios); }
    public static string Junta(string sep, params string[] v) { return string.Join(sep, v.Where(x => !string.IsNullOrEmpty(x))); }
    static readonly Dictionary<string, string> Ic = new Dictionary<string, string> {
        { "achados", "M4 10 l8 -6 8 6 v10 H4 z M10 20 v-6 h4 v6" }, { "rede", "M12 3 a9 9 0 1 0 0 18 9 9 0 0 0 0 -18 z M3 12 h18 M12 3 c3 3 3 15 0 18 M12 3 c-3 3 -3 15 0 18" },
        { "eventos", "M4 6 h16 M4 12 h16 M4 18 h10" }, { "portas", "M9 3 v5 M15 3 v5 M6 8 h12 v3 a6 6 0 0 1 -12 0 z M12 17 v4" },
        { "softwares", "M3 7 l9 -4 9 4 -9 4 z M3 7 v10 l9 4 9 -4 V7 M12 11 v10" }, { "updates", "M12 3 v12 M7 10 l5 5 5 -5 M4 20 h16" },
        { "inventario", "M7 7 h10 v10 H7 z M4 10 h3 M4 14 h3 M17 10 h3 M17 14 h3 M10 4 v3 M14 4 v3 M10 17 v3 M14 17 v3" },
        { "correcoes", "M14.5 5.5 a4 4 0 0 0 5 5 L11 19 a2.1 2.1 0 0 1 -3 -3 z M14.5 5.5 L17 3 l4 4 -2.5 2.5" }, { "protecao", "M12 3 l8 3 v6 c0 5 -3.5 8 -8 9 -4.5 -1 -8 -4 -8 -9 V6 z M9 12 l2 2 4 -4" },
        { "bloqueio", "M12 3 a9 9 0 1 0 0 18 9 9 0 0 0 0 -18 z M5.6 5.6 l12.8 12.8" }, { "limpeza", "M20 4 l-8.5 8.5 M9 10 l5 5 M9 10 c-3 0 -4.5 2 -6 6 2 .5 3 0 3 0 s0 2 1 4 c3 0 5.5 -1.5 7 -5" },
        { "alertas", "M21 3 L10 14 M21 3 l-7 18 -4 -7 -7 -4 z" }, { "sistema", "M12 9 a3 3 0 1 0 0 6 3 3 0 0 0 0 -6 z M12 2 v3 M12 19 v3 M2 12 h3 M19 12 h3 M5 5 l2 2 M17 17 l2 2 M5 19 l2 -2 M17 7 l2 -2" },
        { "aviso", "M12 3 L2 20 h20 z M12 10 v4 M12 17 v.5" }

    };
    public static UIElement Icone(string n, Brush b, double tam = 18) {
        return new Viewbox { Width = tam, Height = tam, Child = new System.Windows.Shapes.Path { Data = Geometry.Parse(Ic[n]), Stroke = b, StrokeThickness = 1.8, StrokeLineJoin = PenLineJoin.Round, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, Width = 24, Height = 24 } };
    }
}

// ---------------------------------------------------------------- Janela
public partial class Painel : Window {
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SetCurrentProcessExplicitAppUserModelID(string id);

    readonly string url, pasta, script;
    static EventWaitHandle aviso;
    static string arqLog;
    string aba = "achados";
    J E, st;                      // ultimo relatorio e situacao do monitor
    string ultVista = null, versaoIni = "", versaoAgora = "", marcaEstado = "";
    int falhas; bool offline, estadoDoDisco, ocupadoEstado, ocupadoStatus;
    StackPanel C, menu; ScrollViewer rol; TextBlock titulo, trilha, subt, pill; Ellipse ponto; Border faixa; Button bRapida, bCompleta;
    readonly Dictionary<string, Control> campos = new Dictionary<string, Control>();
    Action aoVivo;
    DispatcherTimer relogio; DateTime ultStatus = DateTime.MinValue;

    static readonly string[][] Grupos = {
        new[] { "Monitoramento", "achados", "eventos", "rede", "portas" }, new[] { "Inventário", "softwares", "updates", "inventario" },
        new[] { "Proteção", "correcoes", "protecao", "bloqueio", "limpeza", "alertas" }, new[] { "Sistema", "sistema" } };
    static readonly Dictionary<string, string> NomeAba = new Dictionary<string, string> { { "achados", "Visão geral" }, { "rede", "Análise da rede" }, { "eventos", "Eventos" }, { "portas", "Portas" }, { "softwares", "Softwares" }, { "updates", "Atualizações" }, { "inventario", "Inventário" }, { "correcoes", "Correções" }, { "protecao", "Proteção" }, { "bloqueio", "Bloqueio" }, { "limpeza", "Limpeza" }, { "alertas", "Alertas" }, { "sistema", "Sistema" } };

    static void Log(string t) { try { File.AppendAllText(arqLog, DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss ") + t + "\r\n", Encoding.UTF8); } catch { } }

    // Entrada: chamada pelo MaisDetect.Janela.ps1. So uma janela por usuario.
    public static void Abrir(string url, string pasta, string script, string aba, string log, bool escuro) {
        arqLog = log;
        bool nova = true;
        try { aviso = new EventWaitHandle(false, EventResetMode.AutoReset, "Local\\MaisDetectJanela", out nova); } catch { nova = true; aviso = null; }
        if (!nova) { aviso.Set(); return; }
        try { SetCurrentProcessExplicitAppUserModelID("MaisDados.MaisDetect"); } catch { }   // na barra de tarefas aparece como Mais Detect, e nao como PowerShell
        ServicePointManager.DefaultConnectionLimit = 8; ServicePointManager.Expect100Continue = false;
        RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;   // nao depende de placa de video nem do driver dela
        Tema.Carregar(escuro || Tema.WindowsEscuro()); Ui.Estilos();
        var app = Application.Current ?? new Application();
        app.ShutdownMode = ShutdownMode.OnMainWindowClose;
        app.DispatcherUnhandledException += delegate(object s, DispatcherUnhandledExceptionEventArgs e) { Log("Erro: " + e.Exception); e.Handled = true; };
        var p = new Painel(url, pasta, script); if (!string.IsNullOrEmpty(aba) && NomeAba.ContainsKey(aba)) p.aba = aba;
        app.MainWindow = p;
        app.Run(p);
    }

    Painel(string u, string pst, string scr) {
        url = u.EndsWith("/") ? u : u + "/"; pasta = pst; script = scr;
        Title = "Mais Detect"; Width = Math.Min(1280, SystemParameters.WorkArea.Width); Height = Math.Min(820, SystemParameters.WorkArea.Height); MinWidth = 820; MinHeight = 480;
        WindowStartupLocation = WindowStartupLocation.CenterScreen; Background = Tema.P("bg"); FontFamily = new FontFamily("Segoe UI"); FontSize = 13; UseLayoutRounding = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
        Language = XmlLanguage.GetLanguage("pt-BR");
        ImageSource logo = null;
        try { var b = new BitmapImage(); b.BeginInit(); b.CacheOption = BitmapCacheOption.OnLoad; b.UriSource = new Uri(System.IO.Path.Combine(pasta, "logo.jpg")); b.EndInit(); logo = b; Icon = b; } catch { }
        try { Icon = BitmapFrame.Create(new Uri(System.IO.Path.Combine(pasta, "maisdetect.ico")), BitmapCreateOptions.None, BitmapCacheOption.OnLoad); } catch { }
        var raiz = new Grid(); raiz.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(228) }); raiz.ColumnDefinitions.Add(new ColumnDefinition());
        // Menu lateral
        var lado = new DockPanel { Background = Tema.P("lado") };
        var marca = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(16, 16, 12, 10) };
        if (logo != null) marca.Children.Add(new Border { Width = 40, Height = 40, CornerRadius = new CornerRadius(8), Background = new ImageBrush(logo), Margin = new Thickness(0, 0, 11, 0) });
        var mt = Ui.Pilha(new TextBlock { Text = "Mais Detect", FontSize = 16, FontWeight = FontWeights.SemiBold, Foreground = Brushes.White }, Ui.T("Mais Dados", 12, "ladomut")); mt.VerticalAlignment = VerticalAlignment.Center; marca.Children.Add(mt);
        DockPanel.SetDock(marca, Dock.Top); lado.Children.Add(marca);
        var pe = Nav("Abrir no navegador", null, null, 0, "", delegate { AbrirLink(url); }); pe.Margin = new Thickness(10, 6, 10, 12); DockPanel.SetDock(pe, Dock.Bottom); lado.Children.Add(pe);
        menu = new StackPanel { Margin = new Thickness(10, 0, 10, 0) }; lado.Children.Add(Ui.Rolagem(menu));
        raiz.Children.Add(lado);
        // Barra do topo
        var dir = new DockPanel(); Grid.SetColumn(dir, 1); raiz.Children.Add(dir);
        var topo = new DockPanel { Margin = new Thickness(22, 12, 22, 12) };
        var ac = new WrapPanel { VerticalAlignment = VerticalAlignment.Center }; DockPanel.SetDock(ac, Dock.Right);
        bRapida = Ui.Btn("Verificar agora", delegate { Pedir(false); }, true); bCompleta = Ui.Btn("Verificação completa", delegate { Pedir(true); });
        foreach (var b in new[] { bRapida, bCompleta, Ui.Btn("Exportar PDF", delegate { ExportarPdf(); }) }) { b.Margin = new Thickness(8, 0, 0, 0); ac.Children.Add(b); }
        topo.Children.Add(ac);
        trilha = Ui.T("", 12, "mut"); titulo = Ui.T("", 20, "tx", true); subt = Ui.T("Conectando ao Mais Detect...", 12, "mut");
        ponto = new Ellipse { Width = 8, Height = 8, Fill = Tema.P("mut"), Margin = new Thickness(0, 1, 7, 0), VerticalAlignment = VerticalAlignment.Center }; pill = Ui.T("Conectando...", 12, "tx");
        var lp = new DockPanel { Margin = new Thickness(0, 3, 0, 0) }; lp.Children.Add(ponto); lp.Children.Add(pill);
        topo.Children.Add(Ui.Pilha(trilha, titulo, subt, lp));
        var bt = new Border { Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(0, 0, 0, 1), Child = topo }; DockPanel.SetDock(bt, Dock.Top); dir.Children.Add(bt);
        faixa = new Border { Margin = new Thickness(22, 12, 22, 0), Visibility = Visibility.Collapsed }; DockPanel.SetDock(faixa, Dock.Top); dir.Children.Add(faixa);
        C = new StackPanel { Margin = new Thickness(22, 16, 16, 24) }; rol = Ui.Rolagem(C); dir.Children.Add(rol);
        Content = raiz;
        MontarMenu(); Render();
        Loaded += delegate {
            var h = new WindowInteropHelper(this).Handle; int n = 0; var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(150) };
            // O PowerShell que abre a janela roda escondido, e o Windows pode repassar o "escondido" para ela
            t.Tick += delegate { n++; if (!IsWindowVisible(h) || IsIconic(h)) { ShowWindow(h, 9); ShowWindow(h, 5); WindowState = WindowState.Normal; } if (n == 1) { Activate(); SetForegroundWindow(h); } if (n >= 6) t.Stop(); };
            t.Start(); AvisarAberta(); Status();
            relogio = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            relogio.Tick += delegate { TextoStatus(); if ((DateTime.Now - ultStatus).TotalSeconds >= (WindowState == WindowState.Minimized ? 20 : 2)) Status(); };
            relogio.Start();
        };
        if (aviso != null) ThreadPool.RegisterWaitForSingleObject(aviso, delegate { Dispatcher.BeginInvoke(new Action(Chamada)); }, null, -1, false);
        PreviewKeyDown += delegate(object s, KeyEventArgs e) { if (e.Key == Key.F5) { Pedir(false); e.Handled = true; } };
    }
    // Abriram de novo: traz esta janela para a frente. Se o Mais Detect foi atualizado, reabre com a versao nova.
    void Chamada() {
        if (versaoAgora != versaoIni) { Reabrir(); return; }
        var h = new WindowInteropHelper(this).Handle; if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        ShowWindow(h, 5); Activate(); SetForegroundWindow(h); AvisarAberta();
    }
    void Reabrir() {
        try {
            if (aviso != null) { aviso.Close(); aviso = null; }
            Process.Start(new ProcessStartInfo("powershell.exe", "-NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + script + "\" -Url \"" + url + "\"") { UseShellExecute = false, CreateNoWindow = true });
            Close();
        } catch (Exception e) { Log("Reabrir: " + e.Message); }
    }
    // O painel conta as aberturas: e assim que o instalador sabe que a janela carregou
    async void AvisarAberta() { try { await Task.Run(() => Http("", null, null, 15000)); } catch { } }
    void AbrirLink(string u) { try { Process.Start(new ProcessStartInfo(u) { UseShellExecute = true }); } catch (Exception e) { Dialogo.Info(this, "Não consegui abrir o navegador", "Endereço: " + u + "\n\n" + e.Message); } }

    // ------------------------------------------------ Conversa com o Mais Detect
    // Vai direto em 127.0.0.1: assim funciona mesmo com DNS ou arquivo hosts estragado. Se nao conectar, tenta pelo nome.
    volatile bool peloNome;
    string Http(string rota, string corpo, string senha, int espera) {
        bool nome = peloNome;
        try { return Pedido(rota, corpo, senha, espera, nome); }
        catch (WebException e) {
            if (e.Status != WebExceptionStatus.ConnectFailure && e.Status != WebExceptionStatus.NameResolutionFailure) throw;
            peloNome = !nome; return Pedido(rota, corpo, senha, espera, !nome);
        }
    }
    string Pedido(string rota, string corpo, string senha, int espera, bool nome) {
        var u = new Uri(url + rota); var r = (HttpWebRequest)WebRequest.Create(nome ? u : new Uri(u.AbsoluteUri.Replace("//localhost", "//127.0.0.1")));
        if (!nome) r.Host = u.Authority; r.Proxy = null; r.Timeout = espera; r.ReadWriteTimeout = espera; r.UserAgent = "MaisDetect-Janela"; r.KeepAlive = false;
        if (corpo != null) {
            r.Method = "POST"; r.ContentType = "application/json"; r.Headers["X-MaisDetect"] = "1"; if (senha != null) r.Headers["X-MaisDetect-Senha"] = Uri.EscapeDataString(senha);
            var b = Encoding.UTF8.GetBytes(corpo); r.ContentLength = b.Length; using (var s = r.GetRequestStream()) s.Write(b, 0, b.Length);
        }
        using (var p = (HttpWebResponse)r.GetResponse()) using (var l = new StreamReader(p.GetResponseStream(), Encoding.UTF8)) {
            var v = p.Headers["X-MaisDetect-Versao"]; if (!string.IsNullOrEmpty(v)) versaoAgora = v;
            return l.ReadToEnd();
        }
    }
    static string ErroRede(Exception e) { return "Sem resposta do Mais Detect: " + e.Message; }
    async Task<J> Get(string rota, int espera = 90000) { return await Task.Run(() => J.Ler(Http(rota, null, null, espera))); }
    // Igual ao painel: quem enfraquece a protecao pede a senha
    async Task<J> Post(string rota, object corpo) {
        string senha = null, txt = J.Texto(corpo ?? new Obj());
        for (;;) {
            J r; string erro = null;
            try { string s = senha; r = await Task.Run(() => J.Ler(Http(rota, txt, s, 600000))); } catch (Exception e) { r = null; erro = e.Message; }
            if (r == null) return new J(new Obj().P("Ok", false).P("Mensagem", ErroRede(new Exception(erro))));
            var m = r["Mensagem"].S; if (!m.StartsWith("SENHA:")) return r;
            senha = Dialogo.Senha(this, m.Substring(6));
            if (string.IsNullOrEmpty(senha)) return new J(new Obj().P("Ok", false).P("Mensagem", "Cancelado: a senha não foi informada. Nada foi alterado."));
        }
    }
    async void Status() {
        if (ocupadoStatus) return; ocupadoStatus = true; ultStatus = DateTime.Now;
        try {
            st = await Get("api/status", 30000); falhas = 0;
            if (versaoIni == "") versaoIni = versaoAgora;
            bool voltou = offline; offline = false; estadoDoDisco = false;
            if (voltou) Faixa();
            if (E == null || voltou || st["UltimaVerificacao"].S != ultVista || (E["Relatorio"].Nulo)) { if (await CarregarEstado()) ultVista = st["UltimaVerificacao"].S; if (corr != null && (aba == "correcoes" || aba == "portas")) CarregarCorr(); }
            if (versaoAgora != versaoIni) Faixa();
            TarefasDaAba();
            if (aoVivo != null) aoVivo();
        } catch (Exception e) {
            falhas++;
            if (falhas >= 2 && !offline) { offline = true; Log("Sem resposta: " + e.Message); EstadoDoDisco(); Faixa(); RenderAuto(); }
        }
        ocupadoStatus = false; ultStatus = DateTime.Now; TextoStatus();
    }
    async Task<bool> CarregarEstado() {
        if (ocupadoEstado) return false; ocupadoEstado = true; bool ok = false;
        try {
            string t = await Task.Run(() => Http("api/estado", null, null, 60000));
            if (t.Length > 2) { J n = await Task.Run(() => J.Ler(t)); if (!n["Relatorio"].Nulo) { ok = true; string marca = t.Length + "|" + t.GetHashCode(); E = n; if (marca != marcaEstado) { marcaEstado = marca; RenderAuto(); } } }
        } catch (Exception e) { Log("Estado: " + e.Message); }
        ocupadoEstado = false; return ok;
    }
    // Mais Detect parado: mostra o ultimo resultado gravado, para a pessoa nao ficar no escuro
    void EstadoDoDisco() {
        if (E != null) return;
        try {
            var a = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MaisDetect\\estado.json");
            if (File.Exists(a)) { var n = J.Ler("{\"Relatorio\":" + File.ReadAllText(a, Encoding.UTF8) + "}"); if (!n["Relatorio"].Nulo) { E = n; estadoDoDisco = true; } }
        } catch (Exception e) { Log("Estado do disco: " + e.Message); }
    }
    void Faixa() {
        if (offline) faixa.Child = Ui.Aviso("er", "O Mais Detect está parado ou não responde nesta máquina", (E != null ? "Abaixo está o último resultado recebido" + (estadoDoDisco ? ", lido do disco" : "") + ". " : "") + "A janela tenta de novo sozinha a cada 2 segundos. Ele costuma voltar em até 5 minutos; se não voltar, reinicie o Windows ou rode o Instalar-MaisDetect de novo.");
        else if (versaoAgora != versaoIni) faixa.Child = Ui.Aviso("in", "O Mais Detect foi atualizado para a versão " + versaoAgora, "Reabra a janela para usar a versão nova.", Ui.Linha(Ui.Btn("Reabrir agora", Reabrir, true)));
        else faixa.Child = null;
        faixa.Visibility = faixa.Child == null ? Visibility.Collapsed : Visibility.Visible;
    }
    void TextoStatus() {
        bool run = st != null && st["Status"].S == "Verificando"; string t;
        if (offline) t = "Mais Detect parado ou inacessível"; else if (st == null) t = "Conectando...";
        else if (run) t = (st["Completa"].B ? "Verificação completa" : "Verificando") + (st["Etapa"].B ? ": " + st["Etapa"].S : "") + "...";
        else { t = "Monitorando"; var p = st["Proxima"].D; if (p != null) { int s = Math.Max(0, (int)(p.Value - DateTime.Now).TotalSeconds); t += " · próxima verificação em " + s / 60 + ":" + (s % 60).ToString("00"); } }
        if (st != null && st["Erro"].B && !offline) t += " · " + st["Erro"].S;
        pill.Text = t; ponto.Fill = Tema.P(offline ? "critico" : run ? "alerta" : st == null ? "mut" : "ok"); bRapida.IsEnabled = bCompleta.IsEnabled = !run && !offline && st != null;
    }
    async void Pedir(bool completa) { if (!bRapida.IsEnabled) return; bRapida.IsEnabled = bCompleta.IsEnabled = false; await Post("api/verificar" + (completa ? "?completo=1" : ""), null); Status(); }

    // ------------------------------------------------ Menu e desenho
    Button Nav(string t, string ic, string chave, int n, string corN, Action a) {
        var d = new DockPanel(); if (ic != null) { var i = (FrameworkElement)Ui.Icone(ic, Tema.P(chave == aba ? "ladotx" : "ladomut")); i.Margin = new Thickness(0, 0, 10, 0); d.Children.Add(i); }
        if (n > 0) { var b = new Border { Background = Tema.P(corN), CornerRadius = new CornerRadius(8), Padding = new Thickness(6, 0, 6, 1), Child = new TextBlock { Text = n.ToString(), FontSize = 11, FontWeight = FontWeights.SemiBold, Foreground = Tema.Escuro ? Brushes.Black : Brushes.White }, VerticalAlignment = VerticalAlignment.Center }; DockPanel.SetDock(b, Dock.Right); d.Children.Add(b); }
        d.Children.Add(new TextBlock { Text = t, Foreground = chave != null && chave == aba ? Brushes.White : Tema.P("ladotx"), VerticalAlignment = VerticalAlignment.Center });
        var bt = new Button { Content = d, Style = Ui.EstNav, HorizontalContentAlignment = HorizontalAlignment.Stretch, Margin = new Thickness(0, 1, 0, 1) };
        if (chave != null && chave == aba) bt.Background = Tema.P("ladoon");
        System.Windows.Automation.AutomationProperties.SetName(bt, t);
        bt.Click += delegate { a(); }; return bt;
    }
    List<J> Eventos { get { return E == null ? new List<J>() : E["Eventos"].L; } }
    List<J> Eventos24() { var lim = DateTime.Now.AddDays(-1); return Eventos.Where(e => (e["Status"].S == "Critico" || e["Status"].S == "Alerta") && e["Data"].D != null && e["Data"].D.Value > lim).ToList(); }
    void MontarMenu() {
        menu.Children.Clear(); int cr = 0, al = 0, ev = 0; bool evc = false;
        if (E != null) { var r = E["Relatorio"]["Resumo"]; cr = r["Critico"].I; al = r["Alerta"].I; var l = Eventos24(); ev = l.Count; evc = l.Any(x => x["Status"].S == "Critico"); }
        foreach (var g in Grupos) {
            var h = Ui.T(g[0].ToUpper(Ui.Br), 11, "ladomut", true); h.Margin = new Thickness(10, 12, 0, 4); menu.Children.Add(h);
            foreach (var k in g.Skip(1)) { var c = k; menu.Children.Add(Nav(NomeAba[k], k, k, k == "achados" ? cr + al : k == "eventos" ? ev : 0, (k == "achados" ? cr > 0 : evc) ? "critico" : "alerta", delegate { Ir(c); })); }
        }
    }
    void Ir(string a) { aba = a; Render(); rol.ScrollToTop(); TarefasDaAba(); }
    void Add(UIElement e) { if (e != null) C.Children.Add(e); }
    // Atualizacao sozinha: nao mexe na tela enquanto a pessoa digita uma senha ou escolhe numa lista
    void RenderAuto() {
        if (campos.Values.Any(c => (c is PasswordBox && c.IsKeyboardFocused) || (c is ComboBox && ((ComboBox)c).IsDropDownOpen))) return;
        Render();
    }
    void Render() {
        string foco = null; int cur = 0, tam = 0;
        foreach (var p in campos) if (p.Value.IsKeyboardFocused || p.Value.IsKeyboardFocusWithin) { foco = p.Key; var t = p.Value as TextBox; if (t != null) { cur = t.SelectionStart; tam = t.SelectionLength; } }
        campos.Clear(); aoVivo = null; C.Children.Clear(); MontarMenu();
        titulo.Text = NomeAba[aba]; trilha.Text = Grupos.First(g => g.Skip(1).Contains(aba))[0];
        J R = E == null ? J.Vazio : E["Relatorio"], S = R["Inventario"]["Sistema"];
        subt.Text = E == null ? "" : Ui.Junta(" · ", R["Maquina"].S, "Cliente " + R["Cliente"].Ou("-"), Ui.Junta(" ", S["SO"].S, S["Versao"].S), R["Admin"].Falso ? "sem administrador" : "");
        try { Desenhar(R); }
        catch (Exception e) { Log("Tela " + aba + ": " + e); Add(Ui.Aviso("er", "Não consegui mostrar esta tela", e.Message + " Os detalhes estão em " + arqLog + ".")); }
        Control n; if (foco != null && campos.TryGetValue(foco, out n)) { n.Focus(); var t = n as TextBox; if (t != null) t.Select(Math.Min(cur, t.Text.Length), Math.Min(tam, Math.Max(0, t.Text.Length - cur))); }
    }

    // ------------------------------------------------ Campos (guardam o valor no formulario a cada tecla)
    TextBox Campo(string chave, string v, Action<string> a, double larg = 420, bool ligado = true, bool varias = false) {
        var t = new TextBox { Text = v ?? "", Width = larg, IsEnabled = ligado, Padding = new Thickness(6, 5, 6, 5), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut"), HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
        if (varias) { t.AcceptsReturn = true; t.Height = 74; t.VerticalScrollBarVisibility = ScrollBarVisibility.Auto; t.TextWrapping = TextWrapping.Wrap; }
        t.TextChanged += delegate { a(t.Text); }; campos[chave] = t; return t;
    }
    PasswordBox CampoSenha(string chave, string v, Action<string> a, double larg = 420) {
        var t = new PasswordBox { Password = v ?? "", Width = larg, Padding = new Thickness(6, 5, 6, 5), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut"), HorizontalAlignment = HorizontalAlignment.Left };
        t.PasswordChanged += delegate { a(t.Password); }; campos[chave] = t; return t;
    }
    ComboBox Lista(string chave, string[] itens, int sel, Action<int> a, double larg = 0, bool ligado = true) {
        var c = new ComboBox { IsEnabled = ligado, Foreground = Brushes.Black, Padding = new Thickness(7, 4, 7, 4), HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, MaxDropDownHeight = 360 };
        if (larg > 0) c.Width = larg; foreach (var i in itens) c.Items.Add(new ComboBoxItem { Content = i, Foreground = Brushes.Black, Background = Brushes.White }); c.SelectedIndex = sel;
        c.SelectionChanged += delegate { if (c.SelectedIndex >= 0) a(c.SelectedIndex); }; campos[chave] = c; return c;
    }
    static UIElement Rotulo(string t, UIElement campo, string dica = null) { var a = Ui.T(t, 13); a.Margin = new Thickness(0, 0, 0, 4); var p = Ui.Pilha(a, campo, dica == null ? null : Ui.Det(dica)); p.Margin = new Thickness(0, 5, 0, 7); return p; }
}

// ---------------------------------------------------------------- Janelinhas de confirmacao e de senha
public class Dialogo : Window {
    readonly Button ok; bool sim;
    Dialogo(Window dono, string tit, UIElement corpo, string txtOk, string txtNao) {
        Owner = dono; Title = "Mais Detect"; Width = 520; SizeToContent = SizeToContent.Height; MaxHeight = Math.Max(400, SystemParameters.WorkArea.Height - 60); ResizeMode = ResizeMode.NoResize; ShowInTaskbar = false; WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = Tema.P("card"); FontFamily = new FontFamily("Segoe UI"); FontSize = 13; UseLayoutRounding = true; TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display); if (dono != null) Icon = dono.Icon;
        var d = new DockPanel { Margin = new Thickness(22, 18, 22, 18) };
        var t = Ui.T(tit, 17, "tx", true); t.Margin = new Thickness(0, 0, 0, 10); DockPanel.SetDock(t, Dock.Top); d.Children.Add(t);
        var bs = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) }; DockPanel.SetDock(bs, Dock.Bottom);
        if (txtNao != null) { var n = Ui.Btn(txtNao, delegate { Close(); }); n.IsCancel = true; n.Margin = new Thickness(0, 0, 8, 0); bs.Children.Add(n); }
        ok = Ui.Btn(txtOk, delegate { sim = true; Close(); }, true); ok.IsDefault = true; if (txtNao == null) ok.IsCancel = true; bs.Children.Add(ok); d.Children.Add(bs);
        d.Children.Add(Ui.Rolagem(corpo)); Content = d;
    }
    public static bool Confirmar(Window dono, string tit, string texto, string txtOk, params UIElement[] mais) { return Confirmar(dono, tit, texto, txtOk, null, mais); }
    // 'preparar' recebe o botao de confirmar, para liga-lo so quando a pessoa marcar o que precisa
    public static bool Confirmar(Window dono, string tit, string texto, string txtOk, Action<Button> preparar, params UIElement[] mais) {
        var p = Ui.Pilha(Ui.T(texto, 13)); foreach (var m in mais) if (m != null) { var f = m as FrameworkElement; if (f != null && f.Margin.Top < 8) f.Margin = new Thickness(0, 8, 0, 0); p.Children.Add(m); }
        var d = new Dialogo(dono, tit, p, txtOk, txtOk == "Abrir a pasta" ? "Fechar" : "Cancelar"); if (preparar != null) preparar(d.ok); d.ShowDialog(); return d.sim;
    }
    public static void Info(Window dono, string tit, string texto) { new Dialogo(dono, tit, Ui.T(texto, 13), "Fechar", null).ShowDialog(); }
    public static string Senha(Window dono, string texto) {
        var s = new PasswordBox { Padding = new Thickness(7), Margin = new Thickness(0, 10, 0, 2), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut") };
        System.Windows.Automation.AutomationProperties.SetName(s, "Senha de desinstalação");
        var d = new Dialogo(dono, "Senha necessária", Ui.Pilha(Ui.T(texto, 13), s), "Confirmar", "Cancelar"); d.Width = 400; d.ok.IsEnabled = false; s.PasswordChanged += delegate { d.ok.IsEnabled = s.Password.Length > 0; };
        d.Loaded += delegate { s.Focus(); }; d.ShowDialog(); return d.sim ? s.Password : "";
    }
}
}
