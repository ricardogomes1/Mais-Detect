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
        string claro = "bg #f7f9fd;pan #eef3fa;link #1e44d8;trk #e3e9f4;seg #ffffff;ladon #1a37b8;gcr #e5484d;gal #eda100;gin #4a8cf0;gok #2fae74;ger #7a5af8;m1 #0a1659;m2 #1a37a8;m3 #1b6fc4;card #ffffff;tx #14203d;mut #5d6b87;bd #dde5f1;acc #1e44d8;sel #eaf0ff;th #f6f8fc;hv #f4f7fe;critico #d92d20;alerta #b54f02;info #1e6fd9;ok #0b8542;erro #7a5af8;criticos #feeceb;alertas #fff3e2;infos #e8f1fd;oks #e5f7ed;erros #f0ecff;lado #0a1235;ladotx #d6e0fb;ladomut #b3c2ee;ladoon #1b2a63;botao #ffffff;rol #c3cbdc;campo #ffffff;bdcampo #aab5ca";
        string esc = "bg #2b3753;pan #32405f;link #a9c4ff;trk #52648c;seg #435c9e;ladon #ffffff;gcr #ff8a80;gal #ffd27a;gin #7fb6ff;gok #5fd6a0;ger #d6c9ff;m1 #0d1a4d;m2 #1c3590;m3 #1f5ea6;card #394867;tx #f6f8fd;mut #ccd6ea;bd #52648c;acc #3a66fa;sel #435c9e;th #334160;hv #445477;critico #ffb3ab;alerta #ffd27a;info #a9d4ff;ok #7deeb8;erro #d6c9ff;criticos #6a3a46;alertas #5e4e32;infos #345683;oks #2b5c4b;erros #504a88;lado #222d4a;ladotx #d6e0fb;ladomut #b3c2ee;ladoon #3d559c;botao #46577c;rol #7f91ba;campo #303d5c;bdcampo #7a8cb5";
        foreach (var p in (escuro ? esc : claro).Split(';')) {
            var a = p.Split(' '); Hex[a[0]] = a[1];
            var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(a[1])); b.Freeze(); C[a[0]] = b;
        }
    }
    public static Brush P(string n) { Brush b; return C.TryGetValue(n, out b) ? b : Brushes.Gray; }
    static Color Cor(string n, byte alfa) { var c = (Color)ColorConverter.ConvertFromString(Hex[n]); c.A = alfa; return c; }
    // A mesma cor, mais transparente (contorno dos selos e dos avisos)
    public static Brush Suave(string n, byte alfa = 80) { var b = new SolidColorBrush(Cor(n, alfa)); b.Freeze(); return b; }
    public static Brush Branco(byte alfa) { var b = new SolidColorBrush(Color.FromArgb(alfa, 255, 255, 255)); b.Freeze(); return b; }
    // Fundo da moldura: degrade azul da marca, com dois claroes. Parado, para nao pesar na Area de Trabalho Remota.
    public static Grid Moldura() {
        var g = new Grid { IsHitTestVisible = false, ClipToBounds = true };
        g.Children.Add(new Rectangle { Fill = new LinearGradientBrush(Cor("m1", 255), Cor("m2", 255), 60) });
        g.Children.Add(Clarao(Cor("m3", 255), Cor("m3", 0), 840, new Thickness(-360, 0, 0, 0), VerticalAlignment.Center));
        var roxo = Color.FromRgb(0x34, 0x29, 0xa3); g.Children.Add(Clarao(roxo, Color.FromArgb(0, roxo.R, roxo.G, roxo.B), 800, new Thickness(-200, 0, 0, -300), VerticalAlignment.Bottom)); return g;
    }
    static Ellipse Clarao(Color a, Color b, double tam, Thickness m, VerticalAlignment v) { return new Ellipse { Width = tam, Height = tam, Margin = m, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = v, Fill = new RadialGradientBrush(a, b) }; }
    public static bool MenuEstreito { get { try { return "1".Equals(Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\MaisDetect", "MenuEstreito", "")); } catch { return false; } } set { try { Microsoft.Win32.Registry.SetValue(@"HKEY_CURRENT_USER\Software\MaisDetect", "MenuEstreito", value ? "1" : "0"); } catch { } } }
    // Escolha da pessoa pelo botao da janela: "claro", "escuro" ou vazio (segue o Windows)
    public static string Preferido { get { try { return Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\MaisDetect", "Tema", "") as string ?? ""; } catch { return ""; } } }
    public static void Preferir(bool escuro) { try { Microsoft.Win32.Registry.SetValue(@"HKEY_CURRENT_USER\Software\MaisDetect", "Tema", escuro ? "escuro" : "claro"); } catch { } }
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

    static Style estBotao, estPri, estNav, estNavOn, estTopo, estLink, estChip, estRol, estTexto, estSenha, estCaixa, estRadio, estLista, estItem, estChave;
    public static Style EstNav { get { return estNav; } }
    public static Style EstNavOn { get { return estNavOn; } }
    public static Style EstTopo { get { return estTopo; } }
    static string Hx(string n) { return Tema.Hex[n]; }
    static Style Ler(string x) { return (Style)XamlReader.Parse(x.Replace("<Style ", "<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' ")); }
    static string EstiloBotao(string fundo, string texto, string borda, string sobre, string raio, string recuo) {
        return "<Style TargetType='Button'><Setter Property='Background' Value='" + fundo + "'/><Setter Property='Foreground' Value='" + texto + "'/><Setter Property='BorderBrush' Value='" + borda + "'/><Setter Property='Padding' Value='" + recuo + "'/><Setter Property='Cursor' Value='Hand'/>" +
            "<Setter Property='FocusVisualStyle'><Setter.Value><Style TargetType='Control'><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Control'><Rectangle Margin='-2' StrokeThickness='2' RadiusX='8' RadiusY='8' Stroke='#19b8e6'/></ControlTemplate></Setter.Value></Setter></Style></Setter.Value></Setter>" +
            "<Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Button'><Border x:Name='b' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='1' CornerRadius='" + raio + "' Padding='{TemplateBinding Padding}'><ContentPresenter HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}' VerticalAlignment='Center'/></Border>" +
            "<ControlTemplate.Triggers><Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='" + sobre + "'/></Trigger><Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.45'/></Trigger></ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>";
    }
    public static void Estilos() {
        estBotao = Ler(EstiloBotao(Hx("botao"), Hx("tx"), Hx("bd"), Hx("sel"), "9", "13,6,13,7"));
        estPri = Ler(EstiloBotao(Hx("acc"), "#ffffff", Hx("acc"), "#2f57ea", "9", "13,6,13,7"));
        estChip = Ler(EstiloBotao("#00000000", Hx("mut"), "#00000000", Hx("sel"), "7", "10,3,10,4"));
        estTopo = Ler(EstiloBotao(Hx("card"), Hx("tx"), Hx("bd"), Hx("sel"), "16", "9,6,9,6"));
        estLink = Ler(EstiloBotao("#00000000", Hx("link"), "#00000000", Hx("sel"), "7", "6,2,6,3"));
        estNav = Ler(EstiloBotao("#00000000", Hx("ladotx"), "#00000000", "#26ffffff", "16", "12,0,12,0"));
        estNavOn = Ler(EstiloBotao(Hx("bg"), Hx("ladon"), Hx("bg"), Hx("bg"), "16,0,0,16", "12,0,12,0"));
        EstilosCampos();
        estRol = Ler("<Style TargetType='ScrollBar'><Setter Property='Width' Value='11'/><Setter Property='MinWidth' Value='11'/><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='ScrollBar'><Grid Background='Transparent'><Track x:Name='PART_Track' IsDirectionReversed='True'><Track.DecreaseRepeatButton><RepeatButton Command='ScrollBar.PageUpCommand' Opacity='0' Focusable='False'/></Track.DecreaseRepeatButton><Track.IncreaseRepeatButton><RepeatButton Command='ScrollBar.PageDownCommand' Opacity='0' Focusable='False'/></Track.IncreaseRepeatButton><Track.Thumb><Thumb><Thumb.Template><ControlTemplate TargetType='Thumb'><Border Background='" + Hx("rol") + "' CornerRadius='4' Margin='2,0,2,0'/></ControlTemplate></Thumb.Template></Thumb></Track.Thumb></Track></Grid></ControlTemplate></Setter.Value></Setter></Style>");
    }
    // Campos de formulario com a cara da janela: cantos redondos, borda azul no foco, vermelha no erro (Tag = "erro")
    static void EstilosCampos() {
        string foco = "<Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='" + Hx("mut") + "'/></Trigger><Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='" + Hx("info") + "'/></Trigger><Trigger Property='Tag' Value='erro'><Setter TargetName='b' Property='BorderBrush' Value='" + Hx("critico") + "'/></Trigger><Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.5'/></Trigger>";
        Func<string, string> campo = tipo => "<Style TargetType='" + tipo + "'><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='" + tipo + "'><Border x:Name='b' Background='" + Hx("campo") + "' BorderBrush='" + Hx("bdcampo") + "' BorderThickness='1' CornerRadius='7' Padding='4,2,4,2' SnapsToDevicePixels='True'><ScrollViewer x:Name='PART_ContentHost' Focusable='False'/></Border><ControlTemplate.Triggers>" + foco + "</ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>";
        estTexto = Ler(campo("TextBox")); estSenha = Ler(campo("PasswordBox"));
        string teclado = "<Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='q' Property='BorderBrush' Value='" + Hx("info") + "'/></Trigger><Trigger Property='IsEnabled' Value='False'><Setter TargetName='g' Property='Opacity' Value='0.45'/></Trigger>";
        string semFoco = "<Setter Property='FocusVisualStyle' Value='{x:Null}'/><Setter Property='Cursor' Value='Hand'/>";
        string conteudo = "<ContentPresenter Grid.Column='1' Margin='5,0,0,0' VerticalAlignment='Center' RecognizesAccessKey='False'/>";
        estCaixa = Ler("<Style TargetType='CheckBox'>" + semFoco + "<Setter Property='Template'><Setter.Value><ControlTemplate TargetType='CheckBox'><Grid x:Name='g' Background='Transparent'><Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions><Border x:Name='q' Width='18' Height='18' CornerRadius='5' Background='" + Hx("campo") + "' BorderBrush='" + Hx("bdcampo") + "' BorderThickness='1.5' VerticalAlignment='Center'><Path x:Name='m' Data='M3.5,7.5 L6.3,10.3 L11.5,4.5' Stroke='White' StrokeThickness='2' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round' Visibility='Collapsed'/></Border>" + conteudo + "</Grid><ControlTemplate.Triggers><Trigger Property='IsMouseOver' Value='True'><Setter TargetName='q' Property='BorderBrush' Value='" + Hx("mut") + "'/></Trigger><Trigger Property='IsChecked' Value='True'><Setter TargetName='m' Property='Visibility' Value='Visible'/><Setter TargetName='q' Property='Background' Value='" + Hx("acc") + "'/><Setter TargetName='q' Property='BorderBrush' Value='" + Hx("acc") + "'/></Trigger>" + teclado + "</ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>");
        estRadio = Ler("<Style TargetType='RadioButton'>" + semFoco + "<Setter Property='Template'><Setter.Value><ControlTemplate TargetType='RadioButton'><Grid x:Name='g' Background='Transparent'><Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions><Border x:Name='q' Width='18' Height='18' CornerRadius='9' Background='" + Hx("campo") + "' BorderBrush='" + Hx("bdcampo") + "' BorderThickness='1.5' VerticalAlignment='Center'><Ellipse x:Name='m' Width='8' Height='8' Fill='White' Visibility='Collapsed'/></Border>" + conteudo + "</Grid><ControlTemplate.Triggers><Trigger Property='IsChecked' Value='True'><Setter TargetName='m' Property='Visibility' Value='Visible'/><Setter TargetName='q' Property='Background' Value='" + Hx("acc") + "'/><Setter TargetName='q' Property='BorderBrush' Value='" + Hx("acc") + "'/></Trigger>" + teclado + "</ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>");
        // Chave de ligar e desligar: o cartao inteiro e clicavel
        estChave = Ler("<Style TargetType='CheckBox'>" + semFoco + "<Setter Property='HorizontalContentAlignment' Value='Stretch'/><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='CheckBox'><Border x:Name='q' Background='" + Hx("th") + "' BorderBrush='" + Hx("bd") + "' BorderThickness='1' CornerRadius='9' Padding='14,12,14,12'><Grid x:Name='g'><Grid.ColumnDefinitions><ColumnDefinition Width='*'/><ColumnDefinition Width='Auto'/></Grid.ColumnDefinitions><ContentPresenter VerticalAlignment='Center'/><Border x:Name='t' Grid.Column='1' Width='38' Height='22' CornerRadius='11' Background='" + Hx("rol") + "' Margin='16,0,0,0' VerticalAlignment='Center'><Ellipse x:Name='m' Width='16' Height='16' Fill='White' HorizontalAlignment='Left' Margin='3,0,3,0'/></Border></Grid></Border><ControlTemplate.Triggers><Trigger Property='IsMouseOver' Value='True'><Setter TargetName='q' Property='Background' Value='" + Hx("hv") + "'/></Trigger><Trigger Property='IsChecked' Value='True'><Setter TargetName='t' Property='Background' Value='" + Hx("acc") + "'/><Setter TargetName='m' Property='HorizontalAlignment' Value='Right'/></Trigger>" + teclado + "</ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>");
        estItem = Ler("<Style TargetType='ComboBoxItem'><Setter Property='Foreground' Value='" + Hx("tx") + "'/><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='ComboBoxItem'><Border x:Name='b' Background='Transparent' CornerRadius='5' Padding='9,6,9,6'><ContentPresenter/></Border><ControlTemplate.Triggers><Trigger Property='IsSelected' Value='True'><Setter TargetName='b' Property='Background' Value='" + Hx("sel") + "'/></Trigger><Trigger Property='IsHighlighted' Value='True'><Setter TargetName='b' Property='Background' Value='" + Hx("sel") + "'/></Trigger></ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>");
        estLista = Ler("<Style TargetType='ComboBox'><Setter Property='Foreground' Value='" + Hx("tx") + "'/><Setter Property='Cursor' Value='Hand'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='ComboBox'><Grid><Border x:Name='b' Background='" + Hx("campo") + "' BorderBrush='" + Hx("bdcampo") + "' BorderThickness='1' CornerRadius='7'/><ToggleButton Focusable='False' ClickMode='Press' IsChecked='{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}'><ToggleButton.Template><ControlTemplate TargetType='ToggleButton'><Border Background='Transparent'><Path Data='M0,0 L4,4 L8,0' Stroke='" + Hx("mut") + "' StrokeThickness='1.6' HorizontalAlignment='Right' VerticalAlignment='Center' Margin='0,1,11,0'/></Border></ControlTemplate></ToggleButton.Template></ToggleButton><ContentPresenter IsHitTestVisible='False' Content='{TemplateBinding SelectionBoxItem}' ContentTemplate='{TemplateBinding SelectionBoxItemTemplate}' Margin='11,7,30,7' VerticalAlignment='Center' HorizontalAlignment='Left'/>" +
            "<Popup x:Name='PART_Popup' AllowsTransparency='True' Placement='Bottom' Focusable='False' IsOpen='{TemplateBinding IsDropDownOpen}'><Border Background='" + Hx("card") + "' BorderBrush='" + Hx("bdcampo") + "' BorderThickness='1' CornerRadius='8' Padding='4' Margin='0,3,0,0' MinWidth='{TemplateBinding ActualWidth}' MaxHeight='{TemplateBinding MaxDropDownHeight}'><ScrollViewer VerticalScrollBarVisibility='Auto'><ItemsPresenter KeyboardNavigation.DirectionalNavigation='Contained'/></ScrollViewer></Border></Popup></Grid><ControlTemplate.Triggers>" + foco.Replace("<Trigger Property='Tag' Value='erro'><Setter TargetName='b' Property='BorderBrush' Value='" + Hx("critico") + "'/></Trigger>", "") + "</ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>");
    }
    // Vale para todos os campos dentro desta janela
    public static void VestirCampos(Window w) {
        w.Resources[typeof(TextBox)] = estTexto; w.Resources[typeof(PasswordBox)] = estSenha; w.Resources[typeof(CheckBox)] = estCaixa; w.Resources[typeof(RadioButton)] = estRadio; w.Resources[typeof(ComboBox)] = estLista; w.Resources[typeof(ComboBoxItem)] = estItem;
    }
    public static CheckBox Chave(string titulo, string texto, bool v, Action<bool> a) {
        var d = Det(texto); d.Margin = new Thickness(0, 3, 0, 0);
        var c = new CheckBox { Style = estChave, IsChecked = v, Content = Pilha(Neg(titulo), d), Foreground = Tema.P("tx"), Margin = new Thickness(0, 0, 0, 8) };
        System.Windows.Automation.AutomationProperties.SetName(c, titulo); c.Click += delegate { a(c.IsChecked == true); }; return c;
    }
    // Dois blocos lado a lado; em janela estreita, um embaixo do outro
    public static Grid Duas(UIElement a, UIElement b) {
        var g = new Grid(); g.ColumnDefinitions.Add(new ColumnDefinition()); g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) }); g.ColumnDefinitions.Add(new ColumnDefinition()); g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        g.Children.Add(a); g.Children.Add(b); Grid.SetColumn(b, 2);
        g.SizeChanged += delegate { bool um = g.ActualWidth < 640; Grid.SetColumnSpan(a, um ? 3 : 1); Grid.SetColumn(b, um ? 0 : 2); Grid.SetColumnSpan(b, um ? 3 : 1); Grid.SetRow(b, um ? 1 : 0); }; return g;
    }
    public static TextBlock Secao(string t) { var x = T(t.ToUpper(Br), 11, "mut", true); x.Margin = new Thickness(0, 18, 0, 9); return x; }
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
    // Dentro da tela, um H3 abre um painel novo (ver Painel.Add)
    public static TextBlock H3(string t) { var x = T(t, 15, "tx", true); x.Margin = new Thickness(0, 18, 0, 8); x.Tag = "h3"; return x; }
    public static Button Link(string t, Action a) { var b = Btn(t, a); b.Style = estLink; b.FontSize = 12.5; b.FontWeight = FontWeights.SemiBold; return b; }
    // Painel em dois niveis: fundo suave com o titulo (e algo a direita) e o conteudo em cartoes brancos dentro
    public static Border Painel(TextBlock tit, UIElement direita, UIElement corpo) {
        var cab = new DockPanel { MinHeight = 42, Margin = new Thickness(11, 1, 9, 1) }; tit.FontSize = 13.5; tit.Margin = new Thickness(0, 0, 10, 1); tit.VerticalAlignment = VerticalAlignment.Center; cab.Children.Add(tit);
        if (direita != null) { var f = (FrameworkElement)direita; f.HorizontalAlignment = HorizontalAlignment.Right; f.VerticalAlignment = VerticalAlignment.Center; cab.Children.Add(f); }
        var d = new DockPanel(); DockPanel.SetDock(cab, Dock.Top); d.Children.Add(cab); d.Children.Add(corpo); var b = Casca(d); b.Padding = new Thickness(6, 0, 6, 6); b.Tag = "painel"; return b;
    }
    public static Border Casca(UIElement corpo) { var f = corpo as FrameworkElement; if (f != null) f.Margin = new Thickness(0); return new Border { Background = Tema.P("pan"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(14), Padding = new Thickness(6), Margin = new Thickness(0, 0, 0, 16), Child = corpo }; }
    public static Border Cartela(UIElement corpo) { return new Border { Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Child = corpo }; }
    public static TextBlock Sub(string t) { var x = T(t, 13, "mut"); x.Margin = new Thickness(0, 0, 0, 10); return x; }
    public static StackPanel Pilha(params UIElement[] f) { var p = new StackPanel(); foreach (var x in f) if (x != null) p.Children.Add(x); return p; }
    public static UIElement NegDet(string a, string b, string c = "mut") { if (string.IsNullOrEmpty(b)) return Neg(a); return Pilha(Neg(a), Det(b, c)); }
    public static WrapPanel Linha(params UIElement[] f) {
        var p = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        foreach (var x in f) if (x != null) { var e = x as FrameworkElement; if (e != null) e.Margin = new Thickness(e.Margin.Left, 3, 8, 3); p.Children.Add(x); }
        return p;
    }
    public static UIElement Selo(string texto, string c) {
        return new Border { Background = Tema.P(c + "s"), BorderBrush = Tema.Suave(c), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(7), Padding = new Thickness(8, 1, 8, 2), Child = T(texto, 12, c, true, false), HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
    }
    public static UIElement Tag(string st) { string n; return Selo(NomeSt.TryGetValue(st ?? "", out n) ? n : st, CorSt(st)); }
    public static Button Btn(string t, Action a, bool pri = false, bool ligado = true) {
        var b = new Button { Content = t, Style = pri ? estPri : estBotao, IsEnabled = ligado, FontSize = 13, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
        b.Click += delegate { a(); }; return b;
    }
    public static StackPanel IcTx(string icone, string t, Brush b) { var p = new StackPanel { Orientation = Orientation.Horizontal }; var i = (FrameworkElement)Icone(icone, b, 14); i.Margin = new Thickness(0, 1, 7, 0); p.Children.Add(i); p.Children.Add(new TextBlock { Text = t }); return p; }
    public static Button Mini(string t, Action a, bool ligado = true) { var b = Btn(t, a, false, ligado); b.Padding = new Thickness(9, 3, 9, 4); b.FontSize = 12; return b; }
    public static Button Chip(string t, bool on, Action a) {
        var b = new Button { Content = t, Style = estChip, FontSize = 12.5, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(1) };
        if (on) { b.Background = Tema.P("seg"); b.Foreground = Tema.P("tx"); b.BorderBrush = Tema.P("bd"); b.FontWeight = FontWeights.SemiBold; }
        b.Click += delegate { a(); }; return b;
    }
    public static Border Chips(params Button[] bs) { var p = new WrapPanel(); foreach (var b in bs) if (b != null) p.Children.Add(b); return new Border { Tag = "chips", Background = Tema.P("pan"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(9), Padding = new Thickness(1), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 2, 0, 10), Child = p }; }
    public static CheckBox Check(string t, bool v, Action<bool> a, bool ligado = true, bool neg = false) {
        var c = new CheckBox { IsChecked = v, IsEnabled = ligado, Foreground = Tema.P("tx"), VerticalAlignment = VerticalAlignment.Center, VerticalContentAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 4, 0, 4) };
        if (!string.IsNullOrEmpty(t)) { var x = T(t, 13, "tx", neg); x.Margin = new Thickness(4, 0, 0, 0); c.Content = x; System.Windows.Automation.AutomationProperties.SetName(c, t); }
        if (a != null) c.Click += delegate { a(c.IsChecked == true); };
        return c;
    }
    public static Border Box(params UIElement[] f) {
        // Respiro igual em todos os cartoes: abaixo do titulo e acima de cada linha de botoes ou campos
        bool um = true; foreach (var x in f) { if (x == null) continue; var tb = x as TextBlock; var w = x as WrapPanel; if (um && tb != null && tb.FontSize >= 15) tb.Margin = new Thickness(0, 0, 0, 6); if (!um && w != null && w.Margin.Top == 0) w.Margin = new Thickness(0, 6, 0, 2); um = false; }
        var t1 = f.Length > 1 ? f[0] as TextBlock : null; bool com = t1 != null && t1.FontSize >= 15 && t1.FontSize < 17;   // com titulo, vira painel
        var c = Cartela(Pilha(com ? f.Skip(1).ToArray() : f)); c.Padding = new Thickness(16, 13, 16, 14); c.Margin = new Thickness(0, 0, 0, 12); c.Tag = "box"; if (!com) return c; c.Margin = new Thickness(0); return Painel(t1, null, c);
    }
    static readonly Dictionary<string, string> corAviso = new Dictionary<string, string> { { "er", "critico" }, { "al", "alerta" }, { "ok", "ok" }, { "in", "info" } };
    public static Border Aviso(string tipo, string titulo, string texto, params UIElement[] mais) {
        string c = corAviso[tipo]; var p = new StackPanel();
        p.Children.Add(T(titulo, 13.5, c, true));
        if (!string.IsNullOrEmpty(texto)) { var d = T(texto, 12.5, "tx"); d.Margin = new Thickness(0, 3, 0, 0); p.Children.Add(d); }
        foreach (var x in mais) if (x != null) p.Children.Add(x);
        var ic = (FrameworkElement)Icone(tipo == "ok" ? "protecao" : tipo == "in" ? "info" : "aviso", Tema.P(c), 18); ic.Margin = new Thickness(0, 1, 11, 0); ic.VerticalAlignment = VerticalAlignment.Top;
        var d2 = new DockPanel(); d2.Children.Add(ic); d2.Children.Add(p);
        return new Border { Background = Tema.P(c + "s"), BorderBrush = Tema.Suave(c, 60), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(13, 10, 14, 11), Margin = new Thickness(0, 0, 0, 12), Child = d2 };
    }
    public static UIElement Aviso(Msg m) { return m == null ? null : Aviso(m.Tipo, m.Titulo, m.Texto); }
    public static UIElement Vazio(string t) { var x = T(t, 13, "mut"); x.TextAlignment = TextAlignment.Center; return new Border { Tag = "box", Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(20, 24, 20, 24), Margin = new Thickness(0, 0, 0, 12), Child = x }; }
    public static Border Cartao(string rot, string val, string c = "tx", string sub = null, double tam = 24, string icone = null, string corIcone = "info") {
        var p = new StackPanel(); UIElement r = T(rot, 12.5, "mut", false, true);
        if (icone != null) { var q = Quadro(icone, corIcone, 26, 8); q.Margin = new Thickness(0, 0, 9, 0); var l = new DockPanel(); l.Children.Add(q); l.Children.Add(r); r = l; }
        p.Children.Add(r);
        var v = T(val, tam, string.IsNullOrEmpty(c) ? "tx" : c, true); v.Margin = new Thickness(0, 4, 0, 0); p.Children.Add(v);
        if (!string.IsNullOrEmpty(sub)) p.Children.Add(Det(sub));
        return new Border { BorderBrush = Tema.P("bd"), Padding = new Thickness(16, 0, 10, 0), Child = p };
    }
    public static Border Quadro(string icone, string c, double tam, double raio) { var i = (FrameworkElement)Icone(icone, Tema.P(c), tam * 0.6); i.HorizontalAlignment = HorizontalAlignment.Center; i.VerticalAlignment = VerticalAlignment.Center; return new Border { Width = tam, Height = tam, CornerRadius = new CornerRadius(raio), Background = Tema.P(c + "s"), Child = i }; }
    // Faixa de numeros com um risco entre eles; em janela estreita, quebra em mais linhas
    public static Border Cartoes(params UIElement[] f) {
        var l = f.Where(x => x != null).Cast<Border>().ToList(); int n = Math.Max(1, l.Count); var g = new UniformGrid { Rows = 0, Columns = n, Margin = new Thickness(0, 7, 0, 7) };
        Action<int> risca = c => { for (int i = 0; i < l.Count; i++) l[i].BorderThickness = new Thickness(i % c == 0 ? 0 : 1, 0, 0, 0); };
        foreach (var x in l) { x.Margin = new Thickness(0, 7, 0, 7); g.Children.Add(x); } risca(n);
        g.SizeChanged += delegate { int c = Math.Max(1, Math.Min(n, (int)(g.ActualWidth / 165))); if (c > 1 && c < n && n % c == 1) c = Math.Max(1, (n + 1) / 2); if (g.Columns != c) { g.Columns = c; risca(c); } };
        var b = Cartela(g); b.Tag = "cartoes"; b.Margin = new Thickness(0, 0, 0, 10); return b;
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
        var f = new Border { Background = Tema.P("trk"), CornerRadius = new CornerRadius(alt / 2) }; Grid.SetColumnSpan(f, 2);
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
                for (int i = 0; i < hs.Length; i++) { var h = T(hs[i], 12, "mut", false, false); h.Margin = new Thickness(i == 0 ? 14 : 8, 8, 8, 8); Grid.SetColumn(h, i); g.Children.Add(h); }
        int feitas = 0; const int lote = 200; Button mais = null; Action por = null;
        por = delegate {
            if (mais != null) { g.Children.Remove(mais); g.RowDefinitions.RemoveAt(g.RowDefinitions.Count - 1); mais = null; }
            int fim = Math.Min(linhas.Count, feitas + lote);
            for (; feitas < fim; feitas++) {
                int r = feitas + 1, n = feitas; g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var f = new Border { BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(0, 1, 0, 0), Background = Brushes.Transparent }; Grid.SetRow(f, r); Grid.SetColumnSpan(f, cs.Length); g.Children.Add(f);
                if (clique != null) { f.Cursor = Cursors.Hand; f.MouseEnter += delegate { f.Background = Tema.P("hv"); }; f.MouseLeave += delegate { f.Background = Brushes.Transparent; }; f.MouseLeftButtonUp += delegate { clique(n); }; }
                var l = linhas[feitas];
                if (l.Length == 1) { var u = (FrameworkElement)l[0]; u.Margin = new Thickness(14, 10, 14, 12); Grid.SetRow(u, r); Grid.SetColumnSpan(u, cs.Length); f.Background = Tema.P("pan"); g.Children.Add(u); continue; }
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
        return new Border { Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Tag = "tabela", Child = g, Margin = new Thickness(0, 0, 0, 12) };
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
        { "regras", "M4 6 h9 M17 6 h3 M4 12 h3 M11 12 h9 M4 18 h9 M17 18 h3 M15 4 v4 M9 10 v4 M15 16 v4" }, { "logs", "M6 3 h9 l4 4 v14 H6 z M9 7 h3 M9 11 h7 M9 15 h7" },
        { "aviso", "M12 3 L2 20 h20 z M12 10 v4 M12 17 v.5" }, { "info", "M12 3 a9 9 0 1 0 0 18 9 9 0 0 0 0 -18 z M12 11 v5 M12 7.5 v.5" },
        { "lua", "M20 14 A8.5 8.5 0 1 1 10 4 a7 7 0 0 0 10 10 z" }, { "sol", "M12 8 a4 4 0 1 0 0 8 4 4 0 0 0 0 -8 z M12 2 v2 M12 20 v2 M2 12 h2 M20 12 h2 M5 5 l1.5 1.5 M17.5 17.5 L19 19 M5 19 l1.5 -1.5 M17.5 6.5 L19 5" },
        { "sino", "M6 16 V11 a6 6 0 0 1 12 0 v5 l2 2 H4 z M10 21 h4" }, { "esq", "M15 6 l-6 6 6 6" }, { "dir", "M9 6 l6 6 -6 6" }, { "atual", "M20 11 A8 8 0 1 0 18 17 M20 5 v6 h-6" },
        { "recomendacoes", "M9 18 h6 M10 21 h4 M12 3 a6.5 6.5 0 0 0 -4 11.6 c.7 .6 1 1.4 1 2.4 h6 c0 -1 .3 -1.8 1 -2.4 A6.5 6.5 0 0 0 12 3 z" }, { "implantacao", "M9 3 h6 v5 H9 z M3 16 h6 v5 H3 z M15 16 h6 v5 h-6 z M12 8 v4 M6 16 v-4 h12 v4" },
        { "certo", "M5 12 l5 5 9 -10" }, { "relogio", "M12 3 a9 9 0 1 0 0 18 9 9 0 0 0 0 -18 z M12 7 v5 l3 2" },
        { "maquina", "M4 4 h16 v7 H4 z M4 13 h16 v7 H4 z M8 7.5 h.1 M8 16.5 h.1" }, { "alvo", "M12 3 a9 9 0 1 0 0 18 9 9 0 0 0 0 -18 z M12 8 a4 4 0 1 0 0 8 4 4 0 0 0 0 -8 z" }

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
    int falhas; bool lento, offline, estadoDoDisco, ocupadoEstado, ocupadoStatus;
    StackPanel C, menu, secao; Panel destino; WrapPanel acoes; DockPanel cabSecao; ScrollViewer rol; TextBlock titulo, trilha, subt, pill, nomeMaq, nomeCli; Border cartMaq; FrameworkElement icMaq; ColumnDefinition colMenu; StackPanel marcaTx; Border marcaLogo; Button bMenu; double altItem = 32; Ellipse ponto; Border faixa; Button bRapida, bCompleta;
    readonly Dictionary<string, Control> campos = new Dictionary<string, Control>();
    Action aoVivo;
    DispatcherTimer relogio; DateTime ultStatus = DateTime.MinValue;

    static readonly string[][] Grupos = {
        new[] { "Monitoramento", "achados", "eventos", "rede", "portas" }, new[] { "Inventário", "softwares", "updates", "inventario" },
        new[] { "Proteção", "correcoes", "protecao", "implantacao", "regras", "recomendacoes", "bloqueio", "limpeza", "alertas" }, new[] { "Sistema", "logs", "sistema" } };
    static readonly Dictionary<string, string> NomeAba = new Dictionary<string, string> { { "achados", "Visão geral" }, { "rede", "Análise da rede" }, { "eventos", "Eventos" }, { "portas", "Portas" }, { "softwares", "Softwares" }, { "updates", "Atualizações" }, { "inventario", "Inventário" }, { "correcoes", "Correções" }, { "protecao", "Proteção" }, { "implantacao", "Implantação em rede" }, { "recomendacoes", "Recomendações" }, { "bloqueio", "Bloqueio" }, { "limpeza", "Limpeza" }, { "alertas", "Alertas" }, { "sistema", "Sistema" }, { "regras", "Regras" }, { "logs", "Logs" } };

    static void Log(string t) { try { File.AppendAllText(arqLog, DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss ") + t + "\r\n", Encoding.UTF8); } catch { } }

    // Botao redondo da barra do topo
    static Button Topo(string icone, string nome, Action a) {
        var p = new StackPanel { Orientation = Orientation.Horizontal }; p.Children.Add(Ui.Icone(icone, Tema.P("tx"), 15)); var b = new Button { Style = Ui.EstTopo, Content = p, Height = 32, MinWidth = 32, Margin = new Thickness(8, 0, 0, 0), ToolTip = nome, FontSize = 13 };
        System.Windows.Automation.AutomationProperties.SetName(b, nome); b.Click += delegate { a(); }; return b;
    }
    bool estreito;
    void ArrumarMenu() {
        colMenu.Width = new GridLength(estreito ? 64 : 228); marcaTx.Visibility = marcaLogo.Visibility = nomeCli.Visibility = nomeMaq.Visibility = estreito ? Visibility.Collapsed : Visibility.Visible;
        icMaq.Margin = new Thickness(0, 0, estreito ? 0 : 10, 0); cartMaq.Padding = new Thickness(estreito ? 9 : 11, 6, estreito ? 8 : 10, 7);
        bMenu.Content = Ui.Icone(estreito ? "dir" : "esq", Brushes.White, 14); bMenu.ToolTip = estreito ? "Abrir o menu" : "Recolher o menu"; System.Windows.Automation.AutomationProperties.SetName(bMenu, (string)bMenu.ToolTip); MontarMenu();
    }

    // Entrada: chamada pelo MaisDetect.Janela.ps1. So uma janela por usuario.
    public static void Abrir(string url, string pasta, string script, string aba, string log, bool escuro) {
        arqLog = log;
        bool nova = true;
        try { aviso = new EventWaitHandle(false, EventResetMode.AutoReset, "Local\\MaisDetectJanela", out nova); } catch { nova = true; aviso = null; }
        if (!nova) { aviso.Set(); return; }
        try { SetCurrentProcessExplicitAppUserModelID("MaisDados.MaisDetect"); } catch { }   // na barra de tarefas aparece como Mais Detect, e nao como PowerShell
        ServicePointManager.DefaultConnectionLimit = 8; ServicePointManager.Expect100Continue = false;
        RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;   // nao depende de placa de video nem do driver dela
        string pref = Tema.Preferido; Tema.Carregar(escuro || (pref == "" ? Tema.WindowsEscuro() : pref == "escuro")); Ui.Estilos();
        var app = Application.Current ?? new Application();
        app.ShutdownMode = ShutdownMode.OnMainWindowClose;
        app.DispatcherUnhandledException += delegate(object s, DispatcherUnhandledExceptionEventArgs e) { Log("Erro: " + e.Exception); e.Handled = true; };
        var p = new Painel(url, pasta, script); if (!string.IsNullOrEmpty(aba) && NomeAba.ContainsKey(aba)) p.aba = aba;
        app.MainWindow = p;
        app.Run(p);
    }

    Painel(string u, string pst, string scr) {
        url = u.EndsWith("/") ? u : u + "/"; pasta = pst; script = scr;
        Ui.VestirCampos(this); Title = "Mais Detect"; Width = Math.Min(1500, SystemParameters.WorkArea.Width); Height = Math.Min(900, SystemParameters.WorkArea.Height); MinWidth = 820; MinHeight = 480;
        WindowStartupLocation = WindowStartupLocation.CenterScreen; Background = Tema.P("bg"); FontFamily = new FontFamily("Segoe UI"); FontSize = 13; UseLayoutRounding = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
        Language = XmlLanguage.GetLanguage("pt-BR");
        ImageSource logo = null;
        try { var b = new BitmapImage(); b.BeginInit(); b.CacheOption = BitmapCacheOption.OnLoad; b.UriSource = new Uri(System.IO.Path.Combine(pasta, "logo.jpg")); b.EndInit(); logo = b; Icon = b; } catch { }
        try { Icon = BitmapFrame.Create(new Uri(System.IO.Path.Combine(pasta, "maisdetect.ico")), BitmapCreateOptions.None, BitmapCacheOption.OnLoad); } catch { }
        estreito = Tema.MenuEstreito;
        var raiz = new Grid(); colMenu = new ColumnDefinition(); raiz.ColumnDefinitions.Add(colMenu); raiz.ColumnDefinitions.Add(new ColumnDefinition());
        var fundo = Tema.Moldura(); Grid.SetColumnSpan(fundo, 2); raiz.Children.Add(fundo);
        // Menu lateral
        var lado = new DockPanel { Margin = new Thickness(12, 12, 0, 12) };
        var marca = new DockPanel { Margin = new Thickness(4, 4, 14, 4), Height = 42 };
        bMenu = new Button { Style = Ui.EstNav, Width = 26, Height = 26, Padding = new Thickness(0), HorizontalContentAlignment = HorizontalAlignment.Center, Background = Tema.Branco(20), BorderBrush = Tema.Branco(46) }; bMenu.Click += delegate { estreito = !estreito; Tema.MenuEstreito = estreito; ArrumarMenu(); };
        DockPanel.SetDock(bMenu, Dock.Right); marca.Children.Add(bMenu);
        marcaLogo = new Border { Width = 36, Height = 36, CornerRadius = new CornerRadius(8), Margin = new Thickness(0, 0, 10, 0) }; if (logo != null) marcaLogo.Background = new ImageBrush(logo); marca.Children.Add(marcaLogo);
        marcaTx = Ui.Pilha(new TextBlock { Text = "Mais Detect", FontSize = 16, FontWeight = FontWeights.SemiBold, Foreground = Brushes.White }, Ui.T("Mais Dados", 12, "ladotx")); marcaTx.VerticalAlignment = VerticalAlignment.Center; marca.Children.Add(marcaTx);
        DockPanel.SetDock(marca, Dock.Top); lado.Children.Add(marca);
        nomeMaq = new TextBlock { FontWeight = FontWeights.SemiBold, Foreground = Brushes.White, TextTrimming = TextTrimming.CharacterEllipsis }; nomeCli = Ui.T("", 12, "ladotx", false, false); nomeCli.TextTrimming = TextTrimming.CharacterEllipsis;
        icMaq = (FrameworkElement)Ui.Icone("maquina", Brushes.White, 19); var dm = new DockPanel(); dm.Children.Add(icMaq); dm.Children.Add(Ui.Pilha(nomeMaq, nomeCli));
        cartMaq = new Border { Background = Tema.Branco(23), BorderBrush = Tema.Branco(43), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(14), Padding = new Thickness(11, 6, 10, 7), Margin = new Thickness(0, 6, 14, 0), Child = dm, Visibility = Visibility.Hidden }; DockPanel.SetDock(cartMaq, Dock.Bottom); lado.Children.Add(cartMaq);
        menu = new StackPanel(); var rm = Ui.Rolagem(menu); rm.VerticalScrollBarVisibility = ScrollBarVisibility.Hidden; lado.Children.Add(rm);
        // Os itens do menu encolhem um pouco em tela baixa, para caber todos sem rolar
        rm.SizeChanged += delegate { double a = Math.Max(25, Math.Min(32, Math.Floor((rm.ActualHeight - 2 - Grupos.Length * 26) / NomeAba.Count))); if (a != altItem) { altItem = a; MontarMenu(); } };
        raiz.Children.Add(lado);
        // Folha arredondada com a barra do topo e o conteudo
        var dir = new DockPanel { LastChildFill = true }; var folha = new Border { Background = Tema.P("bg"), CornerRadius = new CornerRadius(20), Margin = new Thickness(0, 10, 10, 10), Child = dir }; Grid.SetColumn(folha, 1); raiz.Children.Add(folha);
        var topo = new DockPanel { Margin = new Thickness(0, 10, 0, 10) };
        acoes = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        bRapida = Ui.Btn("", delegate { Pedir(false); }, true); bRapida.Content = Ui.IcTx("atual", "Verificar agora", Brushes.White); System.Windows.Automation.AutomationProperties.SetName(bRapida, "Verificar agora"); bCompleta = Ui.Btn("Verificação completa", delegate { Pedir(true); });
        var bPdf = Ui.Btn("", delegate { ExportarPdf(); }); bPdf.Content = Ui.IcTx("updates", "Exportar PDF", Tema.P("tx")); System.Windows.Automation.AutomationProperties.SetName(bPdf, "Exportar PDF");
        foreach (var b in new[] { bPdf, bCompleta, bRapida }) { b.Margin = new Thickness(8, 2, 0, 2); acoes.Children.Add(b); }
        trilha = Ui.T("", 13, "mut", false, false); titulo = Ui.T("", 13, "tx", true, false); subt = Ui.T("", 12, "mut", false, false); subt.TextTrimming = TextTrimming.CharacterEllipsis;
        var tr = new StackPanel { Orientation = Orientation.Horizontal }; tr.Children.Add(trilha); tr.Children.Add(titulo); topo.Children.Add(tr);
        var bs = new StackPanel { Orientation = Orientation.Horizontal }; DockPanel.SetDock(bs, Dock.Right);
        var bNav = Topo("rede", "Abrir no navegador", delegate { AbrirLink(url); }); var txNav = new TextBlock { Text = "Abrir no navegador", Margin = new Thickness(7, 0, 3, 0) }; ((Panel)bNav.Content).Children.Add(txNav);
        foreach (var b in new[] { bNav, Topo(Tema.Escuro ? "sol" : "lua", Tema.Escuro ? "Usar tema claro" : "Usar tema escuro", TrocarTema), Topo("sino", "Ver eventos", delegate { Ir("eventos"); }) }) bs.Children.Add(b);
        topo.Children.Add(bs);
        ponto = new Ellipse { Width = 8, Height = 8, Fill = Tema.P("mut"), Margin = new Thickness(0, 1, 7, 0), VerticalAlignment = VerticalAlignment.Center }; pill = Ui.T("Conectando...", 13, "tx", false, false); pill.TextTrimming = TextTrimming.CharacterEllipsis;
        var lp = new DockPanel(); lp.Children.Add(ponto); lp.Children.Add(pill);
        topo.Children.Add(new Border { Background = Tema.P("card"), BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(16), Height = 32, Padding = new Thickness(12, 0, 12, 1), Margin = new Thickness(14, 0, 0, 0), HorizontalAlignment = HorizontalAlignment.Right, Child = lp });
        var bt = new Border { BorderBrush = Tema.P("bd"), BorderThickness = new Thickness(0, 0, 0, 1), Margin = new Thickness(22, 0, 22, 0), Child = topo }; DockPanel.SetDock(bt, Dock.Top); dir.Children.Add(bt);
        dir.SizeChanged += delegate { dir.Clip = new RectangleGeometry(new Rect(0, 0, dir.ActualWidth, dir.ActualHeight), 20, 20); txNav.Visibility = dir.ActualWidth < 900 ? Visibility.Collapsed : Visibility.Visible; trilha.Visibility = dir.ActualWidth < 700 ? Visibility.Collapsed : Visibility.Visible; };
        faixa = new Border { Margin = new Thickness(22, 12, 22, 0), Visibility = Visibility.Collapsed }; DockPanel.SetDock(faixa, Dock.Top); dir.Children.Add(faixa);
        C = new StackPanel { Margin = new Thickness(22, 16, 11, 8) }; destino = C; rol = Ui.Rolagem(C); dir.Children.Add(rol); rol.ScrollChanged += delegate { double m = rol.ComputedVerticalScrollBarVisibility == Visibility.Visible ? 11 : 22; if (C.Margin.Right != m) C.Margin = new Thickness(22, 16, m, 8); };
        var tv = MontarTrava(logo); Grid.SetColumnSpan(tv, 2); raiz.Children.Add(tv); atrasDaTrava = new UIElement[] { lado, folha }; Trancar(sessao == ""); PedirSenha(false);
        Content = raiz;
        ArrumarMenu(); Render();
        Loaded += delegate {
            var h = new WindowInteropHelper(this).Handle; int n = 0; var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(150) };
            // O PowerShell que abre a janela roda escondido, e o Windows pode repassar o "escondido" para ela
            t.Tick += delegate { n++; if (!IsWindowVisible(h) || IsIconic(h)) { ShowWindow(h, 9); ShowWindow(h, 5); WindowState = WindowState.Normal; } if (n == 1) { Activate(); SetForegroundWindow(h); } if (n >= 6) t.Stop(); };
            t.Start(); AvisarAberta(); Status(); if (Trancada) travaSenha.Focus();
            relogio = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            relogio.Tick += delegate { TextoStatus(); if ((DateTime.Now - ultStatus).TotalSeconds >= (WindowState == WindowState.Minimized ? 20 : 2)) Status(); };
            relogio.Start();
        };
        RegisteredWaitHandle espera = null; if (aviso != null) espera = ThreadPool.RegisterWaitForSingleObject(aviso, delegate { Dispatcher.BeginInvoke(new Action(Chamada)); }, null, -1, false);
        Closed += delegate { if (espera != null) espera.Unregister(null); if (relogio != null) relogio.Stop(); };
        PreviewKeyDown += delegate(object s, KeyEventArgs e) { if (e.Key == Key.F5) { Pedir(false); e.Handled = true; } };
    }
    // Abriram de novo: traz esta janela para a frente. Se o Mais Detect foi atualizado, reabre com a versao nova.
    void Chamada() {
        if (versaoAgora != versaoIni) { Reabrir(); return; }
        var h = new WindowInteropHelper(this).Handle; if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        ShowWindow(h, 5); Activate(); SetForegroundWindow(h); AvisarAberta();
    }
    // Monta a janela de novo com as outras cores, na mesma tela e no mesmo lugar
    void TrocarTema() {
        if (protOcup || bloqOcup || limpOcup || corrOcup || portOcup || alrOcup || contasOcup || regOcup || lgOcup || ignOcup || recOcup || impOcup || Testando) { Dialogo.Info(this, "Aguarde terminar", "Há uma tarefa em andamento. Troque o tema quando ela acabar."); return; }
        bool novo = !Tema.Escuro; Tema.Preferir(novo); Tema.Carregar(novo); Ui.Estilos();
        var n = new Painel(url, pasta, script) { aba = aba, E = E, st = st, versaoIni = versaoIni, versaoAgora = versaoAgora, WindowStartupLocation = WindowStartupLocation.Manual };
        if (WindowState == WindowState.Normal) { n.Left = Left; n.Top = Top; n.Width = ActualWidth; n.Height = ActualHeight; } else { n.Left = RestoreBounds.Left; n.Top = RestoreBounds.Top; n.WindowState = WindowState; }
        Application.Current.MainWindow = n; n.Render(); n.Show(); Close();
    }
    void Reabrir() {
        try {
            if (aviso != null) { aviso.Close(); aviso = null; }
            string eu = Process.GetCurrentProcess().MainModule.FileName; if (!System.IO.Path.GetFileName(eu).Equals("MaisDetect-Janela.exe", StringComparison.OrdinalIgnoreCase)) eu = "powershell.exe";
            Process.Start(new ProcessStartInfo(eu, "-NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + script + "\" -Url \"" + url + "\"") { UseShellExecute = false, CreateNoWindow = true });
            Close();
        } catch (Exception e) { Log("Reabrir: " + e.Message); }
    }
    // O painel conta as aberturas: e assim que o instalador sabe que a janela carregou
    async void AvisarAberta() { try { await Task.Run(() => Http("", null, null, 15000)); } catch { } }
    void AbrirLink(string u) { try { Process.Start(new ProcessStartInfo(u) { UseShellExecute = true }); } catch (Exception e) { Dialogo.Info(this, "Não consegui abrir o navegador", "Endereço: " + u + "\n\n" + e.Message); } }

    // ------------------------------------------------ Senha para abrir
    // A chave da sessao fica so na memoria desta janela: fechou, pede a senha de novo.
    static string sessao = "";
    Border trava; PasswordBox travaSenha; StackPanel travaCampo; CheckBox travaVer; TextBlock travaTexto, travaErro; Button travaOk, travaLigar; bool fechada; UIElement[] atrasDaTrava;
    UIElement MontarTrava(ImageSource logo) {
        var lg = new Border { Width = 56, Height = 56, CornerRadius = new CornerRadius(12), Margin = new Thickness(0, 0, 0, 12), HorizontalAlignment = HorizontalAlignment.Center }; if (logo != null) lg.Background = new ImageBrush(logo);
        var t = Ui.T("Mais Detect", 20, "tx", true); t.HorizontalAlignment = HorizontalAlignment.Center;
        travaTexto = Ui.T("Digite a senha para abrir.", 13, "mut"); travaTexto.TextAlignment = TextAlignment.Center; travaTexto.HorizontalAlignment = HorizontalAlignment.Center; travaTexto.Margin = new Thickness(0, 4, 0, 16);
        travaSenha = new PasswordBox { Padding = new Thickness(9, 7, 9, 7), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut"), FontSize = 14 };
        System.Windows.Automation.AutomationProperties.SetName(travaSenha, "Senha para abrir");
        travaErro = Ui.T("", 12, "critico"); travaErro.TextAlignment = TextAlignment.Center; travaErro.MinHeight = 18; travaErro.Margin = new Thickness(0, 8, 0, 8);
        travaOk = Ui.Btn("Entrar", Entrar, true); travaOk.HorizontalAlignment = HorizontalAlignment.Stretch; travaOk.Height = 36;
        travaLigar = Ui.Btn("Religar agora", Religar); travaLigar.HorizontalAlignment = HorizontalAlignment.Stretch; travaLigar.Height = 36; travaLigar.Margin = new Thickness(0, 8, 0, 0); travaLigar.Visibility = Visibility.Collapsed;
        Closed += delegate { fechada = true; };
        travaCampo = SenhaVisivel.Campo(travaSenha, out travaVer);
        travaCampo.KeyDown += delegate(object s, KeyEventArgs e) { if (e.Key == Key.Enter) { e.Handled = true; Entrar(); } };
        trava = new Border { Child = new Border { Width = 340, Background = Tema.P("card"), CornerRadius = new CornerRadius(20), Padding = new Thickness(30, 28, 30, 24), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Child = Ui.Pilha(lg, t, travaTexto, travaCampo, travaErro, travaOk, travaLigar) } };
        return trava;
    }
    bool temImplanta;
    bool Trancada { get { return trava.Visibility == Visibility.Visible; } }
    void Trancar(bool sim) {
        trava.Visibility = sim ? Visibility.Visible : Visibility.Collapsed; foreach (var x in atrasDaTrava) x.Visibility = sim ? Visibility.Hidden : Visibility.Visible;
        if (sim) { sessao = ""; travaVer.IsChecked = false; travaSenha.Clear(); travaSenha.Focus(); }
    }
    // O campo so aparece quando o Mais Detect responde que pede senha: ha maquinas em que essa opcao esta desligada
    void PedirSenha(bool sim) {
        if (sim == (travaCampo.Visibility == Visibility.Visible)) return; travaCampo.Visibility = travaOk.Visibility = sim ? Visibility.Visible : Visibility.Collapsed; if (sim) { travaTexto.Text = "Digite a senha para abrir."; travaSenha.Focus(); } else travaTexto.Text = "Conectando...";
    }
    async void Entrar() {
        string s = travaSenha.Password; if (s == "" || !travaOk.IsEnabled) return;
        travaOk.IsEnabled = travaCampo.IsEnabled = false; travaErro.Foreground = Tema.P("mut"); travaErro.Text = "Conferindo..."; J r = null; var t0 = DateTime.Now; bool avisou = false;
        // Motor encerrado ou travado: o vigia religa. A janela espera com a senha digitada e entra sozinha.
        while (r == null && (DateTime.Now - t0).TotalMinutes < 6 && !fechada) {
            try { r = await Task.Run(() => J.Ler(Http("api/entrar", "{}", s, 30000))); }
            catch (PainelEstranho e) { r = new J(new Obj().P("Ok", false).P("Rede", true).P("Mensagem", "A senha não foi enviada: " + e.Message)); }
            catch (Exception e) {
                if (!avisou) { avisou = true; Log("Entrar: " + e.Message); } var we = e as WebException;
                travaErro.Text = we != null && we.Status == WebExceptionStatus.Timeout ? "A máquina está lenta e o Mais Detect ainda não respondeu. A senha não foi recusada: a tela continua tentando." : "O Mais Detect parou e está sendo religado. A senha não foi recusada e não precisa digitar de novo: ele abre sozinho assim que voltar.";
            }
            if (r == null) { travaLigar.Visibility = Visibility.Visible; await Task.Delay(3000); continue; }
            // Cinco erradas seguidas: espera e tenta sozinho com a senha que ja foi digitada
            int esp; if (!r["Ok"].B && int.TryParse(r["Espera"].S, out esp) && esp > 0) {
                for (int n = Math.Min(esp, 90); n > 0 && !fechada; n--) { travaErro.Text = r["Mensagem"].S + " Tento de novo sozinho em " + n + " s."; await Task.Delay(1000); }
                travaErro.Text = "Conferindo..."; r = null;
            }
        }
        if (fechada) return;
        travaOk.IsEnabled = travaCampo.IsEnabled = true; travaErro.Foreground = Tema.P("critico"); if (r != null) travaLigar.Visibility = Visibility.Collapsed;
        travaErro.Text = r == null ? "O Mais Detect não respondeu, então a senha não foi conferida. Reinicie o Windows ou rode o Instalar-MaisDetect de novo." : r["Mensagem"].Ou("O Mais Detect não conseguiu conferir a senha. Tente de novo.");
        if (r != null && r["Ok"].B) { Trancar(false); Status(); } else if (r == null || r["Rede"].B) travaSenha.Focus(); else { travaSenha.SelectAll(); travaSenha.Focus(); }
    }

    // Religa o motor na hora, com a permissao de administrador do Windows. Nao pede a senha: so liga a protecao, nunca desliga.
    void Religar() {
        try {
            string pf = Environment.GetEnvironmentVariable("ProgramW6432") ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string cmd = "foreach ($m in '" + pf + "\\MaisDetect\\protect\\MaisDetect.Protect.psd1', '" + pd + "\\MaisDetect\\modulo\\MaisDetect.Protect\\MaisDetect.Protect.psd1') { try { Import-Module $m -ErrorAction Stop; Restart-MDPanel; break } catch { } }";
            Process.Start(new ProcessStartInfo("powershell.exe", "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"" + cmd + "\"") { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden });
            travaLigar.IsEnabled = false; travaTexto.Text = "Religando. Leva até 1 minuto.";
        } catch (Exception e) { Log("Religar: " + e.Message); travaTexto.Text = "O Windows não deu permissão de administrador."; }
    }

    // ------------------------------------------------ Conversa com o Mais Detect
    // Vai direto em 127.0.0.1: assim funciona mesmo com DNS ou arquivo hosts estragado. Se nao conectar, tenta pelo nome.
    volatile bool peloNome;
    // Tudo que leva senha ou muda alguma coisa so vai depois que o painel prova ter a chave que so administrador le.
    // Com o Mais Detect parado, outro programa pode escutar na porta e mostrar um pedido de senha igual.
    public static string ChaveProva = "";
    void ConferirPainel() {
        if (string.IsNullOrEmpty(ChaveProva)) RelerChave();
        if (string.IsNullOrEmpty(ChaveProva) || Provou()) return;
        // Reinstalar troca a chave com a janela aberta: le de novo a pasta instalada, onde so administrador grava
        RelerChave(); if (Provou()) return;
        Log("O programa que responde na porta do painel nao provou ser o Mais Detect.");
        throw new PainelEstranho("o programa que responde nesta porta não provou ser o Mais Detect. Feche esta janela e abra de novo. Se continuar, avise a equipe de segurança.");
    }
    void RelerChave() {
        try {
            string arq = System.IO.Path.Combine(Environment.GetEnvironmentVariable("ProgramW6432") ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "MaisDetect\\painel.json");
            if (!File.Exists(arq)) return;   // quem ja teve chave continua exigindo a prova
            var c = J.Ler(File.ReadAllText(arq)); if (c["Porta"].S == new Uri(url).Port.ToString(CultureInfo.InvariantCulture)) ChaveProva = c["Chave"].S;
        } catch (Exception e) { Log("Chave do painel: " + e.Message); }
    }
    bool Provou() {
        var b = new byte[32]; using (var g = new System.Security.Cryptography.RNGCryptoServiceProvider()) g.GetBytes(b);
        string n = BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
        string ass = J.Ler(HttpDireto("api/prova?n=" + n, null, null, 30000))["Prova"].S;
        return ProvaCerta(ChaveProva, n, ass);
    }
    public static bool ProvaCerta(string chave, string n, string ass) {
        try {
            using (var r = new System.Security.Cryptography.RSACryptoServiceProvider()) {
                r.PersistKeyInCsp = false; r.FromXmlString(chave);
                return r.VerifyData(Encoding.ASCII.GetBytes("MaisDetect-painel|" + n), "SHA256", Convert.FromBase64String(ass));
            }
        } catch (Exception) { return false; }
    }
    string Http(string rota, string corpo, string senha, int espera) {
        if (corpo != null || senha != null) ConferirPainel();
        return HttpDireto(rota, corpo, senha, espera);
    }
    string HttpDireto(string rota, string corpo, string senha, int espera) {
        bool nome = peloNome;
        try { return Pedido(rota, corpo, senha, espera, nome); }
        catch (WebException e) {
            if (e.Status != WebExceptionStatus.ConnectFailure && e.Status != WebExceptionStatus.NameResolutionFailure) throw;
            peloNome = !nome; return Pedido(rota, corpo, senha, espera, !nome);
        }
    }
    string Pedido(string rota, string corpo, string senha, int espera, bool nome) {
        var u = new Uri(url + rota); var r = (HttpWebRequest)WebRequest.Create(nome ? u : new Uri(u.AbsoluteUri.Replace("//localhost", "//127.0.0.1")));
        if (!nome) r.Host = u.Authority; r.Proxy = null; r.Timeout = espera; r.ReadWriteTimeout = espera; r.UserAgent = "MaisDetect-Janela"; r.KeepAlive = false; if (sessao != "") r.Headers["X-MaisDetect-Sessao"] = sessao;
        if (corpo != null) {
            r.Method = "POST"; r.ContentType = "application/json"; r.Headers["X-MaisDetect"] = "1"; if (senha != null) r.Headers["X-MaisDetect-Senha"] = Uri.EscapeDataString(senha);
            var b = Encoding.UTF8.GetBytes(corpo); r.ContentLength = b.Length; using (var s = r.GetRequestStream()) s.Write(b, 0, b.Length);
        }
        using (var p = (HttpWebResponse)r.GetResponse()) using (var l = new StreamReader(p.GetResponseStream(), Encoding.UTF8)) {
            var v = p.Headers["X-MaisDetect-Versao"]; if (!string.IsNullOrEmpty(v)) versaoAgora = v;
            var k = p.Headers["X-MaisDetect-Sessao"]; if (!string.IsNullOrEmpty(k)) sessao = k;
            return l.ReadToEnd();
        }
    }
    static string ErroRede(Exception e) { return "Sem resposta do Mais Detect: " + e.Message; }
    async Task<J> Get(string rota, int espera = 270000) { return await Task.Run(() => J.Ler(Http(rota, null, null, espera))); }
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
        string antes = sessao;
        try {
            var stN = await Get("api/status", st == null ? 10000 : 30000); falhas = 0;
            // Pergunta feita antes de a senha ser aceita: a resposta "trancado" ja nao vale e jogaria a pessoa de volta ao pedido de senha
            if (stN["Trancado"].B && sessao != antes) { ocupadoStatus = false; ultStatus = DateTime.MinValue; return; }
            st = stN;
            if (st["Trancado"].B) {
                if (versaoIni == "") versaoIni = versaoAgora;
                bool caiu = !Trancada && antes != ""; if (!Trancada) Trancar(true); PedirSenha(true); if (caiu) { travaErro.Foreground = Tema.P("mut"); travaErro.Text = "O Mais Detect reiniciou ou a tela ficou muito tempo parada. Digite a senha de novo."; }
                offline = false; if (travaOk.IsEnabled) { travaTexto.Text = "Digite a senha para abrir."; travaLigar.Visibility = Visibility.Collapsed; travaLigar.IsEnabled = true; } ocupadoStatus = false; ultStatus = DateTime.Now; return;
            }
            if (Trancada) Trancar(false);
            if (Controlador != temImplanta) { temImplanta = Controlador; MontarMenu(); }
            if (versaoIni == "") versaoIni = versaoAgora;
            J ss = st["Soc"]; string ms = ss["Url"].S + ss["Aguardando"].S + ss["UltimoOk"].S + ss["Erro"].S; if (ms != marcaSoc) { marcaSoc = ms; if (aba == "sistema" && E != null && !socOcup) RenderAuto(); }
            bool voltou = offline; offline = false; estadoDoDisco = false;
            if (voltou) Faixa();
            if (E == null || voltou || st["UltimaVerificacao"].S != ultVista || (E["Relatorio"].Nulo)) { if (await CarregarEstado()) ultVista = st["UltimaVerificacao"].S; if (corr != null && (aba == "correcoes" || aba == "portas")) CarregarCorr(); }
            if (versaoAgora != versaoIni) Faixa();
            TarefasDaAba();
            if (aoVivo != null) aoVivo();
        } catch (Exception e) {
            falhas++;
            var we = e as WebException; lento = we != null && we.Status == WebExceptionStatus.Timeout;
            if (falhas >= 2 && Trancada) { if (travaLigar.IsEnabled) travaTexto.Text = "O Mais Detect parou nesta máquina e está sendo religado. Costuma levar até 1 minuto."; travaLigar.Visibility = Visibility.Visible; }
            else if (falhas >= 2 && !offline) { offline = true; Log("Sem resposta: " + e.Message); EstadoDoDisco(); Faixa(); RenderAuto(); }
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
        if (offline && lento) faixa.Child = Ui.Aviso("al", "O Mais Detect está rodando, mas demora para responder", "A janela tenta de novo sozinha. Se passar de 5 minutos, reinicie o Windows ou rode o Instalar-MaisDetect de novo.");
        else if (offline) faixa.Child = Ui.Aviso("er", "O Mais Detect está parado ou não responde nesta máquina", (E != null ? "Abaixo está o último resultado recebido" + (estadoDoDisco ? ", lido do disco" : "") + ". " : "") + "A janela tenta de novo sozinha a cada 2 segundos. Ele é religado sozinho e costuma voltar em 1 minuto; se passar de 5 minutos, reinicie o Windows ou rode o Instalar-MaisDetect de novo.");
        else if (versaoAgora != versaoIni) faixa.Child = Ui.Aviso("in", "O Mais Detect foi atualizado para a versão " + versaoAgora, "Reabra a janela para usar a versão nova.", Ui.Linha(Ui.Btn("Reabrir agora", Reabrir, true)));
        else faixa.Child = null;
        faixa.Visibility = faixa.Child == null ? Visibility.Collapsed : Visibility.Visible;
    }
    // Pedido em andamento no Mais Detect, em palavras (o caminho vem do painel; as conferencias ja vem com nome)
    static string NomeTarefa(string t) {
        if (!t.StartsWith("/api/")) return t; string r = t.Substring(5).Split('/')[0];
        switch (r) { case "correcoes": case "corrigir": case "desfazer": return "correções"; case "fecharportas": return "portas"; case "protecao": return "proteção"; case "bloqueio": return "bloqueio"; case "rede": return "análise da rede"; case "limpeza": return "limpeza"; case "alertas": return "alertas"; case "contas": return "contas locais"; case "ignorar": return "falso positivo"; default: return r; }
    }
    void TextoStatus() {
        bool run = st != null && st["Status"].S == "Verificando"; string t;
        if (offline) t = lento ? "Mais Detect ocupado, sem resposta" : "Mais Detect parado ou inacessível"; else if (st == null) t = "Conectando...";
        else if (run) t = (st["Completa"].B ? "Verificação completa" : "Verificando") + (st["Etapa"].B ? ": " + st["Etapa"].S : "") + "...";
        else { t = "Monitorando"; var p = st["Proxima"].D; if (p != null) { int s = Math.Max(0, (int)(p.Value - DateTime.Now).TotalSeconds); t += " · próxima em " + s / 60 + ":" + (s % 60).ToString("00"); } }
        if (st != null && !offline && st["Ocupado"].S != "") t += " · ocupado: " + NomeTarefa(st["Ocupado"].S) + " (" + st["OcupadoSegundos"].I + " s)";
        if (st != null && st["Erro"].B && !offline) t += " · " + st["Erro"].S;
        pill.Text = t; pill.ToolTip = t; ponto.Fill = Tema.P(offline ? "critico" : run ? "alerta" : st == null ? "mut" : "ok"); bRapida.IsEnabled = bCompleta.IsEnabled = !run && !offline && st != null;
    }
    async void Pedir(bool completa) { if (!bRapida.IsEnabled || Trancada) return; bRapida.IsEnabled = bCompleta.IsEnabled = false; await Post("api/verificar" + (completa ? "?completo=1" : ""), null); Status(); }

    // ------------------------------------------------ Menu e desenho
    FrameworkElement Nav(string t, string chave, int n) {
        bool on = chave == aba; var d = new DockPanel(); var i = (FrameworkElement)Ui.Icone(chave, Tema.P(on ? "ladon" : "ladotx"), 17); i.Margin = new Thickness(0, 0, estreito ? 0 : 11, 0); d.Children.Add(i);
        if (!estreito) {
            d.Children.Add(new TextBlock { Text = t, FontWeight = on ? FontWeights.SemiBold : FontWeights.Normal, VerticalAlignment = VerticalAlignment.Center });
            if (n > 0) d.Children.Add(new Border { Background = on ? Tema.P("sel") : Tema.Branco(43), CornerRadius = new CornerRadius(9), Padding = new Thickness(7, 0, 7, 1), Margin = new Thickness(9, 0, 0, 0), HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Child = new TextBlock { Text = n.ToString(), FontSize = 11, FontWeight = FontWeights.SemiBold } });
        }
        var bt = new Button { Content = d, Style = on ? Ui.EstNavOn : Ui.EstNav, HorizontalContentAlignment = HorizontalAlignment.Stretch, Height = altItem, ToolTip = estreito ? t + (n > 0 ? " (" + n + ")" : "") : null };
        if (estreito) { bt.Padding = new Thickness(0); bt.HorizontalContentAlignment = HorizontalAlignment.Center; }
        System.Windows.Automation.AutomationProperties.SetName(bt, t); bt.Click += delegate { Ir(chave); };
        if (!on) { bt.Margin = new Thickness(0, 0, 14, 0); return bt; }
        // Curvas que ligam o item escolhido a folha
        var g = new Grid(); g.Children.Add(bt); g.Children.Add(Curva("M16,0 V16 H0 A16,16 0 0 0 16,0 Z", new Thickness(0, -16, 0, 0), VerticalAlignment.Top)); g.Children.Add(Curva("M16,16 V0 H0 A16,16 0 0 1 16,16 Z", new Thickness(0, 0, 0, -16), VerticalAlignment.Bottom)); return g;
    }
    static System.Windows.Shapes.Path Curva(string d, Thickness m, VerticalAlignment v) { return new System.Windows.Shapes.Path { Data = Geometry.Parse(d), Fill = Tema.P("bg"), Width = 16, Height = 16, Margin = m, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = v, IsHitTestVisible = false }; }
    List<J> Eventos { get { return E == null ? new List<J>() : E["Eventos"].L; } }
    List<J> Eventos24() { var lim = DateTime.Now.AddDays(-1); return Eventos.Where(e => (e["Status"].S == "Critico" || e["Status"].S == "Alerta") && e["Data"].D != null && e["Data"].D.Value > lim).ToList(); }
    void MontarMenu() {
        menu.Children.Clear(); int cr = 0, al = 0, ev = 0;
        if (E != null) { var r = E["Relatorio"]["Resumo"]; cr = r["Critico"].I; al = r["Alerta"].I; ev = Eventos24().Count; }
        foreach (var g in Grupos) {
            var h = Ui.T(estreito ? "" : g[0].ToUpper(Ui.Br), 11, "ladomut", false, false); h.Height = 16; h.Margin = new Thickness(12, 7, 0, 3); menu.Children.Add(h);
            foreach (var k in g.Skip(1)) if (k != "implantacao" || Controlador) menu.Children.Add(Nav(NomeAba[k], k, k == "achados" ? cr + al : k == "eventos" ? ev : k == "recomendacoes" ? RecNovas : 0));
        }
    }
    void Ir(string a) { aba = a; Render(); rol.ScrollToTop(); TarefasDaAba(); }
    // Cada H3 abre um painel, e o que vem depois entra nele. Botoes de filtro vao para o cabecalho do painel.
    void Add(UIElement e) {
        if (e == null) return; var f = (FrameworkElement)e; string tg = f.Tag as string;
        if (tg == "h3") { secao = new StackPanel(); var p = Ui.Painel((TextBlock)e, null, secao); cabSecao = (DockPanel)((DockPanel)p.Child).Children[0]; destino.Children.Add(p); return; }
        if (tg == "painel") Fora();
        if (secao == null) { destino.Children.Add(tg == "box" || tg == "tabela" || tg == "cartoes" ? Ui.Casca(e) : e); if (e is WrapPanel) f.Margin = new Thickness(0, 0, 0, 13); return; }
        if (tg == "chips" && cabSecao.Children.Count == 1) { f.Margin = new Thickness(0, 5, 0, 5); f.HorizontalAlignment = HorizontalAlignment.Right; f.VerticalAlignment = VerticalAlignment.Center; cabSecao.Children.Add(e); return; }
        if (tg == "box" || tg == "tabela" || tg == "cartoes") f.Margin = new Thickness(0, secao.Children.Count == 0 ? 0 : 3, 0, 3); else if (e is Border) f.Margin = new Thickness(0, 0, 0, 6); else f.Margin = new Thickness(11, Math.Max(2, f.Margin.Top), 11, Math.Max(6, f.Margin.Bottom));
        secao.Children.Add(e);
    }
    void Fora() { secao = null; cabSecao = null; }   // o proximo item fica fora do ultimo painel
    // Atualizacao sozinha: nao mexe na tela enquanto a pessoa digita uma senha ou escolhe numa lista
    void RenderAuto() {
        if (campos.Values.Any(c => (c is PasswordBox && c.IsKeyboardFocused) || (c is ComboBox && ((ComboBox)c).IsDropDownOpen))) return;
        Render();
    }
    void Render() {
        string foco = null; int cur = 0, tam = 0;
        foreach (var p in campos) if (p.Value.IsKeyboardFocused || p.Value.IsKeyboardFocusWithin) { foco = p.Key; var t = p.Value as TextBox; if (t != null) { cur = t.SelectionStart; tam = t.SelectionLength; } }
        campos.Clear(); aoVivo = null; C.Children.Clear(); destino = C; Fora(); MontarMenu(); foreach (FrameworkElement x in new FrameworkElement[] { acoes, subt }) { var pai = x.Parent as Panel; if (pai != null) pai.Children.Remove(x); }
        titulo.Text = NomeAba[aba]; trilha.Text = "Mais Detect   ›   " + Grupos.First(g => g.Skip(1).Contains(aba))[0] + "   ›   ";
        J R = E == null ? J.Vazio : E["Relatorio"], S = R["Inventario"]["Sistema"];
        subt.Text = E == null ? "" : Ui.Junta(" · ", Ui.Junta(" ", S["SO"].S, S["Versao"].S), R["Admin"].Falso ? "sem administrador" : "");
        cartMaq.Visibility = E == null ? Visibility.Hidden : Visibility.Visible; nomeMaq.Text = R["Maquina"].S; nomeCli.Text = R["Cliente"].Ou("-"); cartMaq.ToolTip = "Máquina " + R["Maquina"].S + "\nCliente " + R["Cliente"].Ou("-") + "\n" + subt.Text;
        // As outras telas comecam com o titulo e os botoes; na Visao geral eles ficam no primeiro painel
        if (aba != "achados" || E == null) { var cab = new DockPanel { Margin = new Thickness(0, 0, 0, 14) }; acoes.HorizontalAlignment = HorizontalAlignment.Right; DockPanel.SetDock(acoes, Dock.Right); cab.Children.Add(acoes); cab.Children.Add(Ui.Pilha(Ui.T(NomeAba[aba], 20, "tx", true), subt)); Add(cab); }
        try { Desenhar(R); }
        catch (Exception e) { Log("Tela " + aba + ": " + e); Add(Ui.Aviso("er", "Não consegui mostrar esta tela", e.Message + " Os detalhes estão em " + arqLog + ".")); }
        Control n; if (foco != null && campos.TryGetValue(foco, out n)) { n.Focus(); var t = n as TextBox; if (t != null) t.Select(Math.Min(cur, t.Text.Length), Math.Min(tam, Math.Max(0, t.Text.Length - cur))); }
    }

    // ------------------------------------------------ Campos (guardam o valor no formulario a cada tecla)
    TextBox Campo(string chave, string v, Action<string> a, double larg = 420, bool ligado = true, bool varias = false) {
        var t = new TextBox { Text = v ?? "", Width = larg, IsEnabled = ligado, Padding = new Thickness(6, 5, 6, 5), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut"), HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
        if (varias) { t.AcceptsReturn = true; t.Height = 74; t.VerticalScrollBarVisibility = ScrollBarVisibility.Auto; t.TextWrapping = TextWrapping.Wrap; }
        if (a != null) t.TextChanged += delegate { a(t.Text); }; campos[chave] = t; return t;
    }
    PasswordBox CampoSenha(string chave, string v, Action<string> a, double larg = 420) {
        var t = new PasswordBox { Password = v ?? "", Width = larg, Padding = new Thickness(6, 5, 6, 5), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut"), HorizontalAlignment = HorizontalAlignment.Left };
        t.PasswordChanged += delegate { a(t.Password); }; campos[chave] = t; return t;
    }
    ComboBox Lista(string chave, string[] itens, int sel, Action<int> a, double larg = 0, bool ligado = true) {
        var c = new ComboBox { IsEnabled = ligado, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, MaxDropDownHeight = 360 };
        if (larg > 0) c.Width = larg; foreach (var i in itens) c.Items.Add(new ComboBoxItem { Content = i }); c.SelectedIndex = sel;
        c.SelectionChanged += delegate { if (c.SelectedIndex >= 0) a(c.SelectedIndex); }; campos[chave] = c; return c;
    }
    static UIElement Rotulo(string t, UIElement campo, string dica = null) { var a = Ui.T(t, 13); a.Margin = new Thickness(0, 0, 0, 4); var d = dica == null ? null : Ui.Det(dica); if (d != null) d.Margin = new Thickness(0, 5, 0, 0); var p = Ui.Pilha(a, campo, d); p.Margin = new Thickness(0, 5, 0, 7); return p; }
}

// ---------------------------------------------------------------- Janelinhas de confirmacao e de senha
// O painel nao provou ter a chave: nao e senha errada nem falta de resposta
public class PainelEstranho : Exception { public PainelEstranho(string m) : base(m) { } }
// Campo de senha com "Mostrar a senha" e aviso de Caps Lock e Num Lock: tecla trocada parece senha errada
public static class SenhaVisivel {
    public static StackPanel Campo(PasswordBox p, out CheckBox ver) {
        var t = new TextBox { Padding = p.Padding, Margin = p.Margin, FontSize = p.FontSize, Background = p.Background, Foreground = p.Foreground, CaretBrush = p.CaretBrush, BorderBrush = p.BorderBrush, Visibility = Visibility.Collapsed };
        System.Windows.Automation.AutomationProperties.SetName(t, "Senha visível");
        var c = new CheckBox { Content = "Mostrar a senha", Foreground = Tema.P("tx"), Margin = new Thickness(0, 8, 0, 0), VerticalContentAlignment = VerticalAlignment.Center };
        var a = Ui.T("", 12, "mut"); a.Visibility = Visibility.Collapsed; a.Margin = new Thickness(0, 6, 0, 0);
        c.Checked += delegate { t.Text = p.Password; p.Visibility = Visibility.Collapsed; t.Visibility = Visibility.Visible; t.Focus(); t.CaretIndex = t.Text.Length; };
        c.Unchecked += delegate { t.Visibility = Visibility.Collapsed; t.Text = ""; p.Visibility = Visibility.Visible; p.Focus(); };
        t.TextChanged += delegate { if (c.IsChecked == true && p.Password != t.Text) p.Password = t.Text; };
        p.PasswordChanged += delegate { if (c.IsChecked == true && t.Text != p.Password) t.Text = p.Password; };
        var s = new StackPanel(); s.Children.Add(p); s.Children.Add(t); s.Children.Add(c); s.Children.Add(a);
        KeyEventHandler olhar = delegate {
            string m = (Keyboard.IsKeyToggled(Key.CapsLock) ? "Caps Lock está ligado. " : "") + (Keyboard.IsKeyToggled(Key.NumLock) ? "" : "Num Lock está desligado: o teclado numérico não escreve números.");
            a.Text = m.Trim(); a.Visibility = m == "" ? Visibility.Collapsed : Visibility.Visible;
        };
        s.PreviewKeyDown += olhar; s.PreviewKeyUp += olhar; ver = c; return s;
    }
}
public class Dialogo : Window {
    readonly Button ok; bool sim;
    Dialogo(Window dono, string tit, UIElement corpo, string txtOk, string txtNao) {
        Ui.VestirCampos(this); Owner = dono; Title = "Mais Detect"; Width = 520; SizeToContent = SizeToContent.Height; MaxHeight = Math.Max(400, SystemParameters.WorkArea.Height - 60); ResizeMode = ResizeMode.NoResize; ShowInTaskbar = false; WindowStartupLocation = WindowStartupLocation.CenterOwner;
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
    // Detalhes com conteudo proprio; o corpo recebe a acao de fechar
    public static void Detalhe(Window dono, string tit, Func<Action, UIElement> corpo) { Dialogo d = null; var c = corpo(delegate { d.Close(); }); d = new Dialogo(dono, tit, c, "Fechar", null); d.ShowDialog(); }
    public static void Info(Window dono, string tit, string texto) { new Dialogo(dono, tit, Ui.T(texto, 13), "Fechar", null).ShowDialog(); }
    public static string Senha(Window dono, string texto) {
        var s = new PasswordBox { Padding = new Thickness(7), Margin = new Thickness(0, 10, 0, 2), Background = Tema.P("card"), Foreground = Tema.P("tx"), CaretBrush = Tema.P("tx"), BorderBrush = Tema.P("mut") };
        System.Windows.Automation.AutomationProperties.SetName(s, "Senha de desinstalação");
        CheckBox ver; var campo = SenhaVisivel.Campo(s, out ver);
        var d = new Dialogo(dono, "Senha necessária", Ui.Pilha(Ui.T(texto, 13), campo), "Confirmar", "Cancelar"); d.Width = 400; d.ok.IsEnabled = false; s.PasswordChanged += delegate { d.ok.IsEnabled = s.Password.Length > 0; };
        d.Loaded += delegate { s.Focus(); }; d.ShowDialog(); return d.sim ? s.Password : "";
    }
}
}
