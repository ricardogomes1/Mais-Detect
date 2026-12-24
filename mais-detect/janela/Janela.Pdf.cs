// Mais Detect - janela propria: relatorios em PDF escritos direto, sem navegador e sem impressora.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace MaisDetect {
public class Pdf {
    const double W = 595, H = 842, M = 36; double y; StringBuilder pg; readonly List<StringBuilder> pags = new List<StringBuilder>(); readonly byte[] logo; readonly string rodape;
    static readonly Encoding E1252 = Encoding.GetEncoding(1252);
    static readonly int[] LN = "278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584,761,556,278,222,556,333,1000,556,556,333,1000,667,333,1000,278,611,278,278,222,222,333,333,350,556,1000,333,1000,500,333,944,278,500,667,278,333,556,556,556,556,260,556,333,737,370,556,584,333,737,333,400,584,333,333,333,556,537,278,333,333,365,556,834,834,834,611,667,667,667,667,667,667,1000,722,667,667,667,667,278,278,278,278,722,722,778,778,778,778,778,584,778,722,722,722,722,667,667,611,556,556,556,556,556,556,889,500,556,556,556,556,278,278,278,278,556,556,556,556,556,556,556,584,611,556,556,556,556,500,556,500".Split(',').Select(int.Parse).ToArray(), LB = "278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584,761,556,278,278,556,500,1000,556,556,333,1000,667,333,1000,278,611,278,278,278,278,500,500,350,556,1000,333,1000,556,333,944,278,500,667,278,333,556,556,556,556,280,556,333,737,370,556,584,333,737,333,400,584,333,333,333,611,556,278,333,333,365,556,834,834,834,611,722,722,722,722,722,722,1000,722,667,667,667,667,278,278,278,278,722,722,778,778,778,778,778,584,778,722,722,722,722,667,667,611,556,556,556,556,556,556,889,556,556,556,556,556,278,278,278,278,611,611,611,611,611,611,611,584,611,611,611,611,611,556,611,556".Split(',').Select(int.Parse).ToArray();   // larguras da Helvetica
    public Pdf(byte[] jpg, string rod) { logo = jpg; rodape = rod; Pagina(); }
    static string F(double v) { return v.ToString("0.##", CultureInfo.InvariantCulture); }
    static string Cor(string n) { string h = n[0] == '#' ? n : Tema.Hex[n]; Func<int, double> c = i => Convert.ToInt32(h.Substring(i, 2), 16) / 255.0; return F(c(1)) + " " + F(c(3)) + " " + F(c(5)); }
    static string Limpo(string t) { return (t ?? "").Replace('\u2212', '-').Replace("\r", "").Replace('\t', ' '); }
    static double Larg(string t, double tam, bool b) { double s = 0; foreach (var c in E1252.GetBytes(t)) s += c < 32 ? 0 : (b ? LB : LN)[c - 32]; return s * tam / 1000; }
    void Pagina() { pg = new StringBuilder(); pags.Add(pg); Ret(0, 0, W, H, "bg"); y = 34; }
    void Cabe(double alt) { if (y + alt > H - 44) Pagina(); }
    void Ret(double x, double topo, double w, double h, string c) { pg.Append(Cor(c)).Append(" rg ").Append(F(x)).Append(' ').Append(F(H - topo - h)).Append(' ').Append(F(w)).Append(' ').Append(F(h)).Append(" re f\n"); }
    void Tx(string t, double x, double basey, double tam, string c, bool b) {
        if (string.IsNullOrEmpty(t)) return; pg.Append("BT /").Append(b ? "F2 " : "F1 ").Append(F(tam)).Append(" Tf ").Append(Cor(c)).Append(" rg ").Append(F(x)).Append(' ').Append(F(H - basey)).Append(" Td (");
        foreach (var k in E1252.GetBytes(t)) { if (k == 40 || k == 41 || k == 92) pg.Append('\\').Append((char)k); else if (k < 32 || k > 126) pg.Append('\\').Append(Convert.ToString(k, 8).PadLeft(3, '0')); else pg.Append((char)k); } pg.Append(") Tj ET\n");
    }
    static List<string> Quebra(string t, double larg, double tam, bool b) {
        var r = new List<string>(); foreach (var par in Limpo(t).Split('\n')) {
            string l = ""; foreach (var p0 in par.Split(' ')) {
                string p = p0; if (l != "" && Larg(l + " " + p, tam, b) <= larg) { l += " " + p; continue; } if (l != "") { r.Add(l); l = ""; }
                while (Larg(p, tam, b) > larg && p.Length > 1) { int n = p.Length - 1; while (n > 1 && Larg(p.Substring(0, n), tam, b) > larg) n--; r.Add(p.Substring(0, n)); p = p.Substring(n); } l = p;
            } r.Add(l);
        } return r;
    }
    public void Cabecalho(string tit, string meta, string nota, string corNota) {
        var lm = Quebra(meta, W - 2 * M - 190, 9, false); double h = Math.Max(82, 52 + lm.Count * 12); Ret(M, y, W - 2 * M, h, "#0a1659"); Ret(M, y + h, W - 2 * M, 3, "#19b8e6");
        if (logo != null) pg.Append("q 56 0 0 56 ").Append(F(M + 13)).Append(' ').Append(F(H - y - 69)).Append(" cm /Lg Do Q\n");
        Tx("Mais Dados · Mais Detect", M + 82, y + 20, 8.5, "#a9c4ff", false); Tx(tit, M + 82, y + 38, 15, "#ffffff", true); for (int i = 0; i < lm.Count; i++) Tx(lm[i], M + 82, y + 54 + i * 12, 9, "#dbe4ff", false);
        if (nota == null) { y += h + 15; return; }
        double x = W - M - 84; Ret(x, y + 12, 72, 58, "#ffffff"); Tx("Pontuação", x + 14, y + 25, 8.5, "#5d6b87", false); Tx(nota, x + (72 - Larg(nota, 24, true)) / 2, y + 48, 24, corNota == "ok" ? "#0b8542" : corNota == "alerta" ? "#b54f02" : "#d92d20", true); Tx("de 100", x + 22, y + 63, 8.5, "#5d6b87", false); y += h + 15;
    }
    public void Cartoes(params string[] v) { int n = v.Length / 3; double w = (W - 2 * M - (n - 1) * 8) / n; for (int i = 0; i < n; i++) { double x = M + i * (w + 8); Ret(x, y, w, 46, "card"); Ret(x, y, w, 3, v[i * 3 + 2]); Tx(v[i * 3], x + 9, y + 17, 8, "mut", false); Tx(v[i * 3 + 1], x + 9, y + 36, 15, v[i * 3 + 2], true); } y += 58; }
    public void H2(string t) { Cabe(70); y += 6; Ret(M, y, 4, 14, "acc"); Tx(t, M + 10, y + 11.5, 12.5, "tx", true); y += 22; }
    public void Texto(string t, string c = "mut", bool b = false) { foreach (var l in Quebra(t, W - 2 * M, 9, b)) { Cabe(13); Tx(l, M, y + 9, 9, c, b); y += 12.5; } y += 4; }
    // Celula: texto; "\u0001titulo\ndetalhe" poe a primeira linha em negrito. Com status, a primeira coluna vira etiqueta colorida.
    public void Tabela(string cab, string pesos, IEnumerable<string[]> linhas, bool status = false) {
        var ls = linhas.ToList(); if (ls.Count == 0) { Texto("Nada a relatar."); return; } var hs = cab.Split('|'); var ps = pesos.Split('|').Select(p => double.Parse(p, CultureInfo.InvariantCulture)).ToArray(); double tot = ps.Sum(); var ws = ps.Select(p => (W - 2 * M) * p / tot).ToArray();
        const double alt = 11; Action topo = delegate { Ret(M, y, W - 2 * M, 18, "sel"); double x = M; for (int i = 0; i < hs.Length; i++) { Tx(hs[i], x + 7, y + 12, 8.5, "mut", true); x += ws[i]; } y += 18; }; Cabe(50); topo();
        foreach (var l in ls) {
            var cel = new List<List<KeyValuePair<string, bool>>>(); for (int i = 0; i < hs.Length; i++) {
                string t = l[i] ?? ""; var c = new List<KeyValuePair<string, bool>>(); if (status && i == 0) { string nm; t = Ui.NomeSt.TryGetValue(t, out nm) ? nm : t; }
                if (t.StartsWith("\u0001")) { t = t.Substring(1); int q = t.IndexOf('\n'); string a = q < 0 ? t : t.Substring(0, q); t = q < 0 ? "" : t.Substring(q + 1); foreach (var s in Quebra(a, ws[i] - 14, 8.5, true)) c.Add(new KeyValuePair<string, bool>(s, true)); }
                if (t != "" || c.Count == 0) foreach (var s in Quebra(t, ws[i] - 14, 8.5, false)) c.Add(new KeyValuePair<string, bool>(s, false)); cel.Add(c);
            }
            int n = cel.Max(c => c.Count), pos = 0;
            while (pos < n) {
                double cabe = H - 44 - y - 10; int k = (int)Math.Floor(cabe / alt); if (k < Math.Min(n - pos, 6)) { Pagina(); topo(); continue; } k = Math.Min(k, n - pos); double h = k * alt + 10;
                Ret(M, y, W - 2 * M, h, "card"); Ret(M, y, W - 2 * M, 0.6, "bd"); double x = M;
                for (int i = 0; i < hs.Length; i++) {
                    if (status && i == 0) { if (pos == 0) { string st = Ui.CorSt(l[0]), t = cel[0][0].Key; Ret(x + 6, y + 4, Larg(t, 8, true) + 11, 13, st + "s"); Tx(t, x + 11.5, y + 13.3, 8, st, true); } }
                    else for (int j = pos; j < pos + k && j < cel[i].Count; j++) Tx(cel[i][j].Key, x + 7, y + 13 + (j - pos) * alt, 8.5, cel[i][j].Value ? "tx" : i == 0 || cel[i].Count == 1 ? "tx" : "mut", cel[i][j].Value); x += ws[i];
                } y += h; pos += k;
            }
        } y += 10;
    }
    public void Salvar(string arq) {
        for (int i = 0; i < pags.Count; i++) { pg = pags[i]; Tx(rodape, M, H - 22, 8, "mut", false); string n = "Página " + (i + 1) + " de " + pags.Count; Tx(n, W - M - Larg(n, 8, false), H - 22, 8, "mut", false); }
        using (var s = new MemoryStream()) {
            var pos = new List<long>(); Action<string> w = t => { var b = E1252.GetBytes(t); s.Write(b, 0, b.Length); }; Action<string> ini = t => { pos.Add(s.Position); w(pos.Count + " 0 obj\n" + t); };
            w("%PDF-1.4\n"); int p0 = 6; ini("<</Type/Catalog/Pages 2 0 R>>\nendobj\n"); ini("<</Type/Pages/Count " + pags.Count + "/Kids[" + string.Join(" ", Enumerable.Range(0, pags.Count).Select(i => (p0 + i * 2) + " 0 R")) + "]>>\nendobj\n");
            ini("<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>\nendobj\n"); ini("<</Type/Font/Subtype/Type1/BaseFont/Helvetica-Bold/Encoding/WinAnsiEncoding>>\nendobj\n");
            if (logo != null) { ini("<</Type/XObject/Subtype/Image/Width 128/Height 128/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode/Length " + logo.Length + ">>stream\n"); s.Write(logo, 0, logo.Length); w("\nendstream\nendobj\n"); } else ini("<<>>\nendobj\n");
            for (int i = 0; i < pags.Count; i++) { ini("<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Contents " + (p0 + i * 2 + 1) + " 0 R/Resources<</Font<</F1 3 0 R/F2 4 0 R>>" + (logo != null ? "/XObject<</Lg 5 0 R>>" : "") + ">>>>\nendobj\n"); string c = pags[i].ToString(); ini("<</Length " + E1252.GetByteCount(c) + ">>stream\n" + c + "\nendstream\nendobj\n"); }
            long x = s.Position; w("xref\n0 " + (pos.Count + 1) + "\n0000000000 65535 f \n"); foreach (var p in pos) w(p.ToString("0000000000") + " 00000 n \n"); w("trailer<</Size " + (pos.Count + 1) + "/Root 1 0 R>>\nstartxref\n" + x + "\n%%EOF"); File.WriteAllBytes(arq, s.ToArray());
        }
    }
}

public partial class Painel {
    byte[] LogoJpg() { try { return File.ReadAllBytes(Path.Combine(pasta, "logo.jpg")); } catch { return null; } }
    void SalvarPdf(string nome, Func<Pdf> monta) {
        var d = new Microsoft.Win32.SaveFileDialog { FileName = Regex.Replace(nome, @"[^\w.-]+", "-") + ".pdf", Filter = "PDF|*.pdf", DefaultExt = "pdf", AddExtension = true, InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Title = "Salvar relatório" };
        if (d.ShowDialog(this) != true) return;
        try { monta().Salvar(d.FileName); if (Dialogo.Confirmar(this, "Relatório salvo", d.FileName, "Abrir a pasta")) Process.Start("explorer.exe", "/select,\"" + d.FileName + "\""); }
        catch (Exception e) { Log("PDF: " + e); Dialogo.Info(this, "Não consegui salvar o PDF", e.Message); }
    }
    static string N2(string a, string b) { return "\u0001" + a + (string.IsNullOrEmpty(b) ? "" : "\n" + b); }
    void ExportarPdf() { if (aba == "logs") { LogsPdf(); return; } if (aba == "rede" && rede != null && !rede["Resultado"].Nulo) { ExportarRedePdf(); return; } if (E == null) { Dialogo.Info(this, "Ainda não há relatório", "Espere a primeira verificação terminar."); return; } J R = E["Relatorio"]; SalvarPdf("MaisDetect_" + R["Cliente"].S + "_" + R["Maquina"].S + "_" + DateTime.Now.ToString("yyyy-MM-dd"), PdfMaquina); }
    void ExportarRedePdf() { SalvarPdf("MaisDetect_Rede_" + rede["Resultado"]["Cliente"].S + "_" + DateTime.Now.ToString("yyyy-MM-dd"), PdfRede); }
    Pdf PdfMaquina() {
        J R = E["Relatorio"], I = R["Inventario"], S = I["Sistema"], Q = R["Resumo"], K = I["Hardware"]; double n = R["Pontuacao"].N; var p = new Pdf(LogoJpg(), "Mais Detect v" + R["Agente"].S + " · Mais Dados · Pontuação = 100 - 10 por crítico (até 50) - 2 por alerta (até 40)");
        p.Cabecalho("Relatório de segurança da máquina", "Cliente " + R["Cliente"].S + " · Máquina " + R["Maquina"].S + "\n" + S["SO"].S + " " + S["Versao"].S + "\nVerificação de " + Ui.Data(R["DataColeta"]) + " · Emitido em " + DateTime.Now.ToString("dd/MM/yyyy HH:mm"), n.ToString("0"), Ui.CorNota(n));
        p.Cartoes("Críticos", Q["Critico"].Ou("0"), "critico", "Alertas", Q["Alerta"].Ou("0"), "alerta", "Informativos", Q["Info"].Ou("0"), "info", "OK", Q["OK"].Ou("0"), "ok", "Situação", n >= 80 ? "Boa" : n >= 50 ? "Atenção" : "Crítica", Ui.CorNota(n));
        p.H2("Achados"); p.Tabela("Status|Categoria|Achado|Recomendação", "11|15|42|32", R["Achados"].L.OrderBy(a => Ui.Peso(a["Status"].S)).ThenBy(a => a["Categoria"].S).Select(a => new[] { a["Status"].S, a["Categoria"].S, N2(a["Item"].S, a["Detalhe"].S), a["Recomendacao"].S }), true);
        if (R["Ignorados"].L.Count > 0) { p.H2("Ignorados nesta máquina"); p.Tabela("Achado|Motivo|Desde", "50|34|16", R["Ignorados"].L.Select(a => new[] { N2(a["Item"].S, a["Categoria"].S), a["Motivo"].S, Ui.Data(a["Em"]) })); }
        var u = InfoUpdates(R); p.H2("Atualizações do Windows"); p.Texto(u.Titulo, "tx", true); p.Texto(u.Texto); if (I["AtualizacoesPendentes"].L.Count > 0) p.Tabela("Atualização|Severidade|KB", "66|17|17", I["AtualizacoesPendentes"].L.Select(x => new[] { x["Titulo"].S, x["Severidade"].S, x["KB"].S }));
        var d = I["SoftwaresDesatualizados"].L; p.H2("Softwares desatualizados (" + d.Count + ")"); p.Tabela("Programa|Versão|Disponível", "60|20|20", d.Select(s => new[] { s["Nome"].S, s["Versao"].S, s["Disponivel"].S }));
        p.H2("Portas escutando na rede"); p.Tabela("Protocolo|Porta|Endereço|Processo", "18|14|34|34", I["Portas"].L.Select(x => new[] { x["Protocolo"].S, x["Porta"].S, x["Endereco"].S, x["Processo"].S }));
        p.H2("Inventário"); if (!K.Nulo) p.Texto(K["Fabricante"].S + " " + K["Modelo"].S + " · série " + K["NumeroSerie"].Ou("-") + " · " + K["Tipo"].S + " · " + K["Processador"].S + " · " + K["MemoriaGB"].S + " GB de memória · TPM: " + K["TPM"].S, "tx"); p.Tabela("Unidade|Livre|Tamanho", "30|40|30", I["Discos"].L.Select(x => new[] { x["Unidade"].S, x["LivreGB"].S + " GB (" + x["PctLivre"].S + "%)", x["TamanhoGB"].S + " GB" }));
        p.H2("Eventos recentes"); p.Tabela("Status|Quando|Tipo|Detalhe", "11|15|20|54", Enumerable.Reverse(Eventos).Take(30).Select(x => new[] { x["Status"].S, Ui.Data(x["Data"]), x["Tipo"].S, x["Mensagem"].S }), true);
        if (corr != null && corr["Disponivel"].B) { p.H2("Correções aplicadas"); p.Tabela("Quando|Ação|Por", "20|50|30", corr["Acoes"].L.Select(a => new[] { Ui.Data(a["CriadoEm"]), a["Alvo"].S, a["Usuario"].S })); } return p;
    }
    Pdf PdfRede() {
        J R = rede["Resultado"]; var ds = RedeDisps(R); var ach = R["Achados"].L; Func<string, string> q = s => ach.Count(a => a["Status"].S == s).ToString(); var p = new Pdf(LogoJpg(), "Análise só de leitura: nada foi alterado nos aparelhos da rede. · Mais Detect, análise de rede v" + R["Versao"].S + " · Mais Dados");
        p.Cabecalho("Análise do ambiente de rede", "Cliente " + R["Cliente"].S + " · Redes " + R["Faixas"].S + "\nAnálise de " + Ui.Data(R["Fim"]) + " feita a partir de " + R["Maquina"].S + "\nEmitido em " + DateTime.Now.ToString("dd/MM/yyyy HH:mm"), R["Pontuacao"].S, Ui.CorNota(R["Pontuacao"].N));
        p.Cartoes("Dispositivos", ds.Count.ToString(), "acc", "Críticas", q("Critico"), "critico", "Alertas", q("Alerta"), "alerta", "Informativas", q("Info"), "info", "Endereços verificados", R["EnderecosVerificados"].Ou("-"), "ok"); if (R["Cancelada"].B) p.Texto("Atenção: a análise foi interrompida antes do fim; o resultado está incompleto.", "critico", true);
        p.H2("Vulnerabilidades encontradas"); p.Tabela("Status|Vulnerabilidade|Dispositivos|Recomendação", "11|39|19|31", ach.Select(a => new[] { a["Status"].S, N2(a["Titulo"].S, a["Detalhe"].S), Hosts(a["Hosts"], 100000), a["Recomendacao"].S }), true);
        p.H2("Dispositivos encontrados (" + ds.Count + ")"); p.Texto(string.Join(" · ", ds.GroupBy(d => d["Tipo"].S).OrderByDescending(g => g.Count()).Select(g => g.Key + ": " + g.Count())));
        p.Tabela("Status|IP|Nome|Tipo|Sistema / fabricante|Portas abertas", "11|16|19|14|22|18", ds.Select(d => new[] { d["Achados"].L.Count > 0 ? d["Pior"].S : "OK", d["IP"].S, Ui.Junta("\n", d["Nome"].Ou("-"), d["Dominio"].S), d["Tipo"].S, Ui.Junta("\n", d["SO"].S, d["Fabricante"].S), string.Join(", ", d["Portas"].L.Select(x => x.S)) }), true);
        p.H2("Como a análise foi feita"); p.Texto("A partir de uma máquina da rede do cliente, o Mais Detect procurou os aparelhos ligados (ping, portas comuns e tabela ARP), verificou " + R["EnderecosVerificados"].S + " endereços e as portas mais usadas de cada aparelho, e identificou os serviços (SMB, Área de Trabalho Remota, web, SNMP, bancos de dados, acesso remoto e outros). A análise só lê: nada foi alterado nos aparelhos, nenhuma senha foi testada além dos acessos anônimos ou padrão (FTP anônimo e SNMP \"public\"), e nenhuma falha foi explorada. Pontuação = 100 - 10 por ocorrência crítica (até 50) - 2 por alerta (até 40)."); if (R["Avisos"].L.Count > 0) p.Texto(string.Join("\n", R["Avisos"].L.Select(x => x.S))); return p;
    }
}
}
