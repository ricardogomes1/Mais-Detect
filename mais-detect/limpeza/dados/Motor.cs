// Motor de varredura e recuperacao. Compativel com C# 5 (Windows PowerShell 5.1).
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace LimpaMaquina {

public class Achado {
    public string Tipo;      // NOTA, CRIPTO, CRIPTO_SUSPEITO, RENOMEADO, EXT_DESCONHECIDA, PE_MINER, PE_RANSOM, SCRIPT_MINER, SCRIPT_RANSOM, CONFIG_MINER, NOME_MINER, NOME_RANSOM, NOME_SUSPEITO, CHAVE, DECRIPTADOR
    public string Caminho;
    public string Motivo;
    public int Contagem;
    public string Ext;       // extensao adicionada pelo ransomware
    public string Limpo;     // nome original provavel
    public long Tamanho;
    public DateTime Data;    // ultima gravacao
}

public class Padroes {
    readonly List<byte[]>[] tab = new List<byte[]>[256];
    readonly List<int>[] ids = new List<int>[256];
    readonly string[] nomes;
    public Padroes(string[] textos) {
        nomes = textos;
        for (int i = 0; i < textos.Length; i++) {
            string t = textos[i].ToLowerInvariant();
            Add(Encoding.UTF8.GetBytes(t), i);
            Add(Encoding.Unicode.GetBytes(t), i);
        }
    }
    void Add(byte[] p, int id) {
        if (tab[p[0]] == null) { tab[p[0]] = new List<byte[]>(); ids[p[0]] = new List<int>(); }
        tab[p[0]].Add(p); ids[p[0]].Add(id);
    }
    static byte Low(byte b) { return (b >= 65 && b <= 90) ? (byte)(b + 32) : b; }
    public List<string> Buscar(byte[] d, int n) {
        bool[] achou = new bool[nomes.Length];
        for (int i = 0; i < n; i++) {
            List<byte[]> l = tab[Low(d[i])];
            if (l == null) continue;
            for (int k = 0; k < l.Count; k++) {
                byte[] p = l[k];
                if (i + p.Length > n) continue;
                int j = 1;
                while (j < p.Length && Low(d[i + j]) == p[j]) j++;
                if (j == p.Length) achou[ids[Low(d[i])][k]] = true;
            }
        }
        List<string> r = new List<string>();
        for (int i = 0; i < achou.Length; i++) if (achou[i]) r.Add(nomes[i]);
        return r;
    }
}

public static class Formato {
    // extensoes de documento cujo cabecalho e conhecido
    static readonly Dictionary<string, string[]> Mag = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
    static Formato() {
        string zip = "504B0304", ole = "D0CF11E0A1B11AE1";
        foreach (string e in new[] { ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotx", ".xltx", ".vsdx" }) Mag[e] = new[] { zip, ole };
        foreach (string e in new[] { ".zip", ".odt", ".ods", ".odp", ".jar", ".apk", ".epub" }) Mag[e] = new[] { zip, "504B0506" };
        foreach (string e in new[] { ".doc", ".xls", ".ppt", ".msg", ".msi", ".vsd" }) Mag[e] = new[] { ole };
        Mag[".pdf"] = new[] { "25504446" };
        Mag[".jpg"] = Mag[".jpeg"] = new[] { "FFD8FF" };
        Mag[".png"] = new[] { "89504E470D0A1A0A" };
        Mag[".gif"] = new[] { "474946383761", "474946383961" };
        Mag[".bmp"] = new[] { "424D" };
        Mag[".rar"] = new[] { "526172211A07" };
        Mag[".7z"] = new[] { "377ABCAF271C" };
        Mag[".tif"] = Mag[".tiff"] = new[] { "49492A00", "4D4D002A" };
        Mag[".pst"] = Mag[".ost"] = new[] { "2142444E" };
        Mag[".mdb"] = new[] { "000100005374616E64617264204A6574" };
        Mag[".accdb"] = new[] { "000100005374616E6461726420414345" };
        Mag[".sqlite"] = new[] { "53514C69746520666F726D6174203300" };
        Mag[".vmdk"] = new[] { "4B444D56", "23204469736B" };
        Mag[".vhdx"] = new[] { "7668647866696C65" };
        Mag[".psd"] = new[] { "38425053" };
        Mag[".rtf"] = new[] { "7B5C727466" };
        Mag[".dwg"] = new[] { "41433130" };
        Mag[".mp3"] = new[] { "494433", "FFFB", "FFF3", "FFF2" };
        Mag[".gz"] = new[] { "1F8B" };
    }
    static readonly HashSet<string> Outras = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        ".txt",".csv",".xml",".json",".html",".htm",".log",".ini",".md",".sql",".mdf",".ldf",".bak",".dbf",".fdb",".gdb",".mp4",".mov",".avi",".mkv",".wav",".eml",".pfx",".p12",".cdr",".ai",".indd",".dxf",".vhd",".iso",".qbw",".php",".cs",".py",".js",".css",".xlsb",".pub",".one",".db",".dat",".cfg"
    };
    public static bool TemMagica(string ext) { return Mag.ContainsKey(ext); }
    public static bool Documento(string ext) { return Mag.ContainsKey(ext) || Outras.Contains(ext); }
    static bool Comeca(byte[] d, int n, string hex) {
        int l = hex.Length / 2;
        if (n < l) return false;
        for (int i = 0; i < l; i++) if (d[i] != Convert.ToByte(hex.Substring(i * 2, 2), 16)) return false;
        return true;
    }
    public static bool MagicaBate(byte[] d, int n, string ext) {
        string[] m;
        if (!Mag.TryGetValue(ext, out m)) return false;
        foreach (string h in m) if (Comeca(d, n, h)) return true;
        return false;
    }
    public static bool MagicaConhecida(byte[] d, int n) {
        foreach (string h in new[] { "504B0304","504B0506","D0CF11E0","25504446","FFD8FF","89504E47","47494638","526172211A","377ABCAF","1F8B08","425A68","FD377A585A","28B52FFD","4D5A","494433","FFFB","2142444E","7668647866","38425053","4F676753","1A45DFA3","664C6143","774F4632","774F4646","4D534346","53514C69","4B444D56","52494646","04224D18" })
            if (Comeca(d, n, h)) return true;
        return n > 12 && d[4] == 0x66 && d[5] == 0x74 && d[6] == 0x79 && d[7] == 0x70; // mp4/mov
    }
    public static double Entropia(byte[] d, int n) {
        if (n == 0) return 0;
        int[] f = new int[256];
        for (int i = 0; i < n; i++) f[d[i]]++;
        double e = 0;
        for (int i = 0; i < 256; i++) if (f[i] > 0) { double p = (double)f[i] / n; e -= p * Math.Log(p, 2); }
        return e;
    }
    public static bool PareceCripto(byte[] d, int n) {
        if (n < 256) return false;
        double e = Entropia(d, n);
        double min = n >= 4096 ? 7.8 : (n >= 1024 ? 7.5 : 6.8);
        return e >= min && !MagicaConhecida(d, n);
    }
    // Confere se o arquivo esta integro para a extensao dada.
    // Devolve 1 = integro, 0 = invalido, -1 = sem como conferir.
    public static int Validar(string arq, string ext) {
        try {
            byte[] h = Util.Ler(arq, 65536);
            if (Mag.ContainsKey(ext)) {
                if (!MagicaBate(h, h.Length, ext)) return 0;
                if (Comeca(h, h.Length, "504B0304")) {
                    using (FileStream fs = File.OpenRead(arq))
                    using (ZipArchive z = new ZipArchive(fs, ZipArchiveMode.Read)) {
                        byte[] b = new byte[65536];
                        foreach (ZipArchiveEntry e in z.Entries)
                            using (Stream s = e.Open()) { long t = 0; int r; while ((r = s.Read(b, 0, b.Length)) > 0) t += r; if (t != e.Length) return 0; }
                    }
                    return 1;
                }
                string x = ext.ToLowerInvariant();
                byte[] c = Util.LerFim(arq, 2048);
                if (x == ".pdf") return Encoding.ASCII.GetString(c).Contains("%%EOF") ? 1 : 0;
                if (x == ".png") return Encoding.ASCII.GetString(c).Contains("IEND") ? 1 : 0;
                if (x == ".jpg" || x == ".jpeg") { for (int i = 0; i + 1 < c.Length; i++) if (c[i] == 0xFF && c[i + 1] == 0xD9) return 1; return 0; }
                return -1;
            }
            if (h.Length == 0) return 0;
            if (Regex.IsMatch(ext, "(?i)^\\.(txt|csv|xml|json|html?|log|ini|md|sql|php|cs|py|js|css|cfg|eml)$")) {
                int ok = 0;
                foreach (byte k in h) if (k == 9 || k == 10 || k == 13 || (k >= 32 && k != 127)) ok++;
                return (ok >= h.Length * 0.98 && Entropia(h, h.Length) < 6.5) ? 1 : 0;
            }
            return -1;
        } catch { return 0; }
    }
}

public static class Util {
    public static byte[] Ler(string arq, int max) {
        using (FileStream fs = new FileStream(arq, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
            int n = (int)Math.Min(max, fs.Length);
            byte[] b = new byte[n]; int t = 0, r;
            while (t < n && (r = fs.Read(b, t, n - t)) > 0) t += r;
            if (t < n) Array.Resize(ref b, t);
            return b;
        }
    }
    public static byte[] LerFim(string arq, int max) {
        using (FileStream fs = new FileStream(arq, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
            int n = (int)Math.Min(max, fs.Length);
            fs.Seek(-n, SeekOrigin.End);
            byte[] b = new byte[n]; int t = 0, r;
            while (t < n && (r = fs.Read(b, t, n - t)) > 0) t += r;
            return b;
        }
    }
    // Quarentena neutralizada: XOR 0xA5, para o arquivo nao executar nem ser detectado de novo. A mesma funcao desfaz.
    public static void Transformar(string de, string para) {
        using (FileStream a = new FileStream(de, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (FileStream b = new FileStream(para, FileMode.CreateNew, FileAccess.Write)) {
            byte[] buf = new byte[1 << 20]; int r;
            while ((r = a.Read(buf, 0, buf.Length)) > 0) { for (int i = 0; i < r; i++) buf[i] ^= 0xA5; b.Write(buf, 0, r); }
        }
    }
    public static string Sha256(string arq) {
        using (FileStream a = new FileStream(arq, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (SHA256 s = SHA256.Create()) return BitConverter.ToString(s.ComputeHash(a)).Replace("-", "").ToLowerInvariant();
    }
}

public class Varredor {
    public HashSet<string> ExtForte = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> ExtFraca = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> NomesMiner = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> NomesRansom = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> NomesSuspeitos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public List<string> Ignorar = new List<string>();
    public HashSet<string> IgnorarArquivos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public string[] TextosMiner = new string[0], TextosRansom = new string[0], FrasesNota = new string[0];
    public int MinimoFrases = 4;
    public string RegexNomeNota = "readme";
    public List<Achado> Achados = new List<Achado>();
    public long Arquivos, Pastas, Erros, NaNuvem;
    public List<string> PastasNegadas = new List<string>();
    public string Atual = "";
    public string RaizWindows = "";            // vazio = analisa tambem os componentes originais do Windows
    public long Componentes;
    public volatile bool Parar;
    public int Threads = 4;
    public List<string> ListaYara = new List<string>();
    public HashSet<string> DrvMaliciosos = new HashSet<string>(), DrvVulneraveis = new HashSet<string>();
    readonly Stack<string> fila = new Stack<string>();
    int ocupados;
    Padroes pMiner, pRansom;
    Regex rNota;
    static readonly HashSet<string> ExtPE = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx" };
    static readonly HashSet<string> ExtScript = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta" };
    static readonly HashSet<string> ExtTexto = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".txt", ".hta", ".html", ".htm", ".rtf", ".log", ".me", ".url", ".md", "" };
    // extensoes legitimas que costumam ser anexadas a um documento
    static readonly HashSet<string> ExtLegit = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".gpg",".pgp",".asc",".sig",".p7m",".p7s",".axx",".aes",".age",".gz",".xz",".zst",".bz2",".br",".lz4",".7z",".zip",".rar",".tmp",".part",".partial",".crdownload",".download",".bak",".old",".c9r",".hc",".kdbx",".enc",".lnk",".map",".001",".002",".cache",".blob",".bin",".dat" };

    public void Preparar() {
        pMiner = new Padroes(TextosMiner); pRansom = new Padroes(TextosRansom);
        rNota = new Regex(RegexNomeNota, RegexOptions.IgnoreCase);
    }
    void Add(string tipo, string cam, string mot, int cont, string ext, string limpo, long tam) {
        DateTime dt = DateTime.MinValue; try { dt = File.GetLastWriteTime(cam); } catch { }
        Achado a = new Achado(); a.Tipo = tipo; a.Caminho = cam; a.Motivo = mot; a.Contagem = cont; a.Ext = ext; a.Limpo = limpo; a.Tamanho = tam; a.Data = dt;
        lock (Achados) Achados.Add(a);
    }
    bool DeveIgnorar(string d) {
        foreach (string i in Ignorar) if (d.Equals(i, StringComparison.OrdinalIgnoreCase) || d.StartsWith(i.TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
    public void Varrer(string raiz) {
        fila.Clear(); fila.Push(raiz); ocupados = 0;
        Thread[] t = new Thread[Math.Max(1, Threads)];
        for (int i = 0; i < t.Length; i++) { t[i] = new Thread(Trabalhar); t[i].IsBackground = true; t[i].Start(); }
        foreach (Thread x in t) x.Join();
    }
    void Trabalhar() {
        while (true) {
            string d = null;
            lock (fila) {
                while (fila.Count == 0) { if (ocupados == 0) { Monitor.PulseAll(fila); return; } Monitor.Wait(fila); }
                d = fila.Pop(); ocupados++;
            }
            try { UmaPasta(d); } catch { Interlocked.Increment(ref Erros); }
            finally { lock (fila) { ocupados--; Monitor.PulseAll(fila); } }
        }
    }
    void UmaPasta(string d) {
        if (Parar || DeveIgnorar(d)) return;
        Atual = d; Interlocked.Increment(ref Pastas);
        List<FileInfo> fs = new List<FileInfo>(); List<string> sub = new List<string>();
        try {
            foreach (FileSystemInfo e in new DirectoryInfo(d).EnumerateFileSystemInfos()) {
                try {
                    if ((e.Attributes & FileAttributes.Directory) != 0) {
                        // OneDrive usa reparse point em pastas: segue so se nao for link
                        if ((e.Attributes & FileAttributes.ReparsePoint) != 0 && ((int)e.Attributes & 0x441000) == 0) continue;
                        sub.Add(e.FullName);
                    } else fs.Add((FileInfo)e);
                } catch { Interlocked.Increment(ref Erros); }
            }
        } catch { Interlocked.Increment(ref Erros); lock (PastasNegadas) if (PastasNegadas.Count < 500) PastasNegadas.Add(d); }
        if (sub.Count > 0) lock (fila) { foreach (string x in sub) fila.Push(x); Monitor.PulseAll(fila); }
        Pasta(d, fs);
    }
    void Yara(string f) { lock (ListaYara) ListaYara.Add(f); }
    static readonly Regex rEngana = new Regex("(?i)\\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip|mp3|mp4)\\s*\\.(exe|scr|com|pif|bat|cmd|vbs|hta)$");
    static readonly HashSet<string> ExtNaoPE = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".txt", ".csv", ".xml", ".json", ".ini", ".html", ".htm", ".wav", ".mp4", ".avi", ".css", ".log", ".md" };

    public bool EhNota(string arq, long tam, string nome) {
        if (tam < 60 || tam > 400000) return false;
        string t = Encoding.UTF8.GetString(Util.Ler(arq, 400000));
        if (t.IndexOf('\0') >= 0) t = t.Replace("\0", "");
        t = t.ToLowerInvariant();
        int c = 0;
        foreach (string f in FrasesNota) if (t.Contains(f)) c++;
        int min = MinimoFrases;
        if (!rNota.IsMatch(nome)) min += 3;
        if (nome.EndsWith(".html", StringComparison.OrdinalIgnoreCase) || nome.EndsWith(".htm", StringComparison.OrdinalIgnoreCase) || nome.EndsWith(".md", StringComparison.OrdinalIgnoreCase) || nome.EndsWith(".log", StringComparison.OrdinalIgnoreCase)) min += 2;
        if (tam > 30000) min += 3;
        if (tam < 1500 && rNota.IsMatch(nome)) min -= 1;
        // linguagem de ameaca, para nao confundir manual de criptografia com nota
        bool ameaca = t.Contains("encrypt") || t.Contains("criptograf") || t.Contains("stolen") || t.Contains("leak") || t.Contains("hacked") || t.Contains("ransom") || t.Contains("lock") || t.Contains("download");
        bool contato = Regex.IsMatch(t, "\\.onion|bitcoin|\\bbtc\\b|monero|tox|@[a-z0-9-]+\\.[a-z]+|session|telegram|t\\.me/|jabber|icq");
        return c >= min && ameaca && contato;
    }
    void Pasta(string d, List<FileInfo> fs) {
        bool nota = false;
        List<FileInfo> resto = new List<FileInfo>();
        foreach (FileInfo f in fs) {
            if (IgnorarArquivos.Contains(f.FullName)) continue;
            Interlocked.Increment(ref Arquivos);
            try {
                if (((int)f.Attributes & 0x441000) != 0) { Interlocked.Increment(ref NaNuvem); continue; } // so na nuvem: ler forcaria download
                if (ExtTexto.Contains(f.Extension) && EhNota(f.FullName, f.Length, f.Name)) {
                    nota = true; Add("NOTA", f.FullName, "texto de nota de resgate", 1, "", "", f.Length); continue;
                }
                resto.Add(f);
            } catch { Interlocked.Increment(ref Erros); }
        }
        foreach (FileInfo f in resto) { try { Arquivo(f, nota); } catch { Interlocked.Increment(ref Erros); } }
    }
    void Arquivo(FileInfo f, bool nota) {
        string nome = f.Name, ext = f.Extension; long tam = f.Length;
        if (NomesMiner.Contains(nome)) Add("NOME_MINER", f.FullName, "nome de minerador conhecido", 1, "", "", tam);
        if (NomesRansom.Contains(nome)) Add("NOME_RANSOM", f.FullName, "nome de ransomware conhecido", 1, "", "", tam);
        if (NomesSuspeitos.Contains(nome)) Add("NOME_SUSPEITO", f.FullName, "arquivo usado por mineradores, mas tambem por programas legitimos", 1, "", "", tam);
        if (nome.StartsWith("$77")) Add("NOME_MINER", f.FullName, "prefixo $77 do rootkit r77, usado para esconder mineradores", 1, "", "", tam);

        if (nome.IndexOf('\u202E') >= 0) Add("NOME_ENGANOSO", f.FullName, "caractere invisivel que inverte o nome para esconder a extensao", 2, "", "", tam);
        else if (rEngana.IsMatch(nome)) Add("NOME_ENGANOSO", f.FullName, "programa com extensao dupla, fingindo ser documento", 1, "", "", tam);

        bool pe = ExtPE.Contains(ext);
        if (!pe && tam > 1024 && tam < 104857600) { byte[] m = Util.Ler(f.FullName, 2); pe = m.Length == 2 && m[0] == 0x4D && m[1] == 0x5A; }
        if (pe && tam > 0) {
            // componente original do Windows: tem outro nome (hard link) dentro do WinSxS
            if (RaizWindows.Length > 0 && f.FullName.StartsWith(RaizWindows, StringComparison.OrdinalIgnoreCase) && Nativo.Links(f.FullName) > 1) { Interlocked.Increment(ref Componentes); return; }
            Yara(f.FullName);
            if (ExtNaoPE.Contains(ext) || Formato.TemMagica(ext)) Add("PE_DISFARCADO", f.FullName, "programa com extensao de documento ou midia", 1, "", "", tam);
            if (ext.Equals(".sys", StringComparison.OrdinalIgnoreCase)) {
                string h = Util.Sha256(f.FullName);
                if (DrvMaliciosos.Contains(h)) Add("DRV_MALICIOSO", f.FullName, "driver malicioso conhecido (LOLDrivers)", 1, "", "", tam);
                else if (DrvVulneraveis.Contains(h)) Add("DRV_VULNERAVEL", f.FullName, "driver vulneravel conhecido, usado para desligar antivirus (LOLDrivers)", 1, "", "", tam);
            }
            byte[] b = Util.Ler(f.FullName, 67108864);
            List<string> a = pMiner.Buscar(b, b.Length), r = pRansom.Buscar(b, b.Length);
            if (a.Count >= 2) Add("PE_MINER", f.FullName, "textos de minerador no executavel: " + string.Join(", ", a.ToArray()), a.Count, "", "", tam);
            if (r.Count >= 2) Add("PE_RANSOM", f.FullName, "textos de ransomware no executavel: " + string.Join(", ", r.ToArray()), r.Count, "", "", tam);
            if (Regex.IsMatch(nome, "(?i)decrypt|decrypter|unlocker")) Add("DECRIPTADOR", f.FullName, "possivel decriptador", 1, "", "", tam);
            return;
        }
        if (ExtScript.Contains(ext) && tam > 0 && tam < 3000000) {
            Yara(f.FullName);
            byte[] b = Util.Ler(f.FullName, 3000000);
            List<string> a = pMiner.Buscar(b, b.Length), r = pRansom.Buscar(b, b.Length);
            if (a.Count >= 2) Add("SCRIPT_MINER", f.FullName, "comandos de minerador no script: " + string.Join(", ", a.ToArray()), a.Count, "", "", tam);
            if (r.Count >= 1) Add("SCRIPT_RANSOM", f.FullName, "comandos de ransomware no script: " + string.Join(", ", r.ToArray()), r.Count, "", "", tam);
            return;
        }
        if (ext.Equals(".json", StringComparison.OrdinalIgnoreCase) && tam < 200000) {
            string t = Encoding.UTF8.GetString(Util.Ler(f.FullName, 200000));
            if (t.Contains("\"pools\"") && (t.Contains("\"donate-level\"") || t.Contains("\"randomx\"")) && t.Contains("\"url\"")) Add("CONFIG_MINER", f.FullName, "configuracao de minerador (pools e donate-level)", 2, "", "", tam);
            return;
        }
        if (Regex.IsMatch(nome, "(?i)^(\\d{8}\\.(dky|pky|eky)|.*(decrypt|private|aes|rsa|master|priv).*key.*|key\\.txt|.*\\.(dky|pky|eky|key))$") && tam > 0 && tam <= 65536 && !Regex.IsMatch(ext, "(?i)\\.(docx?|xlsx?|pdf|png|jpe?g|h|c|cpp|cs|js|py)$"))
            Add("CHAVE", f.FullName, "possivel chave", 1, "", "", tam);

        Cripto(f, nota);
    }
    // Decide se o arquivo foi criptografado. Exige conteudo cifrado, nunca so a extensao.
    void Cripto(FileInfo f, bool nota) {
        if (f.Length < 256) return;
        string nome = f.Name;
        // procura "documento.docx.<sufixo>"
        string limpo = null, docExt = null;
        for (int i = nome.IndexOf('.', 1 > nome.Length ? 0 : 1); i > 0; i = nome.IndexOf('.', i + 1)) {
            int j = i + 1; while (j < nome.Length && nome[j] != '.' && nome[j] != '[' && nome[j] != '_' && nome[j] != '-' && nome[j] != ' ') j++;
            string e = nome.Substring(i, j - i);
            if (Formato.Documento(e) && j < nome.Length) { limpo = nome.Substring(0, j); docExt = e; break; }
        }
        string ult = f.Extension;
        bool forte = false, fraca = false;
        for (int i = nome.IndexOf('.'); i >= 0; i = nome.IndexOf('.', i + 1)) {
            string s = nome.Substring(i);
            if (i == 0) continue;
            if (ExtForte.Contains(s)) { forte = true; ult = s; break; }
            if (ExtFraca.Contains(s)) { fraca = true; ult = s; }
        }
        bool dupla = limpo != null;
        bool semExt = !dupla && !forte && !fraca && nota && Formato.TemMagica(f.Extension);
        if (!forte && !fraca && !dupla && !semExt) return;
        if (dupla && !forte && !fraca && (Formato.Documento(ult) || ult.Length < 2)) return;

        byte[] b = Util.Ler(f.FullName, 65536);
        if (semExt) {
            if (!Formato.MagicaBate(b, b.Length, f.Extension) && Formato.PareceCripto(b, b.Length))
                Add("CRIPTO", f.FullName, "conteudo cifrado com o nome original, na pasta de uma nota de resgate", 1, "(mesmo nome)", nome, f.Length);
            return;
        }
        bool cif = Formato.PareceCripto(b, b.Length);
        if (dupla && (forte || (fraca && nota)) && Formato.TemMagica(docExt) && Formato.MagicaBate(b, b.Length, docExt)) {
            Add("RENOMEADO", f.FullName, "extensao de ransomware, mas com o inicio do arquivo intacto", 1, ult, limpo, f.Length); return;
        }
        if (!cif) return;
        if ((forte && dupla) || ((forte || fraca) && nota)) Add("CRIPTO", f.FullName, "extensao de ransomware e conteudo cifrado", 1, ult, limpo ?? nome.Substring(0, nome.Length - ult.Length), f.Length);
        else if (forte) Add("CRIPTO_SUSPEITO", f.FullName, "extensao usada por ransomware e conteudo cifrado, sem outro indicio", 1, ult, "", f.Length);
        else if (dupla && !fraca && !ExtLegit.Contains(ult)) Add("EXT_DESCONHECIDA", f.FullName, "extensao desconhecida somada a um documento, conteudo cifrado", nota ? 1 : 0, ult, limpo, f.Length);
    }
    // Procura no disco arquivos integros com o mesmo nome dos criptografados (copias em outras pastas, backups).
    public List<string> MesmoNome(string raiz, HashSet<string> nomes, int max) {
        List<string> r = new List<string>(); Stack<string> p = new Stack<string>(); p.Push(raiz);
        while (p.Count > 0 && r.Count < max) {
            string d = p.Pop(); if (DeveIgnorar(d)) continue;
            try {
                foreach (FileSystemInfo e in new DirectoryInfo(d).EnumerateFileSystemInfos()) {
                    if ((e.Attributes & FileAttributes.Directory) != 0) { if ((e.Attributes & FileAttributes.ReparsePoint) == 0) p.Push(e.FullName); }
                    else if (nomes.Contains(e.Name) && ((int)e.Attributes & 0x441000) == 0 && Formato.Validar(e.FullName, e.Extension) == 1) r.Add(e.FullName);
                }
            } catch { }
        }
        return r;
    }
    // Textos de um executavel, usados como candidatos a senha embutida.
    public static List<string> Textos(string arq, int max) {
        byte[] b = Util.Ler(arq, 33554432);
        HashSet<string> r = new HashSet<string>();
        StringBuilder s = new StringBuilder();
        for (int passo = 1; passo <= 2; passo++)
            for (int ini = 0; ini < passo; ini++) {
                s.Length = 0;
                for (int i = ini; i + passo - 1 < b.Length; i += passo) {
                    bool ok = b[i] > 32 && b[i] < 127 && (passo == 1 || b[i + 1] == 0);
                    if (ok) s.Append((char)b[i]);
                    else { if (s.Length >= 8 && s.Length <= 64 && (passo == 2 || b[i] == 0) && r.Count < max) { r.Add(s.ToString()); if (passo == 2 && s.Length > 8) r.Add(s.ToString(1, s.Length - 1)); } s.Length = 0; }
                }
            }
        return new List<string>(r);
    }
}

// Tentativa de decriptacao com chaves encontradas. Todo resultado e validado antes de ser aceito.
public class Esquema {
    public string Nome; public byte[] Chave; public byte[] IV; public CipherMode Modo = CipherMode.CBC; public bool IVNoInicio; public int Xor = -1; public string Fluxo = "";
}
public static class Recuperador {
    static byte[] Hash(HashAlgorithm h, byte[] d) { using (h) return h.ComputeHash(d); }
    static void Pbk(List<Esquema> l, string n, byte[] senha) {
        using (Rfc2898DeriveBytes k = new Rfc2898DeriveBytes(senha, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, 1000)) {
            Esquema e = new Esquema(); e.Nome = n; e.Chave = k.GetBytes(32); e.IV = k.GetBytes(16); e.Modo = CipherMode.CBC; l.Add(e);
        }
    }
    static void Bruta(List<Esquema> l, string n, byte[] c) {
        if (c.Length == 48) {
            byte[] k = new byte[32], v = new byte[16]; Array.Copy(c, k, 32); Array.Copy(c, 32, v, 0, 16);
            Esquema x = new Esquema(); x.Nome = n + ", AES-256-CBC com IV junto da chave"; x.Chave = k; x.IV = v; x.Modo = CipherMode.CBC; l.Add(x); return;
        }
        if (c.Length != 16 && c.Length != 24 && c.Length != 32) return;
        Esquema a = new Esquema(); a.Nome = n + ", AES-CBC com IV no inicio do arquivo"; a.Chave = c; a.Modo = CipherMode.CBC; a.IVNoInicio = true; l.Add(a);
        Esquema b = new Esquema(); b.Nome = n + ", AES-CBC com IV zero"; b.Chave = c; b.IV = new byte[16]; b.Modo = CipherMode.CBC; l.Add(b);
        Esquema d = new Esquema(); d.Nome = n + ", AES-ECB"; d.Chave = c; d.IV = new byte[16]; d.Modo = CipherMode.ECB; l.Add(d);
        foreach (string f in new[] { "CTR0", "CTRI", "RC4" }) { Esquema q = new Esquema(); q.Nome = n + (f == "RC4" ? ", RC4" : f == "CTR0" ? ", AES-CTR com contador zero" : ", AES-CTR com contador no inicio do arquivo"); q.Chave = c; q.Fluxo = f; l.Add(q); }
        if (c.Length >= 16) { byte[] v = new byte[16]; Array.Copy(c, v, 16); Esquema g = new Esquema(); g.Nome = n + ", AES-CBC com IV igual a chave"; g.Chave = c; g.IV = v; g.Modo = CipherMode.CBC; l.Add(g); }
    }
    public static List<Esquema> Esquemas(byte[] bruto, string texto) {
        List<Esquema> l = new List<Esquema>();
        if (bruto != null) Bruta(l, "chave binaria", bruto);
        if (!string.IsNullOrEmpty(texto)) {
            string t = texto.Trim(); byte[] u = Encoding.UTF8.GetBytes(t);
            if (Regex.IsMatch(t, "^([0-9a-fA-F]{2})+$") && t.Length <= 96) { byte[] h = new byte[t.Length / 2]; for (int i = 0; i < h.Length; i++) h[i] = Convert.ToByte(t.Substring(i * 2, 2), 16); Bruta(l, "chave hexadecimal", h); }
            if (t.Length <= 88 && t.Length % 4 == 0) { try { Bruta(l, "chave base64", Convert.FromBase64String(t)); } catch { } }
            Bruta(l, "chave em texto", u);
            Pbk(l, "senha no padrao HiddenTear", Hash(SHA256.Create(), u));
            if (u.Length > 0) Pbk(l, "senha no padrao EDA2", u);
            Bruta(l, "SHA-256 da senha", Hash(SHA256.Create(), u));
            Bruta(l, "MD5 da senha", Hash(MD5.Create(), u));
        }
        return l;
    }
    static SymmetricAlgorithm Alg(Esquema e, byte[] iv, PaddingMode p) {
        Aes a = Aes.Create(); a.Mode = e.Modo; a.Padding = p; a.Key = e.Chave; a.IV = iv; return a;
    }
    // Cifras de fluxo: aplica o fluxo de chave a partir do inicio.
    static void Fluxo(Esquema e, Stream a, Stream s, long max) {
        byte[] buf = new byte[65536]; int r; long tot = 0;
        if (e.Fluxo == "RC4") {
            byte[] S = new byte[256]; int i, j = 0; for (i = 0; i < 256; i++) S[i] = (byte)i;
            for (i = 0; i < 256; i++) { j = (j + S[i] + e.Chave[i % e.Chave.Length]) & 255; byte t = S[i]; S[i] = S[j]; S[j] = t; }
            i = j = 0;
            while (tot < max && (r = a.Read(buf, 0, (int)Math.Min(buf.Length, max - tot))) > 0) {
                for (int k = 0; k < r; k++) { i = (i + 1) & 255; j = (j + S[i]) & 255; byte t = S[i]; S[i] = S[j]; S[j] = t; buf[k] ^= S[(S[i] + S[j]) & 255]; }
                s.Write(buf, 0, r); tot += r;
            }
            return;
        }
        byte[] ctr = new byte[16], ks = new byte[16]; int pos = 16;
        if (e.Fluxo == "CTRI" && a.Read(ctr, 0, 16) != 16) throw new IOException();
        using (Aes x = Aes.Create()) {
            x.Mode = CipherMode.ECB; x.Padding = PaddingMode.None; x.Key = e.Chave;
            using (ICryptoTransform t = x.CreateEncryptor())
                while (tot < max && (r = a.Read(buf, 0, (int)Math.Min(buf.Length, max - tot))) > 0) {
                    for (int k = 0; k < r; k++) { if (pos == 16) { t.TransformBlock(ctr, 0, 16, ks, 0); for (int q = 15; q >= 0 && ++ctr[q] == 0; q--) { } pos = 0; } buf[k] ^= ks[pos++]; }
                    s.Write(buf, 0, r); tot += r;
                }
        }
    }
    static byte[] Inicio(Esquema e, byte[] b) {
        if (e.Fluxo.Length > 0) { try { using (MemoryStream i = new MemoryStream(b)) using (MemoryStream o = new MemoryStream()) { Fluxo(e, i, o, 64); return o.ToArray(); } } catch { return new byte[0]; } }
        if (e.Xor >= 0) { byte[] x = new byte[Math.Min(b.Length, 64)]; for (int i = 0; i < x.Length; i++) x[i] = (byte)(b[i] ^ e.Xor); return x; }
        int off = e.IVNoInicio ? 16 : 0;
        if (b.Length < off + 64) return new byte[0];
        byte[] iv = e.IV; if (e.IVNoInicio) { iv = new byte[16]; Array.Copy(b, iv, 16); }
        using (SymmetricAlgorithm a = Alg(e, iv, PaddingMode.None)) using (ICryptoTransform t = a.CreateDecryptor()) return t.TransformFinalBlock(b, off, 64);
    }
    // Escolhe o esquema que revela o cabecalho correto. So e possivel com formatos de cabecalho conhecido.
    public static Esquema Testar(string arq, string ext, List<Esquema> l) {
        if (!Formato.TemMagica(ext)) return null;
        byte[] b = Util.Ler(arq, 128);
        foreach (Esquema e in l) { byte[] r = Inicio(e, b); if (Formato.MagicaBate(r, r.Length, ext)) return e; }
        return null;
    }
    public static Esquema TestarXor(string arq, string ext) {
        List<Esquema> l = new List<Esquema>();
        for (int i = 1; i < 256; i++) { Esquema e = new Esquema(); e.Nome = "XOR de um byte"; e.Xor = i; l.Add(e); }
        return Testar(arq, ext, l);
    }
    // Decripta para "destino". Devolve true so se o resultado passar na validacao.
    // Se o preenchimento falhar, tenta de novo ignorando o rodape que muitas familias somam ao arquivo.
    public static bool Decriptar(string arq, string destino, string ext, Esquema e) {
        if (Tentar(arq, destino, ext, e, false)) return true;
        return e.Xor < 0 && e.Fluxo.Length == 0 && Formato.TemMagica(ext) && Tentar(arq, destino, ext, e, true);
    }
    static bool Tentar(string arq, string destino, string ext, Esquema e, bool semPad) {
        string tmp = destino + ".lmtmp";
        try {
            using (FileStream a = new FileStream(arq, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (FileStream s = new FileStream(tmp, FileMode.Create, FileAccess.Write)) {
                byte[] buf = new byte[1 << 20]; int r;
                if (e.Xor >= 0) { while ((r = a.Read(buf, 0, buf.Length)) > 0) { for (int i = 0; i < r; i++) buf[i] ^= (byte)e.Xor; s.Write(buf, 0, r); } }
                else if (e.Fluxo.Length > 0) Fluxo(e, a, s, long.MaxValue);
                else {
                    byte[] iv = e.IV;
                    if (e.IVNoInicio) { iv = new byte[16]; if (a.Read(iv, 0, 16) != 16) throw new IOException(); }
                    using (SymmetricAlgorithm g = Alg(e, iv, semPad ? PaddingMode.None : PaddingMode.PKCS7)) using (ICryptoTransform t = g.CreateDecryptor()) {
                        if (semPad) {
                            long falta = (a.Length - a.Position) / 16 * 16; byte[] o = new byte[buf.Length + 16];
                            while (falta > 0) { int q = (int)Math.Min(buf.Length, falta), n = 0; while (n < q && (r = a.Read(buf, n, q - n)) > 0) n += r; if (n < q) throw new IOException(); int w = t.TransformBlock(buf, 0, q, o, 0); s.Write(o, 0, w); falta -= q; }
                        } else using (CryptoStream c = new CryptoStream(a, t, CryptoStreamMode.Read)) while ((r = c.Read(buf, 0, buf.Length)) > 0) s.Write(buf, 0, r);
                    }
                }
            }
            int v = Formato.Validar(tmp, ext);
            // sem como conferir o formato: aceita so se o preenchimento bateu e o resultado nao parece cifrado
            if (v == -1) { byte[] h = Util.Ler(tmp, 65536); v = (e.Xor < 0 && !semPad && (Formato.TemMagica(ext) || !Formato.PareceCripto(h, h.Length)) && h.Length >= 256) ? 1 : 0; }
            if (v != 1 || File.Exists(destino)) { File.Delete(tmp); return false; }
            File.Move(tmp, destino); return true;
        } catch { try { File.Delete(tmp); } catch { } return false; }
    }
}

public static class Nativo {
    [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtSetInformationProcess(IntPtr h, int c, ref int v, int n);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int a, bool i, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint c);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool MoveFileEx(string a, string b, int f);
    [DllImport("dbghelp.dll", SetLastError = true)] static extern bool MiniDumpWriteDump(IntPtr h, int pid, IntPtr f, int t, IntPtr a, IntPtr b, IntPtr c);
    [StructLayout(LayoutKind.Sequential, Pack = 4)] struct INFO { public uint a; public long c, d, e; public uint v, sh, sl, n, ih, il; }
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(SafeHandle h, out INFO i);
    public static int Links(string arq) {
        try { using (FileStream f = new FileStream(arq, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { INFO i; return GetFileInformationByHandle(f.SafeFileHandle, out i) ? (int)i.n : 1; } } catch { return 1; }
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool QueryFullProcessImageName(IntPtr h, int f, StringBuilder s, ref int n);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint c);
    // Procura processos que existem mas nao aparecem na lista do Windows (rootkit).
    public static List<string> Escondidos(int[] visiveis) {
        HashSet<int> v = new HashSet<int>(visiveis); List<string> r = new List<string>();
        for (int p = 8; p < 131072; p += 4) {
            if (v.Contains(p)) continue;
            IntPtr h = OpenProcess(0x1000, false, p);
            if (h == IntPtr.Zero) continue;
            try { uint c; if (GetExitCodeProcess(h, out c) && c == 259) { StringBuilder s = new StringBuilder(1024); int n = 1024; QueryFullProcessImageName(h, 0, s, ref n); r.Add(p + "|" + s); } } finally { CloseHandle(h); }
        }
        return r;
    }
    public static bool Retomar(int pid) { IntPtr h = OpenProcess(0x0800, false, pid); if (h == IntPtr.Zero) return false; try { return NtResumeProcess(h) == 0; } finally { CloseHandle(h); } }
    [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessIoCounters(IntPtr h, [Out] ulong[] c);
    // operacoes e bytes gravados por um processo
    public static double[] Gravacoes(int pid) {
        IntPtr h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return new double[] { 0, 0 };
        try { ulong[] c = new ulong[6]; return GetProcessIoCounters(h, c) ? new double[] { c[1], c[4] } : new double[] { 0, 0 }; } finally { CloseHandle(h); }
    }
    const int TUDO = 0x1F0FFF;
    public static bool Suspender(int pid) { IntPtr h = OpenProcess(0x0800, false, pid); if (h == IntPtr.Zero) return false; try { return NtSuspendProcess(h) == 0; } finally { CloseHandle(h); } }
    // Alguns mineradores se marcam como processo critico para causar tela azul ao serem encerrados: desfaz antes.
    public static void Encerrar(int pid) {
        IntPtr h = OpenProcess(TUDO, false, pid);
        if (h == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { int z = 0; NtSetInformationProcess(h, 29, ref z, 4); if (!TerminateProcess(h, 1)) throw new Win32Exception(Marshal.GetLastWin32Error()); } finally { CloseHandle(h); }
    }
    public static void Despejar(int pid, string arq) {
        IntPtr h = OpenProcess(TUDO, false, pid);
        if (h == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { using (FileStream f = new FileStream(arq, FileMode.CreateNew)) if (!MiniDumpWriteDump(h, pid, f.SafeFileHandle.DangerousGetHandle(), 2, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error()); } finally { CloseHandle(h); }
    }
    public static bool ApagarNoReinicio(string arq) { return MoveFileEx(arq, null, 4); }
}
}
