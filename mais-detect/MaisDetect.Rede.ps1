# Mais Detect - Análise do ambiente de rede (aba "Análise da rede" do painel)
#
# Carregado pelo MaisDetect.ps1 (precisa ficar na mesma pasta). A partir desta máquina, verifica os
# outros dispositivos da rede do cliente: descobre quem está ligado (ping, portas comuns e ARP),
# testa as portas mais usadas e identifica serviços inseguros conhecidos (SMBv1, RDP sem NLA,
# Telnet, VNC sem senha, bancos sem senha, SNMP "public", painéis sem HTTPS, Windows sem suporte...).
#
# Só leitura: não tenta senhas (só os acessos anônimos/padrão que qualquer auditoria testa:
# FTP anônimo e SNMP "public") e não explora falhas. Só verifica redes privadas.
# O motor de varredura é C# e é compilado uma vez, em C:\ProgramData\MaisDetect\nativo.

$RedeFonte = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

// Mais Detect - análise do ambiente de rede (C# 5 / .NET 4.5, compila no Windows PowerShell 5.1).
// Só leitura: descobre dispositivos, portas e serviços e testa configurações inseguras conhecidas.
// Não tenta senhas, exceto os acessos anônimos/padrão que qualquer auditoria testa
// (FTP anônimo e SNMP "public"), e não explora nada.
namespace MaisDetect.Rede
{
    public class RedeLocal
    {
        public string Interface { get; set; }
        public string IP { get; set; }
        public string Mascara { get; set; }
        public int Prefixo { get; set; }
        public string Rede { get; set; }
        public string Gateway { get; set; }
        public string Dns { get; set; }
        public string MAC { get; set; }
    }

    public class Servico
    {
        public int Porta { get; set; }
        public string Nome { get; set; }
        public string Detalhe { get; set; }
    }

    public class Achado
    {
        public string Codigo { get; set; }
        public string Status { get; set; }
        public string Titulo { get; set; }
        public string Detalhe { get; set; }
        public string Recomendacao { get; set; }
        public int Porta { get; set; }
    }

    public class AchadoRede
    {
        public string Codigo { get; set; }
        public string Status { get; set; }
        public string Titulo { get; set; }
        public string Detalhe { get; set; }
        public string Recomendacao { get; set; }
        public List<string> Hosts { get; set; }
        public AchadoRede() { Hosts = new List<string>(); }
    }

    public class Dispositivo
    {
        public string IP { get; set; }
        public string Nome { get; set; }
        public string Dominio { get; set; }
        public string MAC { get; set; }
        public string Fabricante { get; set; }
        public string Tipo { get; set; }
        public string SO { get; set; }
        public string Descricao { get; set; }
        public bool RespondePing { get; set; }
        public bool EstaMaquina { get; set; }
        public bool Gateway { get; set; }
        public List<int> Portas { get; set; }
        public List<Servico> Servicos { get; set; }
        public List<Achado> Achados { get; set; }
        public int Pontuacao { get; set; }
        public string Pior { get; set; }
        // Detalhes técnicos (usados nas regras)
        public bool Smb1 { get; set; }
        public string SmbDialeto { get; set; }
        public string SmbAssinatura { get; set; }
        public string WindowsVersao { get; set; }
        public string Rdp { get; set; }
        public string Snmp { get; set; }
        public bool NetBios { get; set; }
        public bool ControladorDominio { get; set; }
        public Dispositivo()
        {
            Portas = new List<int>(); Servicos = new List<Servico>(); Achados = new List<Achado>();
            Nome = ""; Dominio = ""; MAC = ""; Fabricante = ""; Tipo = ""; SO = ""; Descricao = ""; Pior = "OK";
            SmbDialeto = ""; SmbAssinatura = ""; WindowsVersao = ""; Rdp = ""; Snmp = "";
        }
    }

    public class Resumo
    {
        public int Critico { get; set; }
        public int Alerta { get; set; }
        public int Info { get; set; }
        public int OK { get; set; }
    }

    public class Resultado
    {
        public string Versao { get; set; }
        public string Inicio { get; set; }
        public string Fim { get; set; }
        public double Segundos { get; set; }
        public bool Cancelada { get; set; }
        public string Maquina { get; set; }
        public List<string> Faixas { get; set; }
        public int EnderecosVerificados { get; set; }
        public List<RedeLocal> RedesLocais { get; set; }
        public List<Dispositivo> Dispositivos { get; set; }
        public List<AchadoRede> Achados { get; set; }
        public List<string> Avisos { get; set; }
        public Resumo Resumo { get; set; }
        public int Pontuacao { get; set; }
        public Resultado()
        {
            Faixas = new List<string>(); RedesLocais = new List<RedeLocal>(); Dispositivos = new List<Dispositivo>();
            Achados = new List<AchadoRede>(); Avisos = new List<string>(); Resumo = new Resumo();
        }
    }

    public class Opcoes
    {
        public string[] Faixas { get; set; }
        public int TempoConexao { get; set; }   // ms por tentativa de porta
        public int Paralelo { get; set; }       // conexões simultâneas
        public int HostsParalelo { get; set; }  // dispositivos analisados ao mesmo tempo
        public bool TodasPortas { get; set; }   // lista maior de portas
        public string ArquivoOui { get; set; }  // lista de fabricantes (IEEE), opcional
        public Opcoes() { TempoConexao = 700; Paralelo = 256; HostsParalelo = 12; }
    }

    public static class Analise
    {
        public const string Versao = "1.0.0";
        public const int MaxEnderecos = 4096;

        // Progresso lido pelo PowerShell enquanto a análise roda
        public static volatile string Etapa = "";
        public static volatile int Progresso = 0;
        public static volatile bool Cancelar = false;

        // ------------------------------------------------------------------ portas
        // Porta, nome, gravidade só por estar aberta (OK = só informativo, sem achado)
        static readonly object[][] PortasConhecidas = new object[][] {
            new object[] { 21, "FTP", "Alerta" }, new object[] { 22, "SSH", "OK" }, new object[] { 23, "Telnet", "Critico" },
            new object[] { 25, "SMTP", "OK" }, new object[] { 53, "DNS", "OK" }, new object[] { 80, "HTTP", "OK" },
            new object[] { 81, "HTTP", "OK" }, new object[] { 88, "Kerberos", "OK" }, new object[] { 102, "Siemens S7", "Alerta" },
            new object[] { 110, "POP3", "OK" }, new object[] { 111, "RPCbind (NFS)", "Alerta" }, new object[] { 135, "RPC do Windows", "OK" },
            new object[] { 139, "NetBIOS", "OK" }, new object[] { 143, "IMAP", "OK" }, new object[] { 389, "LDAP", "OK" },
            new object[] { 443, "HTTPS", "OK" }, new object[] { 445, "SMB (compartilhamento)", "OK" }, new object[] { 502, "Modbus (industrial)", "Alerta" },
            new object[] { 512, "rexec", "Critico" }, new object[] { 513, "rlogin", "Critico" }, new object[] { 514, "rsh", "Critico" },
            new object[] { 515, "Impressão (LPD)", "OK" }, new object[] { 548, "AFP (Apple)", "OK" }, new object[] { 554, "RTSP (câmera)", "OK" },
            new object[] { 587, "SMTP", "OK" }, new object[] { 631, "Impressão (IPP)", "OK" }, new object[] { 636, "LDAPS", "OK" },
            new object[] { 873, "rsync", "Alerta" }, new object[] { 993, "IMAPS", "OK" }, new object[] { 995, "POP3S", "OK" },
            new object[] { 1080, "Proxy SOCKS", "Alerta" }, new object[] { 1433, "SQL Server", "Alerta" }, new object[] { 1521, "Oracle", "Alerta" },
            new object[] { 1723, "VPN PPTP", "Alerta" }, new object[] { 1883, "MQTT", "Alerta" }, new object[] { 2049, "NFS", "Alerta" },
            new object[] { 2375, "Docker sem TLS", "Critico" }, new object[] { 3306, "MySQL/MariaDB", "Alerta" }, new object[] { 3389, "Área de Trabalho Remota (RDP)", "OK" },
            new object[] { 4899, "Radmin", "Alerta" }, new object[] { 5000, "HTTP/UPnP", "OK" }, new object[] { 5001, "HTTPS", "OK" },
            new object[] { 5432, "PostgreSQL", "Alerta" }, new object[] { 5555, "Depuração Android (ADB)", "Critico" }, new object[] { 5800, "VNC web", "Alerta" },
            new object[] { 5900, "VNC", "Alerta" }, new object[] { 5901, "VNC", "Alerta" }, new object[] { 5985, "WinRM (HTTP)", "OK" },
            new object[] { 5986, "WinRM (HTTPS)", "OK" }, new object[] { 6000, "X11", "Alerta" }, new object[] { 6379, "Redis", "Alerta" },
            new object[] { 7547, "TR-069 (operadora)", "Alerta" }, new object[] { 8000, "HTTP", "OK" }, new object[] { 8006, "Proxmox", "OK" },
            new object[] { 8008, "HTTP", "OK" }, new object[] { 8080, "HTTP", "OK" }, new object[] { 8081, "HTTP", "OK" },
            new object[] { 8291, "MikroTik Winbox", "Alerta" }, new object[] { 8443, "HTTPS", "OK" }, new object[] { 8888, "HTTP", "OK" },
            new object[] { 9100, "Impressão (JetDirect)", "OK" }, new object[] { 9200, "Elasticsearch", "Alerta" }, new object[] { 9443, "HTTPS", "OK" },
            new object[] { 10000, "Webmin", "Alerta" }, new object[] { 11211, "Memcached", "Alerta" }, new object[] { 27017, "MongoDB", "Alerta" },
            new object[] { 34567, "DVR (XMEye)", "Critico" }, new object[] { 37777, "DVR Dahua/Intelbras", "Alerta" }, new object[] { 47808, "BACnet (predial)", "Alerta" }
        };
        static readonly int[] PortasExtras = new int[] { 20, 69, 119, 123, 179, 199, 389, 427, 464, 593, 623, 990, 1194, 1900, 2000, 2082, 2083, 2086, 2222, 2323, 3000, 3128, 3268, 3269, 3690, 4000, 4443, 4444, 4786, 5060, 5061, 5353, 5601, 5672, 5984, 6443, 7001, 7070, 8001, 8009, 8090, 8181, 8200, 8834, 9000, 9001, 9090, 9091, 9300, 9999, 10443, 15672, 16992, 16993, 20000, 25565, 32400, 49152, 50000, 61616 };
        // Portas para achar dispositivos que não respondem ao ping (firewall do Windows bloqueia ping)
        static readonly int[] PortasDescoberta = new int[] { 445, 135, 139, 80, 443, 22, 3389, 8080, 554, 9100, 53, 23, 5900, 62078 };
        static readonly int[] PortasWeb = new int[] { 80, 81, 443, 5000, 5001, 8000, 8006, 8008, 8080, 8081, 8443, 8888, 9200, 9443, 10000, 5985, 4443, 10443, 9090, 3000, 8090, 7070, 8001 };
        static readonly int[] PortasTls = new int[] { 443, 5001, 8006, 8443, 9443, 4443, 10443, 5986, 636, 993, 995, 10000 };

        static string NomePorta(int p)
        {
            foreach (object[] x in PortasConhecidas) if ((int)x[0] == p) return (string)x[1];
            switch (p)
            {
                case 161: return "SNMP";
                case 3268: case 3269: return "Catálogo global (AD)";
                case 464: return "Kerberos (senha)";
                case 593: return "RPC sobre HTTP";
                case 623: return "IPMI";
                case 1900: return "UPnP";
                case 3128: return "Proxy";
                case 5060: case 5061: return "SIP (telefonia)";
                case 16992: case 16993: return "Intel AMT";
                case 62078: return "Apple iOS";
                case 8834: return "Nessus";
                case 9090: return "HTTP";
                case 32400: return "Plex";
                default: return "Porta " + p;
            }
        }

        static string GravidadePorta(int p)
        {
            foreach (object[] x in PortasConhecidas) if ((int)x[0] == p) return (string)x[2];
            return "OK";
        }

        public static int[] ListaPortas(bool todas)
        {
            var l = new List<int>();
            foreach (object[] x in PortasConhecidas) l.Add((int)x[0]);
            if (todas) foreach (int p in PortasExtras) if (!l.Contains(p)) l.Add(p);
            if (!l.Contains(62078)) l.Add(62078);
            l.Sort();
            return l.ToArray();
        }

        // ------------------------------------------------------------------ endereços
        public static uint ParaNum(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }
        public static IPAddress ParaIp(uint n)
        {
            return new IPAddress(new byte[] { (byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n });
        }
        public static bool Privado(uint n)
        {
            uint a = n >> 24, b = (n >> 16) & 255;
            return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b <= 127);
        }

        // Aceita: 192.168.0.0/24, 192.168.0.10-50, 192.168.0.10-192.168.0.50, 192.168.0.7
        public static List<uint> Expandir(string faixa, List<string> avisos)
        {
            var r = new List<uint>();
            string f = (faixa ?? "").Trim();
            if (f.Length == 0) return r;
            uint ini, fim;
            try
            {
                if (f.Contains("/"))
                {
                    string[] p = f.Split('/');
                    int pre = int.Parse(p[1].Trim(), CultureInfo.InvariantCulture);
                    if (pre < 16 || pre > 32) { avisos.Add("Faixa " + f + " ignorada: use de /16 a /32."); return r; }
                    uint baseN = ParaNum(IPAddress.Parse(p[0].Trim()));
                    uint mask = pre == 0 ? 0 : 0xFFFFFFFFu << (32 - pre);
                    ini = baseN & mask; fim = ini | ~mask;
                    if (pre <= 30) { ini++; fim--; }
                }
                else if (f.Contains("-"))
                {
                    string[] p = f.Split('-');
                    ini = ParaNum(IPAddress.Parse(p[0].Trim()));
                    string b = p[1].Trim();
                    if (b.Contains(".")) fim = ParaNum(IPAddress.Parse(b));
                    else fim = (ini & 0xFFFFFF00u) | uint.Parse(b, CultureInfo.InvariantCulture);
                }
                else { ini = fim = ParaNum(IPAddress.Parse(f)); }
            }
            catch { avisos.Add("Faixa inválida ignorada: " + f); return r; }
            if (fim < ini) { uint t = ini; ini = fim; fim = t; }
            if (fim - ini >= MaxEnderecos) { avisos.Add("Faixa " + f + " é grande demais (máximo " + MaxEnderecos + " endereços por análise)."); return r; }
            int fora = 0;
            for (uint n = ini; n <= fim; n++)
            {
                if (Privado(n)) r.Add(n); else fora++;
                if (n == uint.MaxValue) break;
            }
            if (fora > 0) avisos.Add("Faixa " + f + ": " + fora + " endereço(s) fora da rede interna foram ignorados. A análise só verifica redes privadas (10.x, 172.16-31.x, 192.168.x, 100.64-127.x).");
            return r;
        }

        static int ContarBits(uint m) { int c = 0; while (m != 0) { c += (int)(m & 1); m >>= 1; } return c; }

        public static List<RedeLocal> RedesLocais()
        {
            var l = new List<RedeLocal>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    IPInterfaceProperties pr;
                    try { pr = ni.GetIPProperties(); } catch { continue; }
                    string gw = "";
                    foreach (GatewayIPAddressInformation g in pr.GatewayAddresses)
                        if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) { gw = g.Address.ToString(); break; }
                    var dns = new List<string>();
                    foreach (IPAddress d in pr.DnsAddresses) if (d.AddressFamily == AddressFamily.InterNetwork) dns.Add(d.ToString());
                    string mac = "";
                    try { mac = FormatarMac(ni.GetPhysicalAddress().GetAddressBytes()); } catch { }
                    foreach (UnicastIPAddressInformation u in pr.UnicastAddresses)
                    {
                        if (u.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        uint n = ParaNum(u.Address);
                        if ((n >> 24) == 127 || (n >> 16) == 0xA9FE) continue;
                        uint m = 0;
                        try { if (u.IPv4Mask != null) m = ParaNum(u.IPv4Mask); } catch { }
                        int pre = ContarBits(m);
                        if (pre == 0) { pre = 24; m = 0xFFFFFF00u; }
                        var r = new RedeLocal();
                        r.Interface = ni.Name; r.IP = u.Address.ToString(); r.Mascara = ParaIp(m).ToString(); r.Prefixo = pre;
                        r.Rede = ParaIp(n & m).ToString() + "/" + pre; r.Gateway = gw; r.Dns = string.Join(", ", dns.ToArray()); r.MAC = mac;
                        l.Add(r);
                    }
                }
            }
            catch { }
            return l;
        }

        // Faixas sugeridas: as redes privadas desta máquina. Redes maiores que /22 viram a /24 desta máquina.
        public static List<string> FaixasSugeridas(List<string> avisos)
        {
            var r = new List<string>();
            foreach (RedeLocal x in RedesLocais())
            {
                uint n = ParaNum(IPAddress.Parse(x.IP));
                if (!Privado(n)) continue;
                string f = x.Rede;
                if (x.Prefixo < 22)
                {
                    f = ParaIp(n & 0xFFFFFF00u).ToString() + "/24";
                    if (avisos != null) avisos.Add("A rede " + x.Rede + " (" + x.Interface + ") é grande; sugeri só a /24 desta máquina (" + f + "). Acrescente outras faixas se quiser.");
                }
                if (!r.Contains(f)) r.Add(f);
            }
            return r;
        }

        public static string FormatarMac(byte[] b)
        {
            if (b == null || b.Length < 6) return "";
            var sb = new StringBuilder();
            for (int i = 0; i < 6; i++) { if (i > 0) sb.Append(':'); sb.Append(b[i].ToString("X2")); }
            string s = sb.ToString();
            return s == "00:00:00:00:00:00" ? "" : s;
        }

        // ------------------------------------------------------------------ ARP (Windows)
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        static extern int SendARP(int destIp, int srcIp, byte[] mac, ref int len);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern int GetIpNetTable(IntPtr tabela, ref int tamanho, bool ordenar);

        static int IpInt(uint n)
        {
            return BitConverter.ToInt32(ParaIp(n).GetAddressBytes(), 0);
        }

        static string MacArp(uint n)
        {
            try
            {
                byte[] mac = new byte[6]; int len = 6;
                if (SendARP(IpInt(n), 0, mac, ref len) == 0 && len >= 6) return FormatarMac(mac);
            }
            catch { }
            return "";
        }

        // Tabela ARP do Windows: IP -> MAC (dinâmicos)
        public static Dictionary<uint, string> TabelaArp()
        {
            var d = new Dictionary<uint, string>();
            try
            {
                int tam = 0;
                GetIpNetTable(IntPtr.Zero, ref tam, false);
                if (tam <= 0) return d;
                IntPtr buf = Marshal.AllocHGlobal(tam);
                try
                {
                    if (GetIpNetTable(buf, ref tam, false) != 0) return d;
                    int qtd = Marshal.ReadInt32(buf);
                    IntPtr p = new IntPtr(buf.ToInt64() + 4);
                    for (int i = 0; i < qtd; i++)
                    {
                        // MIB_IPNETROW: dwIndex(4) dwPhysAddrLen(4) bPhysAddr(8) dwAddr(4) dwType(4)
                        int lenMac = Marshal.ReadInt32(p, 4);
                        byte[] mac = new byte[6];
                        for (int k = 0; k < 6; k++) mac[k] = Marshal.ReadByte(p, 8 + k);
                        int addr = Marshal.ReadInt32(p, 16);
                        int tipo = Marshal.ReadInt32(p, 20);
                        byte[] ab = BitConverter.GetBytes(addr);
                        uint n = ParaNum(new IPAddress(ab));
                        // tipo 3 = dinâmico, 4 = estático; 2 = inválido
                        if (lenMac >= 6 && (tipo == 3 || tipo == 4) && mac[0] != 0xFF && !(mac[0] == 0x01 && mac[1] == 0x00 && mac[2] == 0x5E))
                        {
                            string m = FormatarMac(mac);
                            if (m.Length > 0) d[n] = m;
                        }
                        p = new IntPtr(p.ToInt64() + 24);
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            catch { }
            return d;
        }

        // ------------------------------------------------------------------ descoberta
        public static List<uint> Ping(List<uint> alvos, int timeout)
        {
            var vivos = new List<uint>();
            for (int i = 0; i < alvos.Count && !Cancelar; i += 128)
            {
                var tarefas = new List<Task<PingReply>>();
                var ips = new List<uint>();
                var pings = new List<System.Net.NetworkInformation.Ping>();
                for (int k = i; k < Math.Min(alvos.Count, i + 128); k++)
                {
                    try
                    {
                        var p = new System.Net.NetworkInformation.Ping();
                        pings.Add(p);
                        tarefas.Add(p.SendPingAsync(ParaIp(alvos[k]), timeout));
                        ips.Add(alvos[k]);
                    }
                    catch { }
                }
                try { Task.WaitAll(tarefas.ToArray(), timeout + 1500); } catch { }
                for (int k = 0; k < tarefas.Count; k++)
                {
                    try
                    {
                        if (tarefas[k].Status == TaskStatus.RanToCompletion && tarefas[k].Result.Status == IPStatus.Success) vivos.Add(ips[k]);
                    }
                    catch { }
                }
                foreach (var p in pings) { try { p.Dispose(); } catch { } }
            }
            return vivos;
        }

        // Testa muitas portas ao mesmo tempo. Devolve os pares abertos (ip, porta).
        public static List<KeyValuePair<uint, int>> TcpAbertas(List<KeyValuePair<uint, int>> pares, int timeout, int paralelo)
        {
            var abertas = new List<KeyValuePair<uint, int>>();
            for (int i = 0; i < pares.Count && !Cancelar; i += paralelo)
            {
                int fim = Math.Min(pares.Count, i + paralelo);
                var socks = new Socket[fim - i];
                var ars = new IAsyncResult[fim - i];
                for (int k = i; k < fim; k++)
                {
                    try
                    {
                        var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                        socks[k - i] = s;
                        ars[k - i] = s.BeginConnect(new IPEndPoint(ParaIp(pares[k].Key), pares[k].Value), null, null);
                    }
                    catch { }
                }
                DateTime limite = DateTime.UtcNow.AddMilliseconds(timeout);
                while (DateTime.UtcNow < limite)
                {
                    bool todos = true;
                    foreach (var ar in ars) if (ar != null && !ar.IsCompleted) { todos = false; break; }
                    if (todos) break;
                    Thread.Sleep(15);
                }
                for (int k = 0; k < socks.Length; k++)
                {
                    var s = socks[k];
                    if (s == null) continue;
                    try
                    {
                        if (ars[k] != null && ars[k].IsCompleted)
                        {
                            s.EndConnect(ars[k]);
                            if (s.Connected) abertas.Add(pares[i + k]);
                        }
                    }
                    catch { }
                    try { s.LingerState = new LingerOption(true, 0); } catch { }
                    try { s.Close(); } catch { }
                }
            }
            return abertas;
        }

        // ------------------------------------------------------------------ utilidades de socket
        static Socket Abrir(string ip, int porta, int timeout)
        {
            var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                var ar = s.BeginConnect(new IPEndPoint(IPAddress.Parse(ip), porta), null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeout) || !ar.IsCompleted) { s.Close(); return null; }
                s.EndConnect(ar);
                s.ReceiveTimeout = timeout + 1500; s.SendTimeout = timeout + 1500; s.NoDelay = true;
                return s;
            }
            catch { try { s.Close(); } catch { } return null; }
        }

        static void Fechar(Socket s)
        {
            if (s == null) return;
            try { s.LingerState = new LingerOption(true, 0); } catch { }
            try { s.Close(); } catch { }
        }

        static byte[] LerN(Stream st, int n)
        {
            byte[] b = new byte[n]; int lidos = 0;
            while (lidos < n)
            {
                int r = st.Read(b, lidos, n - lidos);
                if (r <= 0) break;
                lidos += r;
            }
            if (lidos < n) { byte[] c = new byte[lidos]; Array.Copy(b, c, lidos); return c; }
            return b;
        }

        // Lê o que chegar até fechar, até max bytes ou até o tempo acabar
        static byte[] LerTudo(Stream st, int max, int timeoutTotal)
        {
            var ms = new MemoryStream();
            byte[] b = new byte[8192];
            DateTime limite = DateTime.UtcNow.AddMilliseconds(timeoutTotal);
            try
            {
                while (ms.Length < max && DateTime.UtcNow < limite)
                {
                    int r = st.Read(b, 0, b.Length);
                    if (r <= 0) break;
                    ms.Write(b, 0, r);
                }
            }
            catch { }
            return ms.ToArray();
        }

        static string LerLinha(Socket s, int max)
        {
            try
            {
                byte[] b = new byte[max];
                int r = s.Receive(b);
                if (r <= 0) return "";
                return Encoding.GetEncoding(28591).GetString(b, 0, r);
            }
            catch { return ""; }
        }

        static string Limpar(string s, int max)
        {
            if (s == null) return "";
            var sb = new StringBuilder();
            foreach (char c in s) { if (c >= 32 && c < 127) sb.Append(c); else if (c == '\r' || c == '\n' || c == '\t') sb.Append(' '); }
            string t = Regex.Replace(sb.ToString(), @"\s+", " ").Trim();
            return t.Length > max ? t.Substring(0, max) : t;
        }

        static ushort U16(byte[] b, int o) { return (ushort)(b[o] | (b[o + 1] << 8)); }
        static uint U32(byte[] b, int o) { return (uint)(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)); }

        // ------------------------------------------------------------------ NetBIOS (UDP 137)
        public class InfoNetBios { public string Nome = ""; public string Grupo = ""; public string Mac = ""; public bool ControladorDominio; public bool Servidor; }

        static byte[] PacoteNbStat(ushort id)
        {
            var b = new List<byte>();
            b.Add((byte)(id >> 8)); b.Add((byte)id);
            b.AddRange(new byte[] { 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
            b.Add(0x20);
            byte[] nome = new byte[16]; nome[0] = (byte)'*';
            foreach (byte c in nome) { b.Add((byte)('A' + (c >> 4))); b.Add((byte)('A' + (c & 0x0F))); }
            b.Add(0x00);
            b.AddRange(new byte[] { 0x00, 0x21, 0x00, 0x01 });
            return b.ToArray();
        }

        public static InfoNetBios LerNbStat(byte[] r)
        {
            if (r == null || r.Length < 57) return null;
            int o = 12;
            // nome (pode ser ponteiro 0xC0)
            if ((r[o] & 0xC0) == 0xC0) o += 2;
            else { while (o < r.Length && r[o] != 0) o += r[o] + 1; o++; }
            o += 2 + 2 + 4 + 2; // tipo, classe, ttl, rdlength
            if (o >= r.Length) return null;
            int qtd = r[o]; o++;
            var info = new InfoNetBios();
            for (int i = 0; i < qtd && o + 18 <= r.Length; i++, o += 18)
            {
                string nome = Encoding.ASCII.GetString(r, o, 15).TrimEnd(' ', '\0');
                byte suf = r[o + 15];
                bool grupo = (r[o + 16] & 0x80) != 0;
                if (suf == 0x00 && !grupo && info.Nome.Length == 0) info.Nome = nome;
                if (suf == 0x00 && grupo && info.Grupo.Length == 0) info.Grupo = nome;
                if (suf == 0x1C && grupo) info.ControladorDominio = true;
                if (suf == 0x20) info.Servidor = true;
            }
            if (o + 6 <= r.Length)
            {
                byte[] mac = new byte[6]; Array.Copy(r, o, mac, 0, 6);
                info.Mac = FormatarMac(mac);
            }
            return info;
        }

        // Envia para todos e coleta respostas durante "espera" ms
        static Dictionary<uint, byte[]> Udp(List<uint> alvos, int porta, Func<uint, byte[]> pacote, int espera)
        {
            var resp = new Dictionary<uint, byte[]>();
            using (var u = new UdpClient(0))
            {
                foreach (uint n in alvos)
                {
                    try { byte[] p = pacote(n); u.Send(p, p.Length, new IPEndPoint(ParaIp(n), porta)); } catch { }
                    Thread.Sleep(2);
                }
                DateTime limite = DateTime.UtcNow.AddMilliseconds(espera);
                u.Client.ReceiveTimeout = 250;
                while (DateTime.UtcNow < limite && !Cancelar)
                {
                    try
                    {
                        IPEndPoint de = new IPEndPoint(IPAddress.Any, 0);
                        byte[] r = u.Receive(ref de);
                        if (de.Port == porta && de.AddressFamily == AddressFamily.InterNetwork) { uint n = ParaNum(de.Address); if (!resp.ContainsKey(n)) resp[n] = r; }
                    }
                    catch (SocketException) { }
                    catch (ObjectDisposedException) { break; }
                }
            }
            return resp;
        }

        // ------------------------------------------------------------------ SNMP v1 (UDP 161, comunidade "public")
        static byte[] Tlv(byte tag, byte[] v)
        {
            var b = new List<byte>(); b.Add(tag);
            if (v.Length < 128) b.Add((byte)v.Length);
            else if (v.Length < 256) { b.Add(0x81); b.Add((byte)v.Length); }
            else { b.Add(0x82); b.Add((byte)(v.Length >> 8)); b.Add((byte)v.Length); }
            b.AddRange(v); return b.ToArray();
        }
        static byte[] Junta(params byte[][] p) { var b = new List<byte>(); foreach (var x in p) b.AddRange(x); return b.ToArray(); }

        public static byte[] PacoteSnmp(string comunidade, int id)
        {
            byte[] sysDescr = new byte[] { 0x2B, 6, 1, 2, 1, 1, 1, 0 };
            byte[] sysName = new byte[] { 0x2B, 6, 1, 2, 1, 1, 5, 0 };
            byte[] nulo = new byte[] { 0x05, 0x00 };
            byte[] vb = Tlv(0x30, Junta(Tlv(0x30, Junta(Tlv(0x06, sysDescr), nulo)), Tlv(0x30, Junta(Tlv(0x06, sysName), nulo))));
            byte[] idb = new byte[] { (byte)(id >> 24), (byte)(id >> 16), (byte)(id >> 8), (byte)id };
            byte[] pdu = Tlv(0xA0, Junta(Tlv(0x02, idb), Tlv(0x02, new byte[] { 0 }), Tlv(0x02, new byte[] { 0 }), vb));
            return Tlv(0x30, Junta(Tlv(0x02, new byte[] { 0 }), Tlv(0x04, Encoding.ASCII.GetBytes(comunidade)), pdu));
        }

        static bool LerTlv(byte[] b, ref int o, out byte tag, out int ini, out int len)
        {
            tag = 0; ini = 0; len = 0;
            if (o + 2 > b.Length) return false;
            tag = b[o++];
            int l = b[o++];
            if ((l & 0x80) != 0)
            {
                int nb = l & 0x7F; l = 0;
                if (nb > 3 || o + nb > b.Length) return false;
                for (int i = 0; i < nb; i++) l = (l << 8) | b[o++];
            }
            if (o + l > b.Length) return false;
            ini = o; len = l; o += l;
            return true;
        }

        // Devolve sysDescr | sysName, ou null se não respondeu de forma válida
        public static string[] LerSnmp(byte[] b)
        {
            try
            {
                int o = 0; byte t; int ini, len;
                if (!LerTlv(b, ref o, out t, out ini, out len) || t != 0x30) return null;
                o = ini;
                if (!LerTlv(b, ref o, out t, out ini, out len) || t != 0x02) return null; // versão
                if (!LerTlv(b, ref o, out t, out ini, out len) || t != 0x04) return null; // comunidade
                if (!LerTlv(b, ref o, out t, out ini, out len) || t != 0xA2) return null; // GetResponse
                o = ini;
                LerTlv(b, ref o, out t, out ini, out len); // id
                LerTlv(b, ref o, out t, out ini, out len); // erro
                LerTlv(b, ref o, out t, out ini, out len); // índice
                if (!LerTlv(b, ref o, out t, out ini, out len) || t != 0x30) return new string[] { "", "" };
                int fimVb = ini + len; o = ini;
                var vals = new List<string>();
                while (o < fimVb)
                {
                    if (!LerTlv(b, ref o, out t, out ini, out len) || t != 0x30) break;
                    int o2 = ini;
                    byte t2; int i2, l2;
                    LerTlv(b, ref o2, out t2, out i2, out l2); // OID
                    if (LerTlv(b, ref o2, out t2, out i2, out l2) && t2 == 0x04) vals.Add(Encoding.UTF8.GetString(b, i2, l2)); else vals.Add("");
                }
                while (vals.Count < 2) vals.Add("");
                return new string[] { Limpar(vals[0], 200), Limpar(vals[1], 80) };
            }
            catch { return null; }
        }

        // ------------------------------------------------------------------ SMB
        static byte[] ComNetBios(byte[] smb)
        {
            byte[] b = new byte[smb.Length + 4];
            b[0] = 0; b[1] = (byte)(smb.Length >> 16); b[2] = (byte)(smb.Length >> 8); b[3] = (byte)smb.Length;
            Array.Copy(smb, 0, b, 4, smb.Length);
            return b;
        }

        static byte[] LerSmb(Stream st)
        {
            byte[] h = LerN(st, 4);
            if (h.Length < 4) return null;
            int len = (h[1] << 16) | (h[2] << 8) | h[3];
            if (len <= 0 || len > 1 << 20) return null;
            return LerN(st, len);
        }

        // SMBv1 ligado? Oferece só o dialeto "NT LM 0.12": quem não tem SMBv1 recusa ou fecha.
        public static bool? TestarSmb1(string ip, int timeout)
        {
            Socket s = Abrir(ip, 445, timeout);
            if (s == null) return null;
            try
            {
                var st = new NetworkStream(s, false);
                byte[] dialeto = Encoding.ASCII.GetBytes("\x02NT LM 0.12\0");
                var smb = new List<byte>();
                smb.AddRange(new byte[] { 0xFF, (byte)'S', (byte)'M', (byte)'B', 0x72, 0, 0, 0, 0, 0x18, 0x53, 0xC8 });
                smb.AddRange(new byte[12]); // PIDHigh, assinatura, reservado
                smb.AddRange(new byte[] { 0, 0, 0xFF, 0xFE, 0, 0, 0, 0 }); // TID, PID, UID, MID
                smb.Add(0); // WordCount
                smb.Add((byte)dialeto.Length); smb.Add(0);
                smb.AddRange(dialeto);
                byte[] p = ComNetBios(smb.ToArray());
                st.Write(p, 0, p.Length);
                byte[] r = LerSmb(st);
                if (r == null || r.Length < 37) return false;
                if (r[0] == 0xFF && r[1] == 'S' && r[2] == 'M' && r[3] == 'B' && r[4] == 0x72 && U32(r, 5) == 0)
                {
                    ushort idx = U16(r, 33);
                    return idx != 0xFFFF;
                }
                return false;
            }
            catch { return false; }
            finally { Fechar(s); }
        }

        static byte[] CabecalhoSmb2(ushort comando, ulong msgId)
        {
            byte[] h = new byte[64];
            h[0] = 0xFE; h[1] = (byte)'S'; h[2] = (byte)'M'; h[3] = (byte)'B';
            h[4] = 64; // StructureSize
            h[12] = (byte)comando;
            h[14] = 1; // CreditRequest
            byte[] m = BitConverter.GetBytes(msgId); Array.Copy(m, 0, h, 24, 8);
            h[32] = 0xFF; h[33] = 0xFE; // ProcessId
            return h;
        }

        public class InfoSmb
        {
            public string Dialeto = ""; public bool AssinaturaExigida; public bool Respondeu;
            public string Nome = ""; public string Dominio = ""; public string NomeDns = ""; public string DominioDns = "";
            public int VerMaior; public int VerMenor; public int Build;
        }

        static byte[] TokenNtlmNegotiate()
        {
            var n = new List<byte>();
            n.AddRange(Encoding.ASCII.GetBytes("NTLMSSP\0"));
            n.AddRange(BitConverter.GetBytes(1));
            n.AddRange(BitConverter.GetBytes(0xE2888297u));
            n.AddRange(new byte[16]); // domínio e estação vazios
            n.AddRange(new byte[] { 10, 0, 0x63, 0x45, 0, 0, 0, 15 }); // versão
            byte[] ntlm = n.ToArray();
            byte[] mech = Tlv(0x30, Tlv(0x06, new byte[] { 0x2B, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10 }));
            byte[] init = Tlv(0x30, Junta(Tlv(0xA0, mech), Tlv(0xA2, Tlv(0x04, ntlm))));
            return Tlv(0x60, Junta(Tlv(0x06, new byte[] { 0x2B, 6, 1, 5, 5, 2 }), Tlv(0xA0, init)));
        }

        public static void LerNtlmChallenge(byte[] r, InfoSmb info)
        {
            int b = -1;
            for (int i = 0; i + 8 <= r.Length; i++)
                if (r[i] == 'N' && r[i + 1] == 'T' && r[i + 2] == 'L' && r[i + 3] == 'M' && r[i + 4] == 'S' && r[i + 5] == 'S' && r[i + 6] == 'P' && r[i + 7] == 0) { b = i; break; }
            if (b < 0 || b + 56 > r.Length || U32(r, b + 8) != 2) return;
            uint flags = U32(r, b + 20);
            int tiLen = U16(r, b + 40), tiOff = (int)U32(r, b + 44);
            if ((flags & 0x02000000) != 0 && b + 56 <= r.Length)
            {
                info.VerMaior = r[b + 48]; info.VerMenor = r[b + 49]; info.Build = U16(r, b + 50);
            }
            int o = b + tiOff, fim = Math.Min(r.Length, b + tiOff + tiLen);
            while (o + 4 <= fim)
            {
                int id = U16(r, o), len = U16(r, o + 2);
                if (id == 0 || o + 4 + len > fim) break;
                string v = Encoding.Unicode.GetString(r, o + 4, len);
                if (id == 1) info.Nome = v; else if (id == 2) info.Dominio = v; else if (id == 3) info.NomeDns = v; else if (id == 4) info.DominioDns = v;
                o += 4 + len;
            }
        }

        public static InfoSmb TestarSmb2(string ip, int timeout)
        {
            var info = new InfoSmb();
            Socket s = Abrir(ip, 445, timeout);
            if (s == null) return info;
            try
            {
                var st = new NetworkStream(s, false);
                // NEGOTIATE: 2.0.2, 2.1, 3.0, 3.0.2
                var neg = new List<byte>(CabecalhoSmb2(0, 0));
                neg.AddRange(new byte[] { 36, 0, 4, 0, 1, 0, 0, 0, 0, 0, 0, 0 });
                neg.AddRange(Guid.NewGuid().ToByteArray());
                neg.AddRange(new byte[8]);
                neg.AddRange(new byte[] { 0x02, 0x02, 0x10, 0x02, 0x00, 0x03, 0x02, 0x03 });
                byte[] p = ComNetBios(neg.ToArray());
                st.Write(p, 0, p.Length);
                byte[] r = LerSmb(st);
                if (r == null || r.Length < 64 + 8 || r[0] != 0xFE || r[1] != 'S') return info;
                if (U32(r, 8) != 0) return info;
                info.Respondeu = true;
                ushort modo = U16(r, 66);
                ushort dia = U16(r, 68);
                info.AssinaturaExigida = (modo & 0x02) != 0;
                info.Dialeto = dia == 0x0202 ? "2.0.2" : dia == 0x0210 ? "2.1" : dia == 0x0300 ? "3.0" : dia == 0x0302 ? "3.0.2" : dia == 0x0311 ? "3.1.1" : "0x" + dia.ToString("X4");
                // SESSION_SETUP com NTLMSSP NEGOTIATE: o desafio traz nome, domínio e versão do Windows (sem senha)
                byte[] tok = TokenNtlmNegotiate();
                var ss = new List<byte>(CabecalhoSmb2(1, 1));
                ss.AddRange(new byte[] { 25, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0 });
                ss.AddRange(BitConverter.GetBytes((ushort)88));
                ss.AddRange(BitConverter.GetBytes((ushort)tok.Length));
                ss.AddRange(new byte[8]);
                ss.AddRange(tok);
                p = ComNetBios(ss.ToArray());
                st.Write(p, 0, p.Length);
                r = LerSmb(st);
                if (r != null) LerNtlmChallenge(r, info);
            }
            catch { }
            finally { Fechar(s); }
            return info;
        }

        public static string NomeWindows(int maior, int menor, int build)
        {
            if (maior == 5 && menor == 0) return "Windows 2000";
            if (maior == 5 && menor == 1) return "Windows XP";
            if (maior == 5 && menor == 2) return "Windows XP x64 / Server 2003";
            if (maior == 6 && menor == 0) return "Windows Vista / Server 2008";
            if (maior == 6 && menor == 1) return "Windows 7 / Server 2008 R2";
            if (maior == 6 && menor == 2) return "Windows 8 / Server 2012";
            if (maior == 6 && menor == 3) return "Windows 8.1 / Server 2012 R2";
            if (maior == 10)
            {
                if (build == 14393) return "Windows Server 2016 (ou Windows 10 1607)";
                if (build == 17763) return "Windows Server 2019 (ou Windows 10 1809)";
                if (build == 20348) return "Windows Server 2022";
                if (build == 26100) return "Windows 11 24H2 / Server 2025";
                if (build >= 26200) return "Windows 11 (25H2 ou mais novo)";
                if (build >= 22000 && build < 26100)
                {
                    string v = build == 22000 ? "21H2" : build == 22621 ? "22H2" : build == 22631 ? "23H2" : "build " + build;
                    return "Windows 11 " + v;
                }
                if (build >= 10240) return "Windows 10" + (build == 19045 ? " 22H2" : build == 19044 ? " 21H2" : "");
                return "Windows 10 / Server";
            }
            return "";
        }

        // Status do suporte da Microsoft (dez/2026). null = suportado
        public static string[] SuporteWindows(int maior, int menor, int build)
        {
            if (maior == 0) return null;
            if (maior < 6 || (maior == 6 && menor <= 3))
                return new string[] { "Critico", "Sem atualizações de segurança da Microsoft há anos (2012 R2 e 8.1 terminaram em 2023)." };
            if (maior == 10)
            {
                if (build == 14393) return new string[] { "Alerta", "Se for Windows Server 2016, o suporte termina em 12/01/2027. Se for Windows 10 1607, já está sem suporte." };
                if (build == 17763 || build == 20348 || build >= 26100) return null;
                if (build >= 22000) return new string[] { "Alerta", "Esta versão do Windows 11 não recebe mais atualizações. Atualize para a 24H2 ou mais nova." };
                if (build >= 10240) return new string[] { "Critico", "O suporte do Windows 10 terminou em 14/10/2025 (exceto ESU/LTSC)." };
            }
            return null;
        }

        // ------------------------------------------------------------------ RDP: NLA exigido?
        public static string TestarRdp(string ip, int timeout)
        {
            Socket s = Abrir(ip, 3389, timeout);
            if (s == null) return "";
            try
            {
                var st = new NetworkStream(s, false);
                // X.224 Connection Request pedindo só "RDP padrão" (sem TLS/NLA)
                byte[] p = new byte[] { 0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00 };
                st.Write(p, 0, p.Length);
                byte[] h = LerN(st, 4);
                if (h.Length < 4 || h[0] != 3) return "?";
                int len = (h[2] << 8) | h[3];
                byte[] r = LerN(st, Math.Max(0, len - 4));
                if (r.Length < 7) return "?";
                if (r.Length < 15) return "SemNegociacao"; // RDP muito antigo
                byte tipo = r[7];
                if (tipo == 0x02) return "SemNLA";   // aceitou RDP padrão: sem NLA e sem TLS
                if (tipo == 0x03)
                {
                    uint cod = U32(r, 11);
                    if (cod == 0x05) return "NLA";
                    if (cod == 0x01 || cod == 0x02) return "TLS";  // exige TLS mas não NLA
                    return "NLA";
                }
                return "?";
            }
            catch { return "?"; }
            finally { Fechar(s); }
        }

        // ------------------------------------------------------------------ VNC: tem senha?
        public static string TestarVnc(string ip, int porta, int timeout)
        {
            Socket s = Abrir(ip, porta, timeout);
            if (s == null) return "";
            try
            {
                var st = new NetworkStream(s, false);
                byte[] v = LerN(st, 12);
                string ver = Encoding.ASCII.GetString(v);
                if (!ver.StartsWith("RFB ")) return "";
                int menor = 3;
                int.TryParse(ver.Substring(8, 3), out menor);
                string resp = menor >= 8 ? "RFB 003.008\n" : menor == 7 ? "RFB 003.007\n" : "RFB 003.003\n";
                byte[] rb = Encoding.ASCII.GetBytes(resp);
                st.Write(rb, 0, rb.Length);
                if (menor < 7)
                {
                    byte[] t = LerN(st, 4);
                    if (t.Length < 4) return "?";
                    int tipo = (t[0] << 24) | (t[1] << 16) | (t[2] << 8) | t[3];
                    return tipo == 1 ? "SemSenha" : "Senha";
                }
                byte[] c = LerN(st, 1);
                if (c.Length < 1 || c[0] == 0) return "?";
                byte[] tipos = LerN(st, c[0]);
                foreach (byte x in tipos) if (x == 1) return "SemSenha";
                return "Senha";
            }
            catch { return "?"; }
            finally { Fechar(s); }
        }

        // ------------------------------------------------------------------ texto simples (Redis, Memcached, FTP, banners)
        static string Conversa(string ip, int porta, int timeout, string enviar, bool lerAntes)
        {
            Socket s = Abrir(ip, porta, timeout);
            if (s == null) return null;
            try
            {
                string antes = lerAntes ? LerLinha(s, 1024) : "";
                if (enviar != null) { byte[] b = Encoding.ASCII.GetBytes(enviar); s.Send(b); }
                string depois = enviar != null ? LerLinha(s, 2048) : "";
                return antes + depois;
            }
            catch { return null; }
            finally { Fechar(s); }
        }

        public static string Banner(string ip, int porta, int timeout)
        {
            Socket s = Abrir(ip, porta, timeout);
            if (s == null) return "";
            try { s.ReceiveTimeout = 2000; return Limpar(LerLinha(s, 512), 160); }
            finally { Fechar(s); }
        }

        public static string TestarFtpAnonimo(string ip, int timeout)
        {
            Socket s = Abrir(ip, 21, timeout);
            if (s == null) return "";
            try
            {
                s.ReceiveTimeout = 3000;
                string b = LerLinha(s, 512);
                if (!b.StartsWith("220")) return "";
                s.Send(Encoding.ASCII.GetBytes("USER anonymous\r\n"));
                string r1 = LerLinha(s, 512);
                if (r1.StartsWith("230")) return "Anonimo";
                if (!r1.StartsWith("331")) return "Fechado";
                s.Send(Encoding.ASCII.GetBytes("PASS maisdetect@exemplo.com\r\n"));
                string r2 = LerLinha(s, 512);
                try { s.Send(Encoding.ASCII.GetBytes("QUIT\r\n")); } catch { }
                return r2.StartsWith("230") ? "Anonimo" : "Fechado";
            }
            catch { return ""; }
            finally { Fechar(s); }
        }

        // ------------------------------------------------------------------ HTTP / HTTPS
        public class InfoHttp
        {
            public int Status; public string Servidor = ""; public string Titulo = ""; public string Autenticacao = ""; public string Corpo = "";
            public bool Tls; public string CertAssunto = ""; public string CertEmissor = ""; public DateTime CertValidade; public bool CertAutoassinado; public string Redireciona = "";
        }

        static bool AceitarCert(object o, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; }

        public static InfoHttp Http(string ip, int porta, bool tls, int timeout)
        {
            Socket s = Abrir(ip, porta, timeout);
            if (s == null) return null;
            var info = new InfoHttp();
            try
            {
                s.ReceiveTimeout = 4000; s.SendTimeout = 4000;
                Stream st = new NetworkStream(s, false);
                if (tls)
                {
                    var ssl = new SslStream(st, false, AceitarCert);
                    ssl.ReadTimeout = 4000; ssl.WriteTimeout = 4000;
                    ssl.AuthenticateAsClient(ip, null, (SslProtocols)(192 | 768 | 3072), false);
                    info.Tls = true;
                    if (ssl.RemoteCertificate != null)
                    {
                        var c2 = new X509Certificate2(ssl.RemoteCertificate);
                        info.CertAssunto = c2.Subject; info.CertEmissor = c2.Issuer; info.CertValidade = c2.NotAfter;
                        info.CertAutoassinado = c2.Subject == c2.Issuer;
                    }
                    st = ssl;
                }
                string req = "GET / HTTP/1.0\r\nHost: " + ip + (porta == 80 || porta == 443 ? "" : ":" + porta) + "\r\nUser-Agent: MaisDetect/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
                byte[] rb = Encoding.ASCII.GetBytes(req);
                st.Write(rb, 0, rb.Length);
                byte[] r = LerTudo(st, 65536, 5000);
                string t = Encoding.UTF8.GetString(r);
                int fimCab = t.IndexOf("\r\n\r\n");
                string cab = fimCab >= 0 ? t.Substring(0, fimCab) : t;
                string corpo = fimCab >= 0 ? t.Substring(fimCab + 4) : "";
                var m = Regex.Match(cab, @"^HTTP/\d\.\d\s+(\d{3})");
                if (!m.Success) return tls ? info : null;
                info.Status = int.Parse(m.Groups[1].Value);
                m = Regex.Match(cab, @"(?im)^Server:\s*(.+)$"); if (m.Success) info.Servidor = Limpar(m.Groups[1].Value, 100);
                m = Regex.Match(cab, @"(?im)^WWW-Authenticate:\s*(.+)$"); if (m.Success) info.Autenticacao = Limpar(m.Groups[1].Value, 100);
                m = Regex.Match(cab, @"(?im)^Location:\s*(.+)$"); if (m.Success) info.Redireciona = Limpar(m.Groups[1].Value, 160);
                m = Regex.Match(corpo, @"(?is)<title[^>]*>(.*?)</title>"); if (m.Success) info.Titulo = Limpar(WebUtilityDecode(m.Groups[1].Value), 120);
                info.Corpo = corpo.Length > 6000 ? corpo.Substring(0, 6000) : corpo;
            }
            catch { if (info.Status == 0 && !info.Tls) return null; }
            finally { Fechar(s); }
            return info;
        }

        static string WebUtilityDecode(string s) { try { return WebUtility.HtmlDecode(s); } catch { return s; } }

        // ------------------------------------------------------------------ fabricantes (OUI)
        static Dictionary<string, string> oui;
        static readonly string[][] OuiEmbutido = new string[][] {
            new string[] { "00:50:56", "VMware" }, new string[] { "00:0C:29", "VMware" }, new string[] { "00:05:69", "VMware" },
            new string[] { "00:15:5D", "Microsoft (Hyper-V)" }, new string[] { "08:00:27", "VirtualBox" }, new string[] { "52:54:00", "QEMU/KVM" },
            new string[] { "00:1C:42", "Parallels" }, new string[] { "B8:27:EB", "Raspberry Pi" }, new string[] { "DC:A6:32", "Raspberry Pi" },
            new string[] { "E4:5F:01", "Raspberry Pi" }, new string[] { "00:16:3E", "Xen" }
        };

        public static void CarregarOui(string arquivo)
        {
            var d = new Dictionary<string, string>();
            foreach (var x in OuiEmbutido) d[x[0]] = x[1];
            try
            {
                if (!string.IsNullOrEmpty(arquivo) && File.Exists(arquivo))
                {
                    // Formato IEEE oui.csv: Registry,Assignment,Organization Name,Organization Address
                    foreach (string linha in File.ReadAllLines(arquivo))
                    {
                        if (linha.Length < 12 || !linha.StartsWith("MA-L")) continue;
                        string hex = linha.Substring(5, 6);
                        string resto = linha.Substring(12);
                        string nome;
                        if (resto.StartsWith("\"")) { int f = resto.IndexOf('"', 1); nome = f > 0 ? resto.Substring(1, f - 1) : resto; }
                        else { int f = resto.IndexOf(','); nome = f > 0 ? resto.Substring(0, f) : resto; }
                        string chave = hex.Substring(0, 2) + ":" + hex.Substring(2, 2) + ":" + hex.Substring(4, 2);
                        d[chave.ToUpperInvariant()] = nome.Trim();
                    }
                }
            }
            catch { }
            oui = d;
        }

        public static string Fabricante(string mac)
        {
            if (string.IsNullOrEmpty(mac) || mac.Length < 8) return "";
            byte b0 = byte.Parse(mac.Substring(0, 2), NumberStyles.HexNumber);
            if ((b0 & 0x02) != 0) return "MAC aleatório (celular ou notebook com privacidade ligada)";
            if (oui == null) CarregarOui(null);
            string f;
            return oui.TryGetValue(mac.Substring(0, 8).ToUpperInvariant(), out f) ? f : "";
        }

        // ------------------------------------------------------------------ análise de um dispositivo
        static void Achar(Dispositivo d, string codigo, string status, string titulo, string detalhe, string rec, int porta)
        {
            var a = new Achado(); a.Codigo = codigo; a.Status = status; a.Titulo = titulo; a.Detalhe = detalhe; a.Recomendacao = rec; a.Porta = porta;
            d.Achados.Add(a);
        }

        static bool Tem(Dispositivo d, int p) { return d.Portas.Contains(p); }

        static bool Contem(string s, params string[] chaves)
        {
            if (string.IsNullOrEmpty(s)) return false;
            string t = s.ToLowerInvariant();
            foreach (string k in chaves) if (t.Contains(k)) return true;
            return false;
        }

        static void AddServico(Dispositivo d, int porta, string detalhe)
        {
            foreach (var x in d.Servicos) if (x.Porta == porta) { if (!string.IsNullOrEmpty(detalhe)) x.Detalhe = string.IsNullOrEmpty(x.Detalhe) ? detalhe : x.Detalhe + " · " + detalhe; return; }
            var s = new Servico(); s.Porta = porta; s.Nome = NomePorta(porta); s.Detalhe = detalhe ?? ""; d.Servicos.Add(s);
        }

        public static void AnalisarDispositivo(Dispositivo d, int timeout)
        {
            string ip = d.IP;
            int to = Math.Max(timeout, 1200);
            foreach (int p in d.Portas) AddServico(d, p, "");
            var textos = new StringBuilder(); // tudo que ajuda a identificar o aparelho

            // ---- SMB
            if (Tem(d, 445) && !Cancelar)
            {
                var smb = TestarSmb2(ip, to);
                bool? s1 = TestarSmb1(ip, to);
                d.Smb1 = s1 == true;
                if (smb.Respondeu)
                {
                    d.SmbDialeto = smb.Dialeto;
                    d.SmbAssinatura = smb.AssinaturaExigida ? "Exigida" : "Não exigida";
                    AddServico(d, 445, "SMB " + smb.Dialeto + ", assinatura " + d.SmbAssinatura.ToLowerInvariant());
                }
                if (smb.Nome.Length > 0 && d.Nome.Length == 0) d.Nome = smb.Nome;
                if (smb.NomeDns.Length > 0 && d.Nome.Length == 0) d.Nome = smb.NomeDns;
                // Máquina fora de domínio responde o próprio nome como domínio
                if (smb.DominioDns.Length > 0 && !string.Equals(smb.DominioDns, smb.NomeDns, StringComparison.OrdinalIgnoreCase) && !string.Equals(smb.DominioDns, smb.Nome, StringComparison.OrdinalIgnoreCase)) d.Dominio = smb.DominioDns;
                else if (smb.Dominio.Length > 0 && !string.Equals(smb.Dominio, smb.Nome, StringComparison.OrdinalIgnoreCase)) d.Dominio = smb.Dominio;
                if (smb.VerMaior > 0)
                {
                    string nome = NomeWindows(smb.VerMaior, smb.VerMenor, smb.Build);
                    d.WindowsVersao = smb.VerMaior + "." + smb.VerMenor + "." + smb.Build;
                    // Samba responde 6.1 build 0
                    if (smb.Build == 0) nome = "";
                    if (nome.Length > 0)
                    {
                        d.SO = nome + " (build " + smb.Build + ")";
                        string[] sup = SuporteWindows(smb.VerMaior, smb.VerMenor, smb.Build);
                        if (sup != null) Achar(d, "WindowsSemSuporte", sup[0], "Windows sem suporte: " + nome, sup[1], "Atualize ou substitua. Enquanto isso, isole na rede e restrinja o acesso.", 445);
                    }
                }
                if (d.Smb1) Achar(d, "Smb1", "Critico", "SMBv1 ligado", "O SMBv1 é o protocolo explorado pelo WannaCry e pelo NotPetya (EternalBlue).", "Desligue o SMBv1 (no Windows: Correções do Mais Detect, ou Disable-WindowsOptionalFeature SMB1Protocol).", 445);
                if (smb.Respondeu && smb.Dialeto == "2.0.2") Achar(d, "SmbAntigo", "Alerta", "SMB só até a versão 2.0.2", "Sistema muito antigo: não suporta SMB 3 nem criptografia.", "Atualize o sistema ou o equipamento.", 445);
                if (smb.Respondeu && !smb.AssinaturaExigida) Achar(d, "SmbSemAssinatura", "Alerta", "Assinatura SMB não exigida", "Permite ataques de retransmissão (NTLM relay) a partir de outra máquina da rede.", "Exija a assinatura SMB por GPO (Microsoft network server: Digitally sign communications (always)). Comece pelos servidores.", 445);
            }

            // ---- RDP
            if (Tem(d, 3389) && !Cancelar)
            {
                d.Rdp = TestarRdp(ip, to);
                string det = d.Rdp == "NLA" ? "NLA exigido" : d.Rdp == "TLS" ? "TLS sem NLA" : d.Rdp == "SemNLA" ? "sem NLA e sem TLS" : d.Rdp == "SemNegociacao" ? "protocolo antigo" : "";
                AddServico(d, 3389, det);
                if (d.Rdp == "SemNLA" || d.Rdp == "SemNegociacao") Achar(d, "RdpSemNla", "Critico", "Área de Trabalho Remota sem NLA e sem criptografia forte", "Qualquer um da rede chega à tela de login sem se autenticar antes (risco BlueKeep e força bruta).", "Ative 'Exigir Autenticação no Nível da Rede' (NLA) nas propriedades do sistema ou por GPO.", 3389);
                else if (d.Rdp == "TLS") Achar(d, "RdpSemNla", "Alerta", "Área de Trabalho Remota sem NLA", "A tela de login aparece antes da autenticação.", "Ative 'Exigir Autenticação no Nível da Rede' (NLA).", 3389);
            }

            // ---- VNC
            foreach (int p in new int[] { 5900, 5901 })
            {
                if (!Tem(d, p) || Cancelar) continue;
                string v = TestarVnc(ip, p, to);
                if (v == "SemSenha") Achar(d, "VncSemSenha", "Critico", "VNC sem senha (porta " + p + ")", "Qualquer pessoa da rede assume a tela deste dispositivo.", "Defina senha forte no VNC ou desinstale; prefira acesso remoto com autenticação.", p);
                else if (v == "Senha") AddServico(d, p, "com senha");
            }

            // ---- Redis / Memcached / Elasticsearch / Docker / ADB
            if (Tem(d, 6379) && !Cancelar)
            {
                string r = Conversa(ip, 6379, to, "PING\r\n", false) ?? "";
                if (r.StartsWith("+PONG")) Achar(d, "BancoSemSenha", "Critico", "Redis sem senha", "Qualquer um da rede lê e grava os dados (e pode chegar a executar comandos).", "Configure requirepass, escute só em 127.0.0.1 ou restrinja no firewall.", 6379);
            }
            if (Tem(d, 11211) && !Cancelar)
            {
                string r = Conversa(ip, 11211, to, "stats\r\n", false) ?? "";
                if (r.StartsWith("STAT")) Achar(d, "BancoSemSenha", "Alerta", "Memcached aberto sem autenticação", "Os dados em cache podem ser lidos por qualquer um da rede.", "Escute só em 127.0.0.1 ou restrinja no firewall.", 11211);
            }
            if (Tem(d, 2375) && !Cancelar)
            {
                var h = Http(ip, 2375, false, to);
                if (h != null && h.Status > 0) Achar(d, "DockerAberto", "Critico", "API do Docker sem TLS", "Quem acessa a porta 2375 controla os contêineres e, na prática, o servidor inteiro.", "Desligue a API TCP ou exija TLS com certificado de cliente (porta 2376).", 2375);
            }
            if (Tem(d, 5555)) Achar(d, "AdbAberto", "Critico", "Depuração Android (ADB) aberta na rede", "Permite instalar apps e executar comandos no aparelho (TV box, Android, quiosque).", "Desligue a depuração pela rede nas opções de desenvolvedor.", 5555);

            // ---- FTP / Telnet / SSH / SMTP
            if (Tem(d, 21) && !Cancelar)
            {
                string b = Banner(ip, 21, to);
                if (b.Length > 0) { AddServico(d, 21, b); textos.Append(' ').Append(b); }
                string a = TestarFtpAnonimo(ip, to);
                if (a == "Anonimo") Achar(d, "FtpAnonimo", "Critico", "FTP aceita login anônimo", "Qualquer um da rede lista (e talvez grava) arquivos sem senha.", "Desative o acesso anônimo.", 21);
                else Achar(d, "TextoClaro", "Alerta", "FTP sem criptografia", "Usuário e senha trafegam em texto aberto na rede.", "Troque por SFTP ou FTPS, ou desligue se não usa.", 21);
            }
            if (Tem(d, 23) && !Cancelar)
            {
                string b = Banner(ip, 23, to);
                if (b.Length > 0) { AddServico(d, 23, b); textos.Append(' ').Append(b); }
                Achar(d, "Telnet", "Critico", "Telnet ligado", "Acesso remoto sem criptografia: a senha passa em texto aberto e é alvo de botnets (Mirai).", "Desligue o Telnet e use SSH.", 23);
            }
            if (Tem(d, 22) && !Cancelar)
            {
                string b = Banner(ip, 22, to);
                if (b.Length > 0) { AddServico(d, 22, b); textos.Append(' ').Append(b); }
                var m = Regex.Match(b, @"OpenSSH_(\d+)\.(\d+)");
                if (b.StartsWith("SSH-1.")) Achar(d, "SshAntigo", "Critico", "SSH versão 1", "Protocolo quebrado.", "Atualize o equipamento e use só SSH-2.", 22);
                else if (m.Success && int.Parse(m.Groups[1].Value) < 7) Achar(d, "SshAntigo", "Alerta", "OpenSSH muito antigo (" + m.Groups[1].Value + "." + m.Groups[2].Value + ")", "Versões antigas têm falhas conhecidas.", "Atualize o sistema.", 22);
            }
            if (Tem(d, 25) && !Cancelar) { string b = Banner(ip, 25, to); if (b.Length > 0) { AddServico(d, 25, b); textos.Append(' ').Append(b); } }

            // ---- Web
            bool temAdminHttp = false, temHttps = false;
            foreach (int p in PortasWeb)
            {
                if (!Tem(d, p) || Cancelar || p == 2375) continue;
                bool tls = Array.IndexOf(PortasTls, p) >= 0;
                InfoHttp h = Http(ip, p, tls, to);
                if (h == null && !tls) { h = Http(ip, p, true, to); if (h != null) tls = true; }
                else if (h == null && tls) { h = Http(ip, p, false, to); if (h != null) tls = false; }
                if (h == null) continue;
                var det = new List<string>();
                if (h.Status > 0) det.Add("HTTP " + h.Status);
                if (h.Titulo.Length > 0) det.Add("\"" + h.Titulo + "\"");
                if (h.Servidor.Length > 0) det.Add(h.Servidor);
                if (h.Tls)
                {
                    string c = "HTTPS";
                    if (h.CertAutoassinado) c += ", certificado autoassinado";
                    if (h.CertValidade != DateTime.MinValue) c += ", vence em " + h.CertValidade.ToString("dd/MM/yyyy");
                    det.Add(c);
                }
                AddServico(d, p, string.Join(" · ", det.ToArray()));
                textos.Append(' ').Append(h.Titulo).Append(' ').Append(h.Servidor).Append(' ').Append(h.Autenticacao).Append(' ').Append(h.Corpo.Length > 3000 ? h.Corpo.Substring(0, 3000) : h.Corpo).Append(' ').Append(h.CertAssunto);
                if (h.Tls)
                {
                    temHttps = true;
                    if (h.CertValidade != DateTime.MinValue && h.CertValidade < DateTime.Now)
                        Achar(d, "CertVencido", "Alerta", "Certificado vencido na porta " + p, "Venceu em " + h.CertValidade.ToString("dd/MM/yyyy") + ". Usuários se acostumam a ignorar o aviso do navegador.", "Renove o certificado.", p);
                }
                else
                {
                    bool login = h.Status == 401 || Contem(h.Autenticacao, "basic", "digest") || Contem(h.Corpo, "type=\"password\"", "type='password'", "type=password");
                    if (login && p != 5985) temAdminHttp = true;
                    if (p == 9200 && Contem(h.Corpo, "cluster_name")) Achar(d, "BancoSemSenha", "Critico", "Elasticsearch sem senha", "Os dados do índice podem ser lidos e apagados por qualquer um da rede.", "Ative a segurança (xpack.security) e restrinja a porta.", 9200);
                    if (Contem(h.Autenticacao, "basic") ) Achar(d, "HttpBasic", "Alerta", "Login HTTP Basic sem criptografia (porta " + p + ")", "A senha vai em texto aberto a cada acesso.", "Use HTTPS no painel do equipamento.", p);
                }
            }
            if (temAdminHttp && !temHttps) Achar(d, "PainelSemHttps", "Alerta", "Painel de administração sem HTTPS", "A senha de administrador trafega em texto aberto na rede.", "Ative o HTTPS no equipamento e desligue o acesso HTTP.", 80);

            // ---- portas de risco só por estar abertas
            foreach (int p in d.Portas)
            {
                string g = GravidadePorta(p);
                if (g == "OK") continue;
                bool jaTem = false;
                foreach (var a in d.Achados) if (a.Porta == p) { jaTem = true; break; }
                if (jaTem) continue;
                string n = NomePorta(p);
                string rec = "Feche a porta se não usa, ou libere só para os IPs que precisam.";
                string det = "Serviço exposto para toda a rede interna.";
                string cod = "PortaRisco";
                if (p == 1433 || p == 3306 || p == 5432 || p == 1521 || p == 27017 || p == 9200 || p == 6379) { cod = "BancoExposto"; det = "Banco de dados acessível de qualquer máquina da rede."; rec = "Libere a porta só para os servidores de aplicação."; }
                if (p == 34567) { det = "Porta de DVRs com falhas conhecidas de acesso sem senha."; rec = "Atualize o firmware, troque a senha e isole as câmeras numa rede separada."; }
                if (p == 37777) { det = "Porta de gravadores Dahua/Intelbras, muito visada por ataques."; rec = "Atualize o firmware, troque a senha padrão e isole as câmeras numa rede separada."; }
                if (p == 1723) { det = "VPN PPTP tem criptografia quebrada."; rec = "Troque por IPsec, WireGuard, OpenVPN ou SSL VPN."; }
                if (p == 8291) { det = "Acesso de administração do MikroTik (Winbox), muito atacado."; rec = "Libere o Winbox só para a rede de gestão e mantenha o RouterOS atualizado."; }
                if (p == 7547) { det = "Gerência remota da operadora (TR-069)."; rec = "Confira com a operadora e bloqueie na LAN se possível."; }
                if (p == 502 || p == 102 || p == 47808) { det = "Protocolo industrial/predial sem autenticação."; rec = "Isole em rede separada, sem acesso dos computadores comuns."; }
                if (p == 512 || p == 513 || p == 514) { det = "Serviço remoto antigo sem criptografia."; rec = "Desligue e use SSH."; }
                Achar(d, cod, g, n + " aberto (porta " + p + ")", det, rec, p);
            }

            // ---- SNMP já veio da coleta UDP
            if (d.Snmp.Length > 0)
            {
                textos.Append(' ').Append(d.Snmp);
                Achar(d, "SnmpPublic", "Alerta", "SNMP com a comunidade padrão \"public\"", "Qualquer um da rede lê a configuração do equipamento" + (d.Snmp.Length > 0 ? " (" + d.Snmp + ")" : "") + ".", "Troque a comunidade, use SNMPv3 ou desligue o SNMP.", 161);
            }

            // ---- identificação do tipo
            string tx = textos.ToString() + " " + d.Fabricante;
            d.Tipo = Classificar(d, tx);
            if (d.Descricao.Length == 0)
            {
                var m = Regex.Match(tx, @"(?i)(hikvision|intelbras|dahua|mikrotik|routeros|ubiquiti|unifi|fortigate|fortinet|pfsense|opnsense|sophos|sonicwall|tp-link|d-link|synology|qnap|idrac|ilo|proxmox|esxi|vmware|laserjet|officejet|epson|brother|canon|kyocera|ricoh|xerox|lexmark|samsung|zyxel|huawei|cisco|aruba|grandstream|yealink|zabbix|grafana|jenkins|tomcat|iis|apache|nginx)");
                if (m.Success) d.Descricao = m.Value;
            }
            if (d.Tipo == "Câmera / DVR" && (Tem(d, 80) || Tem(d, 8000)) && !temHttps)
            { /* já coberto por PainelSemHttps quando houver login */ }

            // ---- pontuação do dispositivo
            int crit = 0, alr = 0;
            foreach (var a in d.Achados) { if (a.Status == "Critico") crit++; else if (a.Status == "Alerta") alr++; }
            d.Pontuacao = 100 - Math.Min(50, crit * 10) - Math.Min(40, alr * 2);
            d.Pior = crit > 0 ? "Critico" : alr > 0 ? "Alerta" : "OK";
        }

        static string Classificar(Dispositivo d, string tx)
        {
            if (d.EstaMaquina) return "Esta máquina";
            if (d.ControladorDominio || (Tem(d, 88) && Tem(d, 389) && Tem(d, 445))) { d.ControladorDominio = true; return "Controlador de domínio"; }
            if (Contem(tx, "hikvision", "dahua", "intelbras", "dvr", "nvr", "webcam", "ip camera", "ipcam", "xmeye", "camera") || Tem(d, 37777) || Tem(d, 34567) || (Tem(d, 554) && !Tem(d, 445))) return "Câmera / DVR";
            if (Contem(tx, "laserjet", "officejet", "deskjet", "printer", "impressora", "epson", "brother", "kyocera", "ricoh", "xerox", "lexmark", "canon", "pantum") || Tem(d, 9100) || Tem(d, 515) || (Tem(d, 631) && !Tem(d, 22))) return "Impressora";
            if (Contem(tx, "synology", "diskstation", "qnap", "truenas", "freenas")) return "Armazenamento (NAS)";
            if (Contem(tx, "esxi", "vmware esx", "proxmox") || Tem(d, 8006)) return "Virtualização";
            if (Contem(tx, "idrac", "integrated lights-out", " ilo", "ipmi", "supermicro")) return "Gerência de servidor (iDRAC/iLO)";
            if (Contem(tx, "mikrotik", "routeros", "ubiquiti", "unifi", "edgeos", "fortigate", "fortinet", "pfsense", "opnsense", "sophos", "sonicwall", "tp-link", "d-link", "zyxel", "huawei", "cisco", "aruba", "router", "roteador", "switch", "access point", "openwrt", "dd-wrt") || Tem(d, 8291)) return d.Gateway ? "Roteador / firewall" : "Equipamento de rede";
            if (Contem(tx, "grandstream", "yealink", "polycom", "voip", "asterisk", "issabel", "3cx")) return "Telefonia (VoIP)";
            if (Tem(d, 62078)) return "Celular / tablet Apple";
            if (Tem(d, 5555)) return "Android / TV box";
            if (d.Gateway) return "Roteador / firewall";
            if (d.SO.StartsWith("Windows") || Tem(d, 135) || (Tem(d, 445) && Tem(d, 139)))
            {
                if (Contem(d.SO, "server") && !Contem(d.SO, "(ou windows")) return "Servidor Windows";
                if (Tem(d, 1433) || Tem(d, 53) || Tem(d, 80) || Tem(d, 443) || Tem(d, 5985) && Tem(d, 3389)) return "Servidor Windows";
                return "Computador Windows";
            }
            if (Contem(tx, "ubuntu", "debian", "centos", "red hat", "linux", "openssh") || Tem(d, 22)) return "Linux / Unix";
            if (Contem(d.Fabricante, "aleatório")) return "Celular / notebook";
            if (d.Portas.Count == 0) return "Sem portas abertas";
            return "Não identificado";
        }

        // ------------------------------------------------------------------ análise completa
        public static Resultado Executar(Opcoes op)
        {
            Progresso = 0; Etapa = "Preparando";
            var res = new Resultado();
            DateTime t0 = DateTime.Now;
            res.Versao = Versao; res.Inicio = t0.ToString("s"); res.Maquina = Environment.MachineName;
            if (op == null) op = new Opcoes();
            if (op.TempoConexao < 200) op.TempoConexao = 700;
            if (op.Paralelo < 16) op.Paralelo = 256;
            if (op.HostsParalelo < 1) op.HostsParalelo = 12;
            CarregarOui(op.ArquivoOui);

            res.RedesLocais = RedesLocais();
            var meus = new Dictionary<uint, bool>();
            var gateways = new Dictionary<uint, bool>();
            foreach (var r in res.RedesLocais)
            {
                try { meus[ParaNum(IPAddress.Parse(r.IP))] = true; } catch { }
                try { if (r.Gateway.Length > 0) gateways[ParaNum(IPAddress.Parse(r.Gateway))] = true; } catch { }
            }
            string[] faixas = op.Faixas;
            if (faixas == null || faixas.Length == 0) faixas = FaixasSugeridas(res.Avisos).ToArray();
            var alvosD = new Dictionary<uint, bool>();
            foreach (string f in faixas)
            {
                if (string.IsNullOrEmpty(f) || f.Trim().Length == 0) continue;
                res.Faixas.Add(f.Trim());
                foreach (uint n in Expandir(f, res.Avisos)) alvosD[n] = true;
            }
            var alvos = new List<uint>(alvosD.Keys);
            alvos.Sort();
            if (alvos.Count > MaxEnderecos) { alvos = alvos.GetRange(0, MaxEnderecos); res.Avisos.Add("Mais de " + MaxEnderecos + " endereços: só os primeiros foram verificados."); }
            res.EnderecosVerificados = alvos.Count;
            if (alvos.Count == 0) { res.Avisos.Add("Nenhum endereço de rede interna para verificar."); Fechamento(res, t0); return res; }

            // 1) descoberta: ping + portas comuns + ARP
            Etapa = "Procurando dispositivos (ping)"; Progresso = 2;
            var vivo = new Dictionary<uint, Dispositivo>();
            Func<uint, Dispositivo> pegar = delegate(uint n)
            {
                Dispositivo d;
                if (!vivo.TryGetValue(n, out d)) { d = new Dispositivo(); d.IP = ParaIp(n).ToString(); d.EstaMaquina = meus.ContainsKey(n); d.Gateway = gateways.ContainsKey(n); vivo[n] = d; }
                return d;
            };
            foreach (uint n in Ping(alvos, 900)) pegar(n).RespondePing = true;
            if (Cancelar) { Fechamento(res, t0); return res; }

            Etapa = "Procurando dispositivos que não respondem ao ping"; Progresso = 10;
            var pares = new List<KeyValuePair<uint, int>>();
            foreach (uint n in alvos) if (!vivo.ContainsKey(n)) foreach (int p in PortasDescoberta) pares.Add(new KeyValuePair<uint, int>(n, p));
            var preAbertas = TcpAbertas(pares, op.TempoConexao, op.Paralelo);
            foreach (var kv in preAbertas) pegar(kv.Key);
            if (Cancelar) { Fechamento(res, t0); return res; }

            // ARP ativo na rede local (acha até quem bloqueia tudo)
            Etapa = "Lendo a tabela ARP"; Progresso = 22;
            var locais = new List<uint>();
            foreach (var r in res.RedesLocais)
            {
                try
                {
                    uint ipN = ParaNum(IPAddress.Parse(r.IP)), m = ParaNum(IPAddress.Parse(r.Mascara));
                    foreach (uint n in alvos) if ((n & m) == (ipN & m) && !vivo.ContainsKey(n)) locais.Add(n);
                }
                catch { }
            }
            var arpAtivo = new Dictionary<uint, string>();
            if (locais.Count > 0 && locais.Count <= 1024)
            {
                object trava = new object();
                try
                {
                    var po = new ParallelOptions(); po.MaxDegreeOfParallelism = 48;
                    Parallel.ForEach(locais, po, delegate(uint n)
                    {
                        if (Cancelar) return;
                        string mac = MacArp(n);
                        if (mac.Length > 0) lock (trava) arpAtivo[n] = mac;
                    });
                }
                catch { }
            }
            var arp = TabelaArp();
            foreach (var kv in arpAtivo) arp[kv.Key] = kv.Value;
            foreach (var kv in arp)
            {
                if (!alvosD.ContainsKey(kv.Key)) continue;
                pegar(kv.Key).MAC = kv.Value;
            }
            foreach (uint n in meus.Keys) if (vivo.ContainsKey(n)) { foreach (var r in res.RedesLocais) if (r.IP == ParaIp(n).ToString()) vivo[n].MAC = r.MAC; }
            if (Cancelar) { Fechamento(res, t0); return res; }

            // 2) portas de cada dispositivo
            var lista = new List<uint>(vivo.Keys); lista.Sort();
            Etapa = "Verificando portas de " + lista.Count + " dispositivo(s)"; Progresso = 30;
            int[] portas = ListaPortas(op.TodasPortas);
            pares = new List<KeyValuePair<uint, int>>();
            foreach (uint n in lista) foreach (int p in portas) pares.Add(new KeyValuePair<uint, int>(n, p));
            var abertas = TcpAbertas(pares, op.TempoConexao, op.Paralelo);
            foreach (var kv in abertas) { var d = vivo[kv.Key]; if (!d.Portas.Contains(kv.Value)) d.Portas.Add(kv.Value); }
            foreach (var d in vivo.Values) d.Portas.Sort();
            if (Cancelar) { Fechamento(res, t0); return res; }

            // 3) NetBIOS e SNMP (UDP, todos de uma vez)
            Etapa = "Lendo nomes (NetBIOS) e SNMP"; Progresso = 50;
            try
            {
                var nb = Udp(lista, 137, delegate(uint n) { return PacoteNbStat((ushort)(n & 0xFFFF)); }, 2000);
                foreach (var kv in nb)
                {
                    if (!vivo.ContainsKey(kv.Key)) continue;
                    var info = LerNbStat(kv.Value);
                    if (info == null) continue;
                    var d = vivo[kv.Key];
                    d.NetBios = true;
                    if (info.Nome.Length > 0) d.Nome = info.Nome;
                    if (info.Grupo.Length > 0 && d.Dominio.Length == 0) d.Dominio = info.Grupo;
                    if (info.ControladorDominio) d.ControladorDominio = true;
                    if (d.MAC.Length == 0 && info.Mac.Length > 0) d.MAC = info.Mac;
                }
            }
            catch (Exception e) { res.Avisos.Add("NetBIOS: " + e.Message); }
            try
            {
                var sn = Udp(lista, 161, delegate(uint n) { return PacoteSnmp("public", (int)(n & 0x7FFFFFFF)); }, 2500);
                foreach (var kv in sn)
                {
                    if (!vivo.ContainsKey(kv.Key)) continue;
                    string[] v = LerSnmp(kv.Value);
                    if (v == null) continue;
                    var d = vivo[kv.Key];
                    d.Snmp = v[0].Length > 0 ? v[0] : "respondeu";
                    if (d.Nome.Length == 0 && v[1].Length > 0) d.Nome = v[1];
                    AddServico(d, 161, "SNMP: " + d.Snmp);
                    if (!d.Portas.Contains(161)) d.Portas.Add(161);
                }
            }
            catch (Exception e) { res.Avisos.Add("SNMP: " + e.Message); }

            // nome pelo DNS reverso (em paralelo)
            Etapa = "Procurando nomes no DNS"; Progresso = 53;
            var semNome = new List<Dispositivo>();
            foreach (var d in vivo.Values) if (d.Nome.Length == 0) semNome.Add(d);
            try
            {
                var po3 = new ParallelOptions(); po3.MaxDegreeOfParallelism = 24;
                Parallel.ForEach(semNome, po3, delegate(Dispositivo d)
                {
                    if (Cancelar) return;
                    try
                    {
                        IAsyncResult ar = Dns.BeginGetHostEntry(d.IP, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(2000)) { IPHostEntry he = Dns.EndGetHostEntry(ar); if (he != null && he.HostName != d.IP) d.Nome = he.HostName; }
                    }
                    catch { }
                });
            }
            catch { }
            foreach (var d in vivo.Values) d.Fabricante = Fabricante(d.MAC);

            // 4) análise de cada dispositivo (em paralelo)
            Etapa = "Analisando serviços (0 de " + lista.Count + ")"; Progresso = 55;
            int feitos = 0; object tr = new object();
            try
            {
                var po2 = new ParallelOptions(); po2.MaxDegreeOfParallelism = op.HostsParalelo;
                Parallel.ForEach(lista, po2, delegate(uint n)
                {
                    if (Cancelar) return;
                    try { AnalisarDispositivo(vivo[n], op.TempoConexao); }
                    catch (Exception e) { lock (tr) res.Avisos.Add(vivo[n].IP + ": " + e.Message); }
                    int f = Interlocked.Increment(ref feitos);
                    Etapa = "Analisando serviços (" + f + " de " + lista.Count + ")";
                    Progresso = 55 + (int)(40.0 * f / Math.Max(1, lista.Count));
                });
            }
            catch (Exception e) { res.Avisos.Add("Análise: " + e.Message); }

            foreach (uint n in lista) res.Dispositivos.Add(vivo[n]);
            Etapa = "Consolidando"; Progresso = 97;
            Consolidar(res);
            Fechamento(res, t0);
            return res;
        }

        static void Fechamento(Resultado res, DateTime t0)
        {
            res.Cancelada = Cancelar;
            res.Fim = DateTime.Now.ToString("s");
            res.Segundos = Math.Round((DateTime.Now - t0).TotalSeconds, 1);
            if (res.Resumo == null) res.Resumo = new Resumo();
            if (res.Pontuacao == 0 && res.Achados.Count == 0) res.Pontuacao = 100;
            Etapa = Cancelar ? "Cancelada" : "Concluída"; Progresso = 100;
        }

        static string Rotulo(Dispositivo d) { return d.Nome.Length > 0 ? d.IP + " (" + d.Nome + ")" : d.IP; }

        static int Peso(string s) { return s == "Critico" ? 0 : s == "Alerta" ? 1 : s == "Info" ? 2 : 3; }

        // Junta os achados por tipo (um item com a lista de dispositivos) e acrescenta achados da rede como um todo
        public static void Consolidar(Resultado res)
        {
            var por = new Dictionary<string, AchadoRede>();
            var ordem = new List<string>();
            int crit = 0, alr = 0;
            foreach (var d in res.Dispositivos)
            {
                foreach (var a in d.Achados)
                {
                    string chave = a.Codigo + "|" + a.Status + "|" + (a.Codigo == "PortaRisco" || a.Codigo == "BancoExposto" || a.Codigo == "BancoSemSenha" || a.Codigo == "WindowsSemSuporte" ? a.Titulo.Replace(" (porta " + a.Porta + ")", "") : "");
                    AchadoRede ar;
                    if (!por.TryGetValue(chave, out ar))
                    {
                        ar = new AchadoRede(); ar.Codigo = a.Codigo; ar.Status = a.Status; ar.Detalhe = a.Detalhe; ar.Recomendacao = a.Recomendacao;
                        ar.Titulo = a.Codigo == "WindowsSemSuporte" || a.Codigo == "PortaRisco" || a.Codigo == "BancoExposto" || a.Codigo == "BancoSemSenha" ? a.Titulo.Replace(" (porta " + a.Porta + ")", "") : a.Titulo;
                        por[chave] = ar; ordem.Add(chave);
                    }
                    string rot = Rotulo(d);
                    if (!ar.Hosts.Contains(rot)) ar.Hosts.Add(rot);
                    if (a.Status == "Critico") crit++; else if (a.Status == "Alerta") alr++;
                }
            }
            foreach (string k in ordem) res.Achados.Add(por[k]);

            // Rede como um todo
            var cameras = new List<string>(); var pcs = new List<string>(); var iot = new List<string>();
            var relay = new List<string>(); var rdp = new List<string>(); var semNome = new List<string>();
            foreach (var d in res.Dispositivos)
            {
                if (d.Tipo == "Câmera / DVR") cameras.Add(Rotulo(d));
                if (d.Tipo == "Computador Windows" || d.Tipo == "Servidor Windows" || d.Tipo == "Controlador de domínio" || d.Tipo == "Esta máquina") pcs.Add(Rotulo(d));
                if (d.Tipo == "Câmera / DVR" || d.Tipo == "Impressora" || d.Tipo == "Telefonia (VoIP)" || d.Tipo == "Android / TV box") iot.Add(Rotulo(d));
                if (d.NetBios && d.SmbAssinatura == "Não exigida") relay.Add(Rotulo(d));
                if (d.Portas.Contains(3389) && !d.EstaMaquina) rdp.Add(Rotulo(d));
                if (d.Tipo == "Não identificado") semNome.Add(Rotulo(d));
            }
            if (iot.Count > 0 && pcs.Count > 0)
            {
                var a = new AchadoRede(); a.Codigo = "RedePlana"; a.Status = "Alerta"; a.Titulo = "Câmeras, impressoras e outros aparelhos na mesma rede dos computadores";
                a.Detalhe = iot.Count + " aparelho(s) de IoT dividem a rede com " + pcs.Count + " computador(es). Esses aparelhos raramente recebem atualização e viram porta de entrada.";
                a.Recomendacao = "Separe em VLAN/rede própria (câmeras, impressoras, convidados) e libere só o necessário entre elas.";
                a.Hosts.AddRange(iot); res.Achados.Add(a); alr++;
            }
            if (relay.Count >= 2)
            {
                var a = new AchadoRede(); a.Codigo = "RiscoRelay"; a.Status = "Alerta"; a.Titulo = "Rede vulnerável a captura e retransmissão de senhas (NetBIOS/LLMNR + SMB sem assinatura)";
                a.Detalhe = "Máquinas respondem por NetBIOS e não exigem assinatura SMB: um invasor na rede consegue capturar hashes de senha e reutilizá-los (ataques tipo Responder/NTLM relay).";
                a.Recomendacao = "Desligue NetBIOS e LLMNR por GPO e exija assinatura SMB. No Mais Detect, use as Correções em cada máquina.";
                a.Hosts.AddRange(relay); res.Achados.Add(a); alr++;
            }
            if (rdp.Count > 0)
            {
                var a = new AchadoRede(); a.Codigo = "RdpNaRede"; a.Status = "Info"; a.Titulo = "Área de Trabalho Remota aberta em " + rdp.Count + " dispositivo(s)";
                a.Detalhe = "RDP é o caminho preferido de ransomware para se espalhar pela rede.";
                a.Recomendacao = "Libere o RDP só para quem administra (firewall/GPO) e nunca direto para a internet.";
                a.Hosts.AddRange(rdp); res.Achados.Add(a);
            }
            if (semNome.Count > 0)
            {
                var a = new AchadoRede(); a.Codigo = "NaoIdentificado"; a.Status = "Info"; a.Titulo = semNome.Count + " dispositivo(s) não identificado(s)";
                a.Detalhe = "Confira se são conhecidos. Aparelhos desconhecidos na rede podem ser de terceiros.";
                a.Recomendacao = "Identifique cada um e mantenha um inventário. Considere controle de acesso à rede (802.1X) ou separar a rede de visitantes.";
                a.Hosts.AddRange(semNome); res.Achados.Add(a);
            }
            res.Achados.Sort(delegate(AchadoRede x, AchadoRede y) { int c = Peso(x.Status).CompareTo(Peso(y.Status)); return c != 0 ? c : y.Hosts.Count.CompareTo(x.Hosts.Count); });
            res.Resumo = new Resumo();
            foreach (var a in res.Achados)
            {
                if (a.Status == "Critico") res.Resumo.Critico++; else if (a.Status == "Alerta") res.Resumo.Alerta++; else if (a.Status == "Info") res.Resumo.Info++; else res.Resumo.OK++;
            }
            res.Pontuacao = 100 - Math.Min(50, crit * 10) - Math.Min(40, alr * 2);
        }
    }
}
'@

$ArqRede = Join-Path $DirDados 'rede.json'
$DirRedeHist = Join-Path $DirDados 'rede'
$RedeSync = [hashtable]::Synchronized(@{
    Rodando = $false; Fase = ''; Etapa = ''; Erro = ''; Inicio = ''; Fim = ''; AvisoOui = ''
    PS = $null; Handle = $null; Concluiu = ''
})

# Roda num runspace separado: o painel continua respondendo durante a análise
$RedeMotor = {
    param($rs, [string]$fonte, [string]$dirDados, [string[]]$faixas, [bool]$todas, [string]$cliente, [string]$arqRede, [string]$dirHist)
    $ErrorActionPreference = 'Stop'
    try {
        $rs.Fase = 'Preparando'
        $rs.Etapa = 'Preparando o componente de análise'
        if (-not ('MaisDetect.Rede.Analise' -as [type])) {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $h = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($fonte))).Replace('-', '').Substring(0, 16) } finally { $sha.Dispose() }
            $pasta = Join-Path $dirDados 'nativo'
            if (-not (Test-Path -LiteralPath $pasta)) { New-Item -ItemType Directory -Path $pasta -Force | Out-Null }
            $dll = Join-Path $pasta "MaisDetect.Rede.$h.dll"
            if (-not (Test-Path -LiteralPath $dll)) {
                $rs.Etapa = 'Compilando o componente de análise (só na primeira vez, até 1 minuto)'
                $tmp = Join-Path $pasta ('rede-compilando-{0}.dll' -f [guid]::NewGuid().ToString('N'))
                $ps = [PowerShell]::Create()
                try {
                    [void]$ps.AddScript('param($s, $o) Add-Type -TypeDefinition $s -OutputAssembly $o -OutputType Library -ErrorAction Stop').AddArgument($fonte).AddArgument($tmp)
                    $hd = $ps.BeginInvoke()
                    if (-not $hd.AsyncWaitHandle.WaitOne(120000)) {
                        throw 'O compilador do Windows (csc.exe) não respondeu em 2 minutos. O antivírus pode estar segurando: libere a pasta C:\ProgramData\MaisDetect\nativo e tente de novo.'
                    }
                    try { $ps.EndInvoke($hd) | Out-Null } catch { throw "Falha ao compilar o componente de análise: $($_.Exception.Message)" }
                    if ($ps.HadErrors -or -not (Test-Path -LiteralPath $tmp)) {
                        $msg = ($ps.Streams.Error | ForEach-Object { $_.ToString() }) -join ' | '
                        throw "Falha ao compilar o componente de análise: $msg"
                    }
                } finally { try { $ps.Dispose() } catch { } }
                Move-Item -LiteralPath $tmp -Destination $dll -Force
                foreach ($velha in @(Get-ChildItem -LiteralPath $pasta -Filter 'MaisDetect.Rede.*.dll' -ErrorAction SilentlyContinue)) {
                    if ($velha.FullName -ne $dll) { Remove-Item -LiteralPath $velha.FullName -Force -ErrorAction SilentlyContinue }
                }
                Get-ChildItem -LiteralPath $pasta -Filter 'rede-compilando-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
            }
            Add-Type -Path $dll
        }

        # Lista de fabricantes de placas de rede (IEEE), baixada uma vez e renovada a cada 120 dias
        $oui = Join-Path $dirDados 'oui.csv'
        $baixar = $true
        if (Test-Path -LiteralPath $oui) { $baixar = ((Get-Date) - (Get-Item -LiteralPath $oui).LastWriteTime).TotalDays -gt 120 }
        if ($baixar) {
            $rs.Etapa = 'Baixando a lista de fabricantes de placas de rede (só de vez em quando)'
            $tmpOui = "$oui.baixando"
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]3072
                $req = [Net.HttpWebRequest]::Create('https://standards-oui.ieee.org/oui/oui.csv')
                $req.Timeout = 20000; $req.ReadWriteTimeout = 30000; $req.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) MaisDetect'
                $resp = $req.GetResponse()
                try {
                    $st = $resp.GetResponseStream()
                    $fs = [IO.File]::Create($tmpOui)
                    try { $st.CopyTo($fs) } finally { $fs.Close() }
                } finally { $resp.Close() }
                if ((Get-Item -LiteralPath $tmpOui).Length -gt 500000) { Move-Item -LiteralPath $tmpOui -Destination $oui -Force }
                else { Remove-Item -LiteralPath $tmpOui -Force -ErrorAction SilentlyContinue }
            } catch {
                Remove-Item -LiteralPath $tmpOui -Force -ErrorAction SilentlyContinue
                if (-not (Test-Path -LiteralPath $oui)) { $rs.AvisoOui = 'Não consegui baixar a lista de fabricantes (IEEE); os fabricantes dos aparelhos podem não aparecer.' }
            }
        }

        if ($rs.Cancelado) { throw 'Análise cancelada antes de começar.' }
        [MaisDetect.Rede.Analise]::Cancelar = $false
        $rs.Fase = 'Analisando'
        $op = New-Object MaisDetect.Rede.Opcoes
        $op.Faixas = [string[]]@($faixas)
        $op.TodasPortas = $todas
        if (Test-Path -LiteralPath $oui) { $op.ArquivoOui = $oui }
        $r = [MaisDetect.Rede.Analise]::Executar($op)
        if ($rs.AvisoOui) { $r.Avisos.Add($rs.AvisoOui) }

        $json = ConvertTo-Json -InputObject $r -Depth 8 -Compress
        $json = '{"Cliente":' + (ConvertTo-Json -InputObject $cliente -Compress) + ',' + $json.Substring(1)
        $utf8 = New-Object Text.UTF8Encoding($false)
        # Interrompida: não apaga a última análise completa (fica só no histórico)
        if (-not $r.Cancelada -or -not (Test-Path -LiteralPath $arqRede)) { [IO.File]::WriteAllText($arqRede, $json, $utf8) }
        if (-not (Test-Path -LiteralPath $dirHist)) { New-Item -ItemType Directory -Path $dirHist -Force | Out-Null }
        [IO.File]::WriteAllText((Join-Path $dirHist ('rede-{0}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))), $json, $utf8)
        # Guarda as 30 últimas
        @(Get-ChildItem -LiteralPath $dirHist -Filter 'rede-*.json' | Sort-Object Name -Descending | Select-Object -Skip 30) | Remove-Item -Force -ErrorAction SilentlyContinue
        $msg = '{0} dispositivo(s), {1} crítico(s), {2} alerta(s), pontuação {3}' -f $r.Dispositivos.Count, $r.Resumo.Critico, $r.Resumo.Alerta, $r.Pontuacao
        if ($r.Cancelada) { $msg = 'interrompida: ' + $msg }
        $rs.Concluiu = $msg
    } catch {
        $rs.Erro = "$($_.Exception.Message)"
    } finally {
        $rs.Fim = (Get-Date).ToString('s')
        $rs.Rodando = $false
        $rs.Fase = ''
    }
}

# Faixas sugeridas: as redes privadas desta máquina (redes maiores que /22 viram a /24 desta máquina)
function Get-RedeFaixasSugeridas {
    $l = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($ni in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ("$($ni.OperationalStatus)" -ne 'Up') { continue }
            if ("$($ni.NetworkInterfaceType)" -in @('Loopback', 'Tunnel')) { continue }
            $props = $null
            try { $props = $ni.GetIPProperties() } catch { continue }
            foreach ($u in $props.UnicastAddresses) {
                if ("$($u.Address.AddressFamily)" -ne 'InterNetwork') { continue }
                $b = $u.Address.GetAddressBytes()
                $priv = ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)
                if (-not $priv) { continue }
                $pre = 0
                $mb = $null
                try { if ($u.IPv4Mask) { $mb = $u.IPv4Mask.GetAddressBytes() } } catch { }
                if ($mb) { foreach ($x in $mb) { for ($i = 0; $i -lt 8; $i++) { if ($x -band (128 -shr $i)) { $pre++ } } } }
                if ($pre -lt 22 -or $pre -gt 30) { $pre = 24 }
                $rb = @(0, 0, 0, 0)
                for ($i = 0; $i -lt 4; $i++) {
                    $bits = [Math]::Max(0, [Math]::Min(8, $pre - 8 * $i))
                    $rb[$i] = [int]$b[$i] -band [int](256 - [Math]::Pow(2, 8 - $bits))
                }
                $f = '{0}.{1}.{2}.{3}/{4}' -f $rb[0], $rb[1], $rb[2], $rb[3], $pre
                if (-not $l.Contains($f)) { $l.Add($f) }
            }
        }
    } catch { }
    return , $l.ToArray()
}

function Get-RedeJson([bool]$comResultado) {
    $tipo = 'MaisDetect.Rede.Analise' -as [type]
    $etapa = "$($RedeSync.Etapa)"
    $prog = 0
    if ($RedeSync.Rodando -and $RedeSync.Fase -eq 'Analisando' -and $tipo) { $etapa = "$($tipo::Etapa)"; $prog = [int]$tipo::Progresso }
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Disponivel', $true)
    $o.Add('Rodando', [bool]$RedeSync.Rodando)
    $o.Add('Etapa', $etapa)
    $o.Add('Progresso', $prog)
    $o.Add('Erro', "$($RedeSync.Erro)")
    $o.Add('Inicio', "$($RedeSync.Inicio)")
    $o.Add('Fim', "$($RedeSync.Fim)")
    $o.Add('Sugeridas', @(Get-RedeFaixasSugeridas))
    $s = ConvertTo-Json -InputObject $o -Compress -Depth 3
    $res = 'null'
    if ($comResultado -and (Test-Path -LiteralPath $ArqRede)) {
        try { $res = [IO.File]::ReadAllText($ArqRede, [Text.Encoding]::UTF8) } catch { }
        if (-not $res) { $res = 'null' }
    }
    return $s.Substring(0, $s.Length - 1) + ',"Resultado":' + $res + '}'
}

function Invoke-IniciarRedePainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if ($RedeSync.Rodando) { throw 'Já tem uma análise em andamento.' }
        $corpo = Read-Corpo $req
        $texto = "$($corpo.Faixas)"
        $faixas = @($texto -split '[\s,;]+' | Where-Object { $_ })
        if ($faixas.Count -eq 0) { $faixas = @(Get-RedeFaixasSugeridas) }
        if ($faixas.Count -eq 0) { throw 'Informe pelo menos uma faixa de rede, por exemplo 192.168.0.0/24.' }
        if ($RedeSync.PS) { try { $RedeSync.PS.Dispose() } catch { } ; $RedeSync.PS = $null }
        $RedeSync.Rodando = $true; $RedeSync.Erro = ''; $RedeSync.ErroAvisado = $false; $RedeSync.Cancelado = $false; $RedeSync.AvisoOui = ''; $RedeSync.Concluiu = ''
        $RedeSync.Fase = 'Preparando'; $RedeSync.Etapa = 'Iniciando'; $RedeSync.Inicio = (Get-Date).ToString('s'); $RedeSync.Fim = ''
        $ps = [powershell]::Create()
        [void]$ps.AddScript($RedeMotor.ToString())
        [void]$ps.AddArgument($RedeSync).AddArgument($RedeFonte).AddArgument($DirDados).AddArgument([string[]]$faixas).AddArgument([bool]$corpo.Todas).AddArgument("$($cfg.Cliente)").AddArgument($ArqRede).AddArgument($DirRedeHist)
        $RedeSync.PS = $ps
        $RedeSync.Handle = $ps.BeginInvoke()
        $sync.Log.Enqueue(('[{0}] Análise da rede iniciada pelo painel: {1}' -f (Get-Date -Format 'dd/MM HH:mm:ss'), ($faixas -join ', ')))
        $o.Add('Ok', $true)
    } catch {
        $RedeSync.Rodando = $false
        $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)")
    }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-PararRedePainel {
    $tipo = 'MaisDetect.Rede.Analise' -as [type]
    if ($RedeSync.Rodando) { $RedeSync.Cancelado = $true; if ($tipo) { $tipo::Cancelar = $true } }
    return '{"Ok":true}'
}

# Chamado no laço do painel: registra o fim da análise como evento
function Test-RedeConcluida {
    if ($RedeSync.Concluiu) {
        $m = "$($RedeSync.Concluiu)"; $RedeSync.Concluiu = ''
        try { Add-EventoExterno 'Info' 'Análise da rede' "Análise da rede concluída: $m." } catch { }
    } elseif ($RedeSync.Erro -and -not $RedeSync.Rodando -and -not $RedeSync.ErroAvisado) {
        $RedeSync.ErroAvisado = $true
        try { Add-EventoExterno 'Erro' 'Análise da rede' "Análise da rede falhou: $($RedeSync.Erro)" } catch { }
    }
}
