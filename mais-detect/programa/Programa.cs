// Mais Detect - programa que da nome aos processos no Gerenciador de Tarefas.
// Roda, dentro dele, o mesmo console do PowerShell que ja vem no Windows. So aceita as linhas de comando do proprio
// Mais Detect, com os arquivos da pasta instalada: nao serve para rodar outro script. Cada .exe tem um papel.
using System;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;

namespace MaisDetect {
    static class Programa {
        const string Chave = ", Version=3.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35";
        const int Recusado = 87, SemConsole = 86;

        static int Main(string[] a) {
            try {
                if (a.Length == 1 && a[0] == "-Teste") {
                    // O instalador e o vigia conferem se este computador (e o antivirus) deixa o programa rodar
                    return Rodar(new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "if (Get-Command Get-Process) { exit 37 } else { exit 1 }" });
                }
                if (!Permitido(a)) { Console.Error.WriteLine("Este programa so roda o Mais Detect instalado nesta maquina."); return Recusado; }
                return Rodar(a);
            } catch (Exception e) {
                while (e is TargetInvocationException && e.InnerException != null) e = e.InnerException;
                try { Console.Error.WriteLine(e.Message); } catch { }
                return SemConsole;
            }
        }

        static bool Permitido(string[] a) {
            string exe = Assembly.GetExecutingAssembly().Location, papel = Path.GetFileNameWithoutExtension(exe).ToLowerInvariant();
            string pasta = Path.GetDirectoryName(Path.GetDirectoryName(exe));
            string linha = string.Join("\n", a);
            if (papel == "maisdetect")
                return Igual(linha, "-NoProfile", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", Path.Combine(pasta, "MaisDetect.ps1"), "-Servico");
            if (papel == "maisdetect-protecao") {
                string mod = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MaisDetect\\modulo\\MaisDetect.Protect\\MaisDetect.Protect.psd1");
                return Igual(linha, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-Command", "Import-Module '" + mod + "'; Start-MDSentinel");
            }
            if (papel == "maisdetect-janela") {
                string ini = string.Join("\n", new[] { "-NoProfile", "-Sta", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", Path.Combine(pasta, "MaisDetect.Janela.ps1"), "-Url", "" });
                return linha.StartsWith(ini, StringComparison.OrdinalIgnoreCase) && Regex.IsMatch(linha.Substring(ini.Length), @"\Ahttp://localhost:\d{1,5}/\z", RegexOptions.CultureInvariant);
            }
            return false;
        }

        static bool Igual(string linha, params string[] certo) { return string.Equals(linha, string.Join("\n", certo), StringComparison.OrdinalIgnoreCase); }

        static int Rodar(string[] a) {
            Type cfg = Type.GetType("System.Management.Automation.Runspaces.RunspaceConfiguration, System.Management.Automation" + Chave, true);
            Type con = Type.GetType("Microsoft.PowerShell.ConsoleShell, Microsoft.PowerShell.ConsoleHost" + Chave, true);
            object c = cfg.GetMethod("Create", Type.EmptyTypes).Invoke(null, null);
            MethodInfo m = con.GetMethod("Start", new[] { cfg, typeof(string), typeof(string), typeof(string[]) });
            return Convert.ToInt32(m.Invoke(null, new object[] { c, "", "", a }), CultureInfo.InvariantCulture);
        }
    }
}
