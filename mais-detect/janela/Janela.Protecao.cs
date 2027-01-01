// Mais Detect - janela propria: abas Protecao, Bloqueio e Limpeza.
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
    J prot; DateTime protT; Msg protMsg, bloqMsg; bool protOcup, protEditar, protDescOcup, bloqOcup, bloqSujo;
    class FormProt { public string Nome = "", Id = "", Rede = ""; public bool IdMao; public int Int = 5; public bool Listas = true, Ransom = true, Miner = true; }
    FormProt fp; J desc, minTeste; readonly HashSet<string> descSel = new HashSet<string>();
    static string[] Partes(string t) { return (t ?? "").Split(new[] { ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries); }
    static bool Local(string x) { return x == "127.0.0.1/32" || x == "::1/128"; }
    static bool IdOk(string s) { return Regex.IsMatch(s ?? "", "^[A-Za-z0-9_.-]{1,40}$"); }
    // Mesma regra do Mais Detect: sem acento, e o que nao for letra ou numero vira hifen
    static UIElement ComRespiro(FrameworkElement e) { e.Margin = new Thickness(0, 2, 0, 9); return e; }
    static string IdDe(string s) {
        var b = new System.Text.StringBuilder(); foreach (char c in (s ?? "").Normalize(System.Text.NormalizationForm.FormD)) if (System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.NonSpacingMark) b.Append(c);
        string x = Regex.Replace(b.ToString().Trim(), "[^A-Za-z0-9_.-]+", "-").Trim('-'); return x.Length > 40 ? x.Substring(0, 40).Trim('-') : x;
    }
    async void CarregarProt() { if (!ocupado.Add("prot")) return; try { prot = await Get("api/protecao"); } catch (Exception e) { prot = SemResposta(e); } protT = DateTime.Now; ocupado.Remove("prot"); if (aba == "protecao" || aba == "bloqueio" || aba == "achados") RenderAuto(); }
    static bool MinParado(J m) { var v = m["VerificacaoSegundos"]; return v.Nulo || v.N < 0 || v.N > 300; }
    static bool SnIni(J s) { return !s["Rodando"].B && s["Estado"].S == "Iniciando" && s["SegundosDesdePulso"].N >= 0 && s["SegundosDesdePulso"].N <= 180; }
    static UIElement Expandir(string t, bool aberto, Action<bool> a, params UIElement[] f) {
        var p = Ui.Pilha(Ui.Mini((aberto ? "▲  " : "▼  ") + t, delegate { a(!aberto); })); p.Margin = new Thickness(0, 6, 0, 10);
        if (aberto) foreach (var x in f) if (x != null) { var e = (FrameworkElement)x; e.Margin = new Thickness(0, 8, 0, 0); p.Children.Add(e); } return p;
    }
    readonly HashSet<string> abertos = new HashSet<string>();
    UIElement Det2(string chave, string t, params UIElement[] f) { return Expandir(t, abertos.Contains(chave), v => { if (v) abertos.Add(chave); else abertos.Remove(chave); Render(); }, f); }

    void TelaProtecao() {
        if (prot == null) { Add(Ui.Vazio("Consultando a proteção...")); return; }
        J S = prot["Status"]; bool inst = S["Instalada"].B;
        Add(Det2("oque", "O que a proteção automática faz", Ui.Box(Ui.T("Roda em segundo plano como SYSTEM, mesmo com esta janela fechada. Quando um IP erra a senha muitas vezes (força bruta), ele é bloqueado no firewall na hora e liberado sozinho depois do prazo. Um monitor em segundo plano (Sentinela) lê os registros do Windows (logon, RDP, SMB, SSH, SQL Server) e bloqueia força bruta em segundos, e vigia as pastas de dados para pegar criptografia em massa: se aparecer, suspende o processo suspeito, isola a máquina na rede e, se o ataque vier de outro computador pela pasta compartilhada, bloqueia esse computador. Também bloqueia redes de atacantes conhecidos, tiradas de listas públicas atualizadas sozinhas. Avisa sobre portas de risco abertas, mas nunca fecha portas sozinha. IPs da rede liberada nunca são bloqueados. Tudo fica registrado e pode ser desfeito."))));
        Add(Ui.Aviso(protMsg));
        if (!prot["Disponivel"].B || !prot["Suportado"].B || prot["Motivo"].B) { Add(Ui.Aviso("er", "Proteção indisponível", prot["Motivo"].Ou("Módulo Protect não encontrado."))); if (S.Nulo) return; }
        if (!inst || protEditar) FormProtecao(S, inst); else ResumoProtecao(S);
        if (!S.Nulo) DetalhesProtecao(S);
    }
    void FormProtecao(J S, bool inst) {
        if (fp == null) {
            J sg = prot["Sugestao"]; var al = S["Allowlist"].L.Count > 0 ? S["Allowlist"] : sg["Allowlist"];
            fp = new FormProt { Nome = S["ClientName"].Ou(sg["ClientName"].S), Id = S["ClientId"].B && S["ClientId"].S != "padrao" ? S["ClientId"].S : sg["ClientId"].S, Rede = string.Join("\r\n", al.L.Select(x => x.S).Where(x => !Local(x))), Int = S["IntervaloMinutos"].B ? S["IntervaloMinutos"].I : 5,
                Listas = !(inst && S["ListasAmeacas"]["Ativo"].Falso), Ransom = !(inst && S["Ransomware"]["Ativo"].Falso), Miner = !(inst && S["Mineracao"]["Ativo"].Falso) };
        }
        // Instalada: o identificador fica como esta, porque os bloqueios e a Central usam ele. Nova: acompanha o nome do cliente.
        if (inst) fp.IdMao = true; if (!IdOk(fp.Id)) fp.Id = IdDe(fp.Id != "" ? fp.Id : fp.Nome);
        int[] ints = { 1, 5, 10, 15 }; Button b = null; TextBlock er = Ui.Det("", "mut"); er.Margin = new Thickness(0, 5, 0, 0); TextBox cId = null; bool mexendo = false;
        Action conferir = delegate {
            bool ok = IdOk(fp.Id); er.Text = !ok ? "Escreva pelo menos uma letra ou número." : cId.Text != fp.Id ? "Será gravado como " + fp.Id : inst ? "Já em uso nesta máquina. Só troque se for preciso." : "Preenchido sozinho pelo nome do cliente.";
            er.Foreground = Tema.P(ok ? "mut" : "critico"); cId.Tag = ok ? null : "erro"; b.IsEnabled = ok && prot["Suportado"].B && !protOcup;
        };
        b = Ui.Btn(protOcup ? "Instalando (até 3 minutos)..." : inst ? "Salvar alterações" : "Instalar proteção", delegate { ConfirmarProtecao(inst); }, true); b.Padding = new Thickness(20, 9, 20, 9);
        cId = Campo("fId", fp.Id, v => { if (mexendo) return; fp.IdMao = v.Trim() != ""; fp.Id = IdDe(v); conferir(); }, double.NaN);
        var cNome = Campo("fNome", fp.Nome, v => { fp.Nome = v; if (!fp.IdMao) { fp.Id = IdDe(v); mexendo = true; cId.Text = fp.Id; mexendo = false; } conferir(); }, double.NaN);
        var cRede = Campo("fRede", fp.Rede, null, double.NaN, true, true); cRede.Height = 104; foreach (var c in new[] { cId, cNome, cRede }) c.HorizontalAlignment = HorizontalAlignment.Stretch;
        TextBlock dRede = Ui.Det(""); dRede.Margin = new Thickness(0, 5, 0, 0); Action redeTxt = delegate { bool vazia = Partes(fp.Rede).Length == 0; dRede.Text = vazia ? "Vazia: inclua sua rede e o IP de onde você acessa, para não ser bloqueado por engano." : "Inclua também o IP de onde você acessa remotamente."; dRede.Foreground = Tema.P(vazia ? "alerta" : "mut"); };
        cRede.TextChanged += delegate { fp.Rede = cRede.Text; redeTxt(); }; redeTxt(); conferir();
        var suger = prot["Sugestao"]["Allowlist"].L.Select(x => x.S).Where(x => !Local(x)).ToList();
        var topo = new DockPanel { Margin = new Thickness(0, 2, 0, 0) }; var ic = new Border { Width = 42, Height = 42, CornerRadius = new CornerRadius(10), Background = Tema.P("sel"), Margin = new Thickness(0, 0, 13, 0), VerticalAlignment = VerticalAlignment.Center, Child = Ui.Icone("protecao", Tema.P("info"), 23) }; topo.Children.Add(ic);
        topo.Children.Add(Ui.Pilha(Ui.T(inst ? "Alterar a proteção" : "Instalar a proteção automática", 17, "tx", true), Ui.Det("Bloqueia ataques sozinha, em segundo plano, mesmo com esta janela fechada.")));
        var tempos = Ui.Chips(ints.Select(n => Ui.Chip(n + " min", fp.Int == n, delegate { fp.Int = n; Render(); })).ToArray()); tempos.Margin = new Thickness(0, 2, 0, 0);
        var botoes = Ui.Linha(b, inst ? Ui.Btn("Cancelar", delegate { protEditar = false; fp = null; desc = null; Render(); }) : null); botoes.Margin = new Thickness(0, 12, 0, 0);
        Add(Ui.Box(topo, new Border { Height = 1, Background = Tema.P("bd"), Margin = new Thickness(0, 14, 0, 0) },
            Ui.Duas(Ui.Pilha(Ui.Secao("Cliente"), Rotulo("Nome do cliente", cNome), Rotulo("Identificador", Ui.Pilha(cId, er))),
                Ui.Pilha(Ui.Secao("Rede liberada"), Rotulo("IPs ou redes que nunca serão bloqueados, um por linha", Ui.Pilha(cRede, dRede)),
                    Ui.Linha(Ui.Mini(protDescOcup ? "Procurando IPs..." : "Descobrir IPs que acessam esta máquina", DescobrirIps, !protDescOcup), suger.Count > 0 && !suger.All(x => Partes(fp.Rede).Contains(x)) ? Ui.Mini("Usar a rede desta máquina", delegate { fp.Rede = string.Join("\r\n", Partes(fp.Rede).Concat(suger).Distinct()); Render(); }) : null))),
            Ui.Secao("O que vigiar"),
            Ui.Chave("Redes de atacantes conhecidos", "Bloqueia redes de listas públicas, atualizadas sozinhas.", fp.Listas, v => fp.Listas = v),
            Ui.Chave("Ransomware e criptografia em massa", "Com sinal de ataque, isola a máquina na rede e fecha e exclui o programa que está cifrando. Na dúvida, só suspende.", fp.Ransom, v => fp.Ransom = v),
            Ui.Chave("Mineração de criptomoeda", "Minerador encontrado é fechado e excluído sozinho. Suspeita sem confirmação só suspende ou alerta.", fp.Miner, v => fp.Miner = v),
            Ui.Secao("Verificar a cada"), tempos, Ui.Det("O bloqueio de senha errada acontece na hora, sem esperar esse tempo."), botoes));
        if (desc != null) TelaDescobrir(inst);
    }
    async void ConfirmarProtecao(bool inst) {
        string rede = string.Join(", ", Partes(fp.Rede));
        if (!Dialogo.Confirmar(this, inst ? "Salvar as alterações?" : "Confirmar a instalação?", "Vai criar tarefas agendadas como SYSTEM que bloqueiam IPs de força bruta sem perguntar, e ligar a auditoria de falhas de logon." + (fp.Listas ? " Redes de atacantes conhecidos também serão bloqueadas." : "") + (fp.Ransom ? " Com sinal de ransomware, o programa suspeito é fechado e excluído (ou suspenso, na dúvida) e a máquina fica isolada na rede até você desfazer aqui." : "") + (fp.Miner ? " Minerador de criptomoeda é fechado e excluído sem perguntar." : "") + " O que for excluído fica guardado por alguns dias para restaurar em caso de engano.\n\nRede liberada: " + (rede == "" ? "nenhuma" : rede) + ".", inst ? "Sim, salvar" : "Sim, instalar")) return;
        protOcup = true; protMsg = new Msg("in", "Instalando a proteção...", "Pode levar até 3 minutos."); Render(); string etapa = "";
        var r = await Post("api/protecao/instalar", new Obj().P("ClientName", fp.Nome).P("ClientId", fp.Id).P("Allowlist", Partes(fp.Rede)).P("IntervaloMinutos", fp.Int).P("SemListas", !fp.Listas).P("SemRansomware", !fp.Ransom).P("SemMineracao", !fp.Miner)); int sem = 0;
        while (r["Ok"].B && r["Andamento"].B) {
            await Task.Delay(2000); try { var x = await Get("api/protecao/instalacao"); sem = 0; if (!x["Andamento"].B) r = x; else if (x["Mensagem"].S != "" && x["Mensagem"].S != etapa) { etapa = x["Mensagem"].S; protMsg = new Msg("in", "Instalando a proteção...", etapa + ". Pode levar alguns minutos."); Render(); } }
            catch { if (++sem >= 20) r = new J(new Obj().P("Ok", false).P("Mensagem", "O Mais Detect parou de responder durante a instalação. Veja o arquivo auto.log em C:\\ProgramData\\MaisDetect.")); }
        }
        protMsg = r["Ok"].B ? new Msg("ok", "Proteção instalada", "Ela já está rodando em segundo plano." + (r["Mensagem"].S.StartsWith("Ficou") ? "\n" + r["Mensagem"].S : "")) : new Msg("er", "Não foi possível instalar", r["Mensagem"].S);
        protOcup = false; if (r["Ok"].B) { protEditar = false; fp = null; desc = null; } Render(); CarregarProt();
    }
    // IP de rede local vira a rede /24; IP publico fica sozinho, para nao liberar vizinhos de fora
    static bool IpPrivado(string ip) { if (IpNum(ip) < 0) return false; var p = ip.Split('.').Select(int.Parse).ToArray(); return p[0] == 10 || (p[0] == 172 && p[1] >= 16 && p[1] <= 31) || (p[0] == 192 && p[1] == 168) || (p[0] == 100 && p[1] >= 64 && p[1] <= 127) || (p[0] == 169 && p[1] == 254); }
    static string RedeDe(string ip) { if (!IpPrivado(ip)) return ip; return ip.Substring(0, ip.LastIndexOf('.')) + ".0/24"; }
    static bool NaLista(string ip, IEnumerable<string> l) {
        double n = IpNum(ip); foreach (var e in l) { var a = e.Split('/'); if (a[0] == ip) return true; double r = IpNum(a[0]); int b = 32; if (n < 0 || r < 0 || (a.Length > 1 && !int.TryParse(a[1], out b)) || b < 0 || b > 32) continue; double t = Math.Pow(2, 32 - b); if (Math.Floor(n / t) == Math.Floor(r / t)) return true; } return false;
    }
    async void DescobrirIps() {
        protDescOcup = true; desc = null; Render(); desc = await Post("api/protecao/descobrir", null); descSel.Clear(); var at = Partes(fp == null ? "" : fp.Rede);
        if (desc["Ok"].B) foreach (var x in desc["Lista"].L) if (x["Situacao"].S == "Recomendado" && !NaLista(x["Ip"].S, at)) descSel.Add(x["Ip"].S); protDescOcup = false; Render();
    }
    void TelaDescobrir(bool inst) {
        Action fecha = delegate { desc = null; descSel.Clear(); Render(); }; if (!desc["Ok"].B) { Add(Ui.Aviso("er", "Não foi possível descobrir os IPs", desc["Mensagem"].S, Ui.Linha(Ui.Btn("Fechar", fecha)))); return; }
        var l = desc["Lista"].L; var at = Partes(fp.Rede); Add(Ui.H3("IPs que conversam com esta máquina (" + l.Count + ")"));
        Add(Ui.Sub("Conexões abertas agora, logons com senha certa e acessos por área de trabalho remota dos últimos " + desc["Dias"].S + " dias, mais gateway e DNS. Atacante também aparece aqui: marque só os IPs que você conhece."));
        foreach (var a in desc["Avisos"].L) Add(Ui.Det("Aviso: " + a.S));
        Add(Ui.Tabela("Liberar|IP|Situação|De onde|Detalhes|Último|Erros 24 h", "a|a|2*|*|2*|a|a", l.Select(x => { string ip = x["Ip"].S, s = x["Situacao"].S; return new object[] { NaLista(ip, at) ? (object)Ui.Det("já liberado") : Ui.Check("", descSel.Contains(ip), v => { if (v) descSel.Add(ip); else descSel.Remove(ip); Render(); }), Ui.NegDet(ip, x["Privado"].B ? "rede local" : ""), Ui.Pilha(Ui.Selo(s == "Neutro" ? "Confira" : s, s == "Recomendado" ? "ok" : s == "Suspeito" ? "critico" : "info"), Ui.Det(x["Motivo"].S)), Ui.Det(x["Origens"].S), Ui.Det(x["Detalhes"].S), Ui.Data(x["Ultimo"]), Ui.T(x["Falhas24h"].Ou("0"), 13, x["Falhas24h"].B ? "critico" : "tx") }; }).ToList()));
        Add(Ui.Linha(Ui.Btn("Adicionar " + descSel.Count + " marcado(s) à rede liberada (rede local entra como /24)", delegate {
            var novas = new List<string>(); foreach (var ip in descSel) { var r = RedeDe(ip); if (!novas.Contains(r) && !at.Contains(r) && !NaLista(r.Split('/')[0], at.Concat(novas).Where(e => e.Contains("/")))) novas.Add(r); }
            var fica = at.Where(e => e.Contains("/") || !NaLista(e, novas)).Concat(novas); fp.Rede = string.Join("\r\n", fica);
            protMsg = new Msg("ok", novas.Count + " rede(s) adicionadas à rede liberada", (novas.Count > 0 ? string.Join(", ", novas) + "." : "Os IPs marcados já estavam cobertos.") + " Confira a lista e clique em " + (inst ? "Salvar alterações" : "Instalar proteção") + " para valer."); fecha(); }, true, descSel.Count > 0),
            Ui.Btn("Marcar recomendados", delegate { foreach (var x in l) if (x["Situacao"].S == "Recomendado" && !NaLista(x["Ip"].S, at)) descSel.Add(x["Ip"].S); Render(); }), Ui.Btn("Desmarcar todos", delegate { descSel.Clear(); Render(); }), Ui.Btn("Fechar", fecha)));
    }
    void ResumoProtecao(J S) {
        J LA = S["ListasAmeacas"], SN = S["Sentinela"], RW = S["Ransomware"], MN = S["Mineracao"], AP = S["Autoprotecao"]; int np = S["AlertasPortas"].L.Count, nb = S["Bloqueios"].L.Count;
        Func<J, bool, string[]> sit = (x, parado) => x["RespostasAtivas"].L.Count > 0 ? new[] { "Resposta ativa", "critico" } : !x["Ativo"].B ? new[] { "Desligado", "mut" } : parado ? new[] { "Sem verificar", "critico" } : new[] { "Vigiando", "ok" }; var a = sit(RW, false); var b = sit(MN, MinParado(MN)); bool ini = SnIni(SN), roda = SN["Rodando"].B;
        Add(Ui.Cartoes(Ui.Cartao("Proteção", "Ativa", "ok", null, 18), Ui.Cartao("Cliente", S["ClientName"].Ou(S["ClientId"].S), "tx", null, 16), Ui.Cartao("IPs bloqueados", nb.ToString()), Ui.Cartao("Portas de risco", np.ToString(), np > 0 ? "alerta" : "tx"), LA.Nulo ? null : Ui.Cartao("Redes de atacantes bloqueadas", LA["Ativo"].B ? Ui.Num(LA["RedesBloqueadas"].N) : "desligado", "tx", null, LA["Ativo"].B ? 24 : 16)));
        Add(Ui.Cartoes(SN.Nulo ? null : Ui.Cartao("Monitor em segundo plano", roda ? "Rodando" : ini ? "Iniciando" : SN["Instalada"].B ? "Parado" : "Não instalado", roda ? "ok" : ini ? "alerta" : "critico", roda ? null : Ui.Junta(" · ", SN["Tarefa"].S, SN["Estado"].S, SN["Erro"].S), 18), RW.Nulo ? null : Ui.Cartao("Ransomware", a[0], a[1], null, 18), MN.Nulo ? null : Ui.Cartao("Mineração", b[0], b[1], null, 18)));
        var rl = string.Join(", ", S["Allowlist"].L.Select(x => x.S).Where(x => !Local(x)));
        Add(Ui.Box(Ui.Kv("Identificador", S["ClientId"].S, "Verifica a cada", S["IntervaloMinutos"].S + " min", "Autoproteção", AP.Nulo ? null : AP["Ativa"].B ? "Ligada: se algo desativar o Mais Detect, ele volta sozinho" + (AP["Servico"].S == "Rodando" ? " (com serviço de vigia)" : "") : "Desligada", "Rede liberada", rl == "" ? "nenhuma" : rl),
            Ui.Linha(Ui.Btn("Alterar configuração", delegate { protEditar = true; fp = null; protMsg = null; Render(); }), Ui.Btn(protOcup ? "Removendo..." : "Remover proteção", delegate { RemoverProt(nb); }, false, !protOcup), Ui.Btn("Atualizar agora", CarregarProt))));
        Add(Ui.H3("Tarefas")); Add(Ui.Tabela("Tarefa|Estado|Última execução|Próxima|Resultado", "2*|a|a|a|*", S["Tarefas"].L.Select(t => new object[] { t["Nome"].S, t["Estado"].S, Ui.Data(t["UltimaExecucao"]), Ui.Data(t["ProximaExecucao"]), Ui.Det(t["UltimoResultado"].S) }).ToList()));
    }
    async void RemoverProt(int nb) {
        bool tira = false; if (!Dialogo.Confirmar(this, "Remover a proteção automática?", "As tarefas agendadas serão removidas e os IPs deixam de ser bloqueados automaticamente. As correções e as portas fechadas pelo painel continuam como estão.", "Sim, remover", nb > 0 ? Ui.Check("Também desbloquear os " + nb + " IP(s) bloqueado(s) agora (sem marcar, eles ficam bloqueados até você desbloquear)", false, v => tira = v) : null)) return;
        protOcup = true; Render(); var r = await Post("api/protecao/remover", new Obj().P("RemoverBloqueios", tira)); protMsg = r["Ok"].B ? new Msg("ok", "Proteção removida", "As tarefas agendadas foram apagadas.") : new Msg("er", "Não foi possível remover", r["Mensagem"].S); protOcup = false; Render(); CarregarProt();
    }
    UIElement BtDesf(J x, string botao, string tit, string texto, string feito, string det) { string id = x["Id"].S; return Ui.Mini(botao, delegate { Desfazer(id, tit, texto, botao, feito, det); }); }
    static string UltAlerta(J u) { return !u.B ? "nenhum" : u.Objeto ? u["Mensagem"].S + " (" + Ui.Data(u["Quando"]) + ")" : u.S; }
    void Respostas(J x, string tit, string texto) {
        var l = x["RespostasAtivas"].L; if (l.Count == 0) return; Add(Ui.Aviso("er", tit, texto));
        Add(Ui.Tabela("Quando|Ação|Alvo|Motivo|", "a|a|*|2*|a", l.Select(r => { string t = r["Tipo"].S; return new object[] { Ui.Curto(Ui.Data(r["CriadoEm"])), t == "IsolamentoRansomware" ? "Máquina isolada na rede" : t == "ProcessoSuspenso" ? "Processo suspenso" : t == "BloqueioMineracao" ? "Saída bloqueada" : t, Ui.Neg(r["Alvo"].S), Ui.Det(r["Motivo"].S), BtDesf(r, "Desfazer", "Desfazer esta resposta?", "O processo é retomado, a saída é liberada ou a máquina volta à rede. Confira a máquina antes.", "Resposta desfeita", "O processo foi retomado ou a máquina voltou à rede.") }; }).ToList()));
    }
    void DetalhesProtecao(J S) {
        J RW = S["Ransomware"], MN = S["Mineracao"], RM = S["Remocao"], SN = S["Sentinela"], LA = S["ListasAmeacas"];
        Respostas(RW, "Resposta a ransomware ativa", "A proteção reagiu a um sinal de ransomware. Confira a máquina (antivírus, arquivos alterados) antes de desfazer. \"Desfazer\" retoma o processo ou devolve a máquina à rede.");
        Respostas(MN, "Mineração de criptomoeda bloqueada", "Um programa suspeito de mineração foi suspenso e/ou teve a saída bloqueada. Confira a máquina (antivírus, quem instalou) antes de desfazer.");
        var bl = S["Bloqueios"].L; Add(Ui.H3("IPs bloqueados (" + bl.Count + ")"));
        Add(Ui.Tabela("IP|Motivo|Bloqueado em|Vale até|", "a|*|a|a|a", Enumerable.Reverse(bl).Select(b => new object[] { Ui.NegDet(b["Ip"].S, b["Automatico"].B ? "automático" : ""), Ui.Det(b["Motivo"].S), Ui.Curto(Ui.Data(b["CriadoEm"])), b["ExpiraEm"].B ? Ui.Data(b["ExpiraEm"]) : "permanente", BtDesf(b, "Desbloquear", "Desbloquear " + b["Ip"].S + "?", "A regra de firewall é removida e esse IP volta a conseguir se conectar.", "IP desbloqueado", "A regra de firewall foi removida.") }).ToList()));
        if (!RW.Nulo) { Add(Ui.H3("Vigia de ransomware")); Add(Ui.Box(Ui.Kv("Situação", RW["Ativo"].B ? "Ligada" : "Desligada", "Tarefa de vigia", RW["Vigia"].Ou("-"), "Arquivos-isca", RW["Iscas"].Ou("0"), "Último alerta", UltAlerta(RW["UltimoAlerta"])))); }
        if (!MN.Nulo) {
            string faz = Ui.Junta(" e ", MN["SuspenderProcesso"].B ? "suspende o processo" : "", MN["BloquearPool"].B ? "bloqueia a saída no firewall" : "");
            Add(Ui.H3("Vigia de mineração")); Add(Ui.Box(Ui.Kv("Situação", MN["Ativo"].B ? "Ligada" : "Desligada", "Resposta automática", (RM["Ativo"].B ? "fecha e exclui o minerador; na dúvida, " : "") + (faz == "" ? "só alerta" : faz), "Limite de CPU", MN["CpuLimite"].S + "%. O exame por dentro dos programas não depende da CPU", "Programas liberados", MN["ProcessosPermitidos"].Ou("nenhum"), "Último alerta", UltAlerta(MN["UltimoAlerta"])))); if (MN["Ativo"].B) VigiaMin(MN);
        }
        if (!RM.Nulo) {
            var ri = RM["Itens"].L; J vc = RM["ArquivosCifrados"]; Add(Ui.H3("Removidos automaticamente (" + ri.Count + ")")); Add(Ui.Sub((RM["Ativo"].B ? "Ransomware e mineradores confirmados são fechados e excluídos sem perguntar." : "A remoção automática está desligada na política.") + (RM["GuardarCopiaDias"].N > 0 ? " Uma cópia que não executa fica trancada por " + RM["GuardarCopiaDias"].S + " dias. Restaure só se tiver certeza de que foi engano." : " Os arquivos são apagados de vez, sem cópia.")));
            if (ri.Count > 0) Add(Ui.Tabela("Quando|Tipo|Programa|Motivo|Guardado até|", "a|a|2*|2*|a|a", ri.Select(x => new object[] { Ui.Curto(Ui.Data(x["CriadoEm"])), x["Categoria"].S == "Ransomware" ? "Ransomware" : "Mineração", Ui.NegDet(x["Alvo"].S, x["Itens"].B ? "e " + x["Itens"].S + " serviço, tarefa ou inicialização" : ""), Ui.Det(x["Motivo"].S), Ui.Data(x["ExpiraEm"]), BtDesf(x, "Restaurar", "Restaurar este programa?", x["Alvo"].S + "\n\nO arquivo volta para o lugar e não será removido de novo. Restaure só se tiver certeza de que foi engano.", "Programa restaurado", "O arquivo voltou para o lugar e não será removido de novo.") }).ToList()));
            if (vc["Total"].N > 0 || vc["Bilhetes"].L.Count > 0) { Add(Ui.Aviso("er", vc["Total"].S + " arquivo(s) cifrado(s) por ransomware no disco", "Extensões: " + vc["Extensoes"].Ou("-") + ". Bilhetes de resgate: " + vc["Bilhetes"].L.Count + ". Os arquivos não são apagados, porque sem eles não há como recuperar os dados. Verificado em " + Ui.Data(vc["GeradoEm"]) + ".")); Add(Det2("cifr", "Ver exemplos", Ui.Det(string.Join("\n", vc["Exemplos"].L.Concat(vc["Bilhetes"].L).Select(x => x.S))))); }
            else if (!vc.Nulo) Add(Ui.Det("Busca diária por arquivos já cifrados: nenhum em " + vc["Verificados"].S + " arquivos" + (vc["Completa"].Falso ? " (busca parcial, limite de 4 minutos)" : "") + ", " + Ui.Data(vc["GeradoEm"]) + "."));
        }
        Fora(); if (S["PrecisaAtualizar"].B) Add(Ui.Aviso("al", "Proteção desatualizada", "A proteção instalada é de uma versão anterior. O Mais Detect atualiza sozinho em até 30 minutos (mantendo a configuração), ou clique em Alterar configuração e Salvar."));
        if (!SN.Nulo) {
            J ct = SN["Contadores"]; var fo = SN["Fontes"].L; bool roda = SN["Rodando"].B; double sg = SN["SegundosDesdePulso"].Nulo ? -1 : SN["SegundosDesdePulso"].N;
            if (SN["Instalada"].B && !roda && !SnIni(SN)) Add(Ui.Aviso("er", "Monitor em segundo plano parado", SN["Erro"].Ou("Sem sinal de vida há " + (sg >= 0 ? sg + " s" : "muito tempo") + ".") + " O Mais Detect tenta religar a cada 2 minutos."));
            Add(Ui.H3("Monitor em segundo plano (Sentinela)")); Add(Ui.Box(Ui.Kv("Situação", (roda ? "Rodando" : SN["Instalada"].B ? SN["Tarefa"].S : "Não instalado") + (SN["Versao"].B ? " · v" + SN["Versao"].S : "") + (SN["Modo"].B ? " · modo " + SN["Modo"].S : ""), "Último sinal", Ui.Data(SN["Pulso"]) + (sg >= 0 ? " (há " + sg + " s)" : ""), "Senhas erradas vistas", ct["FalhasLogin"].Ou("0"), "IPs bloqueados em tempo real", ct["IpsBloqueados"].Ou("0"), "Arquivos conferidos", ct["ArquivosVerificados"].Ou("0") + " (cifrados: " + ct["ArquivosCifrados"].Ou("0") + ")", "Respostas a ransomware", ct["RespostasRansomware"].Ou("0"), "Pastas vigiadas", SN["Pastas"].Ou("-"), "Última detecção", SN["UltimaDeteccao"].B ? SN["UltimaDeteccao"].S + " (" + Ui.Data(SN["UltimaDeteccaoEm"]) + ")" : "nenhuma")));
            if (fo.Count > 0) Add(Det2("fontes", "Registros do Windows vigiados (" + fo.Count(x => x["Ok"].B) + " de " + fo.Count + " ativos)", Ui.Tabela("Fonte|Registro / pasta|Situação|Eventos", "*|2*|2*|a", fo.Select(x => new object[] { x["Nome"].S, Ui.Det(x["Alvo"].S), x["Ok"].B ? Ui.Tag("OK") : Ui.Pilha(Ui.Selo("não disponível", "info"), Ui.Det(x["Erro"].S)), x["Recebidos"].S }).ToList()), Ui.Det("\"Não disponível\" é normal quando o serviço não existe nesta máquina (ex.: SSH ou SQL Server não instalados).")));
        }
        Fora(); if (!LA.Nulo) Add(Ui.Aviso("in", "Listas de atacantes: " + (LA["Ativo"].B ? Ui.Num(LA["RedesBloqueadas"].N) + " redes bloqueadas" : "desligadas") + (S["BloqueioPausado"].B ? " (bloqueios parados)" : ""), "Listas próprias, regras de força bruta e os botões iniciar e parar ficam na aba Bloqueio."));
        var av = S["Alertas"].L; Add(Ui.H3("Alertas da proteção nas últimas 24 h (" + av.Count + ")")); Add(Ui.Tabela("Quando|Gravidade|Tipo|Mensagem", "a|a|a|*", av.Select(x => { string t = x["Tipo"].S; return new object[] { Ui.Curto(Ui.Data(x["Quando"])), Ui.Tag(x["Gravidade"].S), t == "ForcaBruta" ? "Força bruta" : t == "ListaAmeaca" ? "Lista de ameaças" : t, Ui.Det(x["Mensagem"].S) }; }).ToList()));
        var ap = S["AlertasPortas"].L; Add(Ui.H3("Alertas de portas de risco (" + ap.Count + ")")); Add(Ui.Sub("Só aviso: para fechar, use a aba Portas." + (S["AlertasGeradoEm"].B ? " Atualizado em " + Ui.Data(S["AlertasGeradoEm"]) + "." : ""))); Add(Ui.Tabela("Porta|Serviço|Risco|Processo|Motivo", "a|*|a|*|2*", ap.Select(a => new object[] { a["Protocolo"].S + " " + a["Porta"].S, a["Servico"].S, a["Risco"].S, Ui.Det(a["Processo"].S), Ui.Det(a["Motivo"].S) }).ToList()));
        Fora(); var asn = prot["Assinaturas"].L; if (asn.Count > 0) Add(Det2("assin", "Assinatura digital dos scripts: " + asn.Count(x => x["Status"].S == "Valid") + " de " + asn.Count + " assinados e válidos", Ui.Tabela("Arquivo|Situação|Assinante|Válido até", "*|a|*|a", asn.Select(x => new object[] { x["Arquivo"].S, Ui.Selo(x["Status"].S, x["Status"].S == "Valid" ? "ok" : "alerta"), Ui.Det(x["Assinante"].Ou("-")), Ui.Data(x["ValidoAte"]) }).ToList())));
        var lg = S["UltimasLinhasLog"].L; if (lg.Count > 0) Add(Det2("log", "Registro da proteção (últimas " + lg.Count + " linhas)", Ui.Box(Ui.Det(string.Join("\n", lg.Select(x => x.S))))));
    }
    void VigiaMin(J MN) {
        J v = MN["Verificacao"];
        if (v.Nulo || MinParado(MN)) Add(Ui.Aviso("er", v.Nulo ? "A vigia de mineração ainda não verificou nada" : "A vigia de mineração parou de verificar", (v.Nulo ? "A primeira verificação sai até 1 minuto depois de instalar." : "Última verificação: " + Ui.Data(v["Quando"]) + ".") + " Se continuar assim, confira o \"Monitor em segundo plano\"."));
        else {
            var su = v["Suspeitos"].L; var fa2 = v["Falhas"].L;
            Add(Ui.Aviso(su.Count + fa2.Count > 0 ? "al" : "ok", su.Count > 0 ? su.Count + " suspeita(s) na última verificação" : fa2.Count > 0 ? "Verificação incompleta" : "Nenhum minerador na última verificação", Ui.Data(v["Quando"]) + ": " + v["Processos"].S + " processos, " + v["Conexoes"].S + " conexões com a internet, " + v["Inicializacao"].S + " serviços, tarefas e inicializações, e " + v["Examinados"].S + " programas examinados por dentro" + (v["NaFila"].B ? " (faltam " + v["NaFila"].S + ", continua no próximo minuto)" : "") + ". Repete a cada minuto." + (su.Count > 0 ? "\n" + string.Join("\n", su.Select(x => x.S)) + "\nO que era certeza já foi fechado e aparece em \"Removidos automaticamente\". O resto virou alerta." : "") + (fa2.Count > 0 ? "\nNão consegui conferir: " + string.Join("; ", fa2.Select(x => x.S)) : "")));
            var tp = v["Top"].L; if (tp.Count > 0) { Add(Ui.H3("Quem mais usa a CPU agora" + (!v["Cpu"].Nulo && v["Cpu"].N >= 0 ? " (total " + v["Cpu"].S + "%)" : ""))); Add(Ui.Tabela("Programa|CPU|Conexões com a internet|Onde está", "a|a|a|*", tp.Select(t => new object[] { Ui.NegDet(t["Nome"].S, "PID " + t["Pid"].S), t["Cpu"].S + "%", t["Externas"].S, Ui.Det(t["Caminho"].Ou("-")) }).ToList())); }
        }
        bool and = minTeste != null && minTeste["Andamento"].B; Add(Ui.Linha(Ui.Btn(and ? "Testando..." : "Testar com minerador falso", TestarMin, true, !and), Ui.Btn("Procurar a fundo (Limpeza)", delegate { Ir("limpeza"); })));
        Add(Ui.Det("O teste abre dois programas inofensivos, que não mineram nem usam internet: um com nome de minerador e outro disfarçado. O Mais Detect tem que fechar e excluir os dois sozinho. Leva até 4 minutos e gera alerta marcado como TESTE."));
        if (minTeste == null) return; if (minTeste["Mensagem"].B) Add(Ui.Aviso("er", "O teste não rodou", minTeste["Mensagem"].S)); var it = minTeste["Itens"].L; if (it.Count == 0) return;
        if (!and) { bool ok = it.All(i => i["Resultado"].S == "Pego"), fl = it.Any(i => i["Resultado"].S == "Falhou"); Add(Ui.Aviso(ok ? "ok" : fl ? "er" : "al", ok ? "Funcionou: os dois foram pegos" : fl ? "Atenção: o vigia deixou passar" : "Teste sem conclusão", null)); }
        Add(Ui.Tabela("Teste|Resultado|Tempo|Detalhe", "*|a|a|2*", it.Select(i => { string r = i["Resultado"].S; return new object[] { i["Rotulo"].S, r == "Pego" ? Ui.Selo("Pego", "ok") : r == "Falhou" ? Ui.Selo("Não pegou", "critico") : r == "Barrado" ? Ui.Selo("Outro programa agiu", "alerta") : Ui.Selo("Aguardando", "info"), r == "" ? "-" : i["Segundos"].S + " s", Ui.Det(i["Detalhe"].S) }; }).ToList()));
    }
    async void TestarMin() {
        minTeste = new J(new Obj().P("Andamento", true)); Render(); minTeste = await Post("api/protecao/testeminerador", null); if (aba == "protecao") RenderAuto();
        var fim = DateTime.Now.AddMinutes(8); while (minTeste["Andamento"].B && DateTime.Now < fim) { await Task.Delay(4000); try { minTeste = await Get("api/protecao/testeminerador"); } catch { } if (aba == "protecao") RenderAuto(); } CarregarProt();
    }

    // ------------------------------------------------ Bloqueio
    class FormBloq { public bool Listas, Abuse, Virus; public string KAbuse = "", KVirus = ""; public HashSet<string> Prontas; public int Horas; public string Lim, Jan, Dur, NNome = "", NUrl = ""; public List<string[]> Fontes; } FormBloq fb;
    static J RepDe(J LA, string n) { return LA["Reputacao"].L.FirstOrDefault(r => r["Nome"].S == n) ?? new J(new Obj()); }
    // Sem nome digitado, usa o do arquivo da lista.
    static string NomeLista(string u) { string p = Regex.Replace((u.Split('?', '#')[0].Split('/').LastOrDefault(x => x != "") ?? ""), "[^A-Za-z0-9_.-]", ""); if (p.Length > 40) p = p.Substring(0, 40); return p == "" ? "lista" : p; }
    UIElement LinhaRep(string nome, J r, bool ativo, Action<bool> liga, string k, string chave, Action<string> muda, bool ok) {
        var c = CampoSenha(k, chave, muda, 420); c.IsEnabled = ok;
        return Ui.Pilha(Ui.Check(nome, ativo, liga, ok, true), Rotulo(r["TemChave"].B ? "Chave da API (salva, final " + r["ChaveFinal"].S + "; deixe em branco para manter)" : "Chave da API", c),
            r["Erro"].B ? Ui.Det(r["Erro"].S, "critico") : Ui.Det(r["TemChave"].B ? r["ConsultasHoje"].Ou("0") + " consultas hoje nesta máquina." : "Sem chave: não consulta."));
    }
    void TelaBloqueio() {
        if (prot == null) { Add(Ui.Vazio("Consultando a proteção...")); return; }
        J S = prot["Status"], LA = S["ListasAmeacas"], RG = S["Regras"]; bool pausado = S["BloqueioPausado"].B, aut = prot["Automatica"].B;
        Add(Ui.Aviso("in", "Bloqueio de ataques", "Bloqueia no firewall do Windows, sem perguntar: IPs que erram a senha muitas vezes (força bruta) e qualquer IP que esteja nas listas de má reputação, já na primeira tentativa de acesso, mesmo sem errar a senha. As listas que você adicionar bloqueiam também a saída. A rede liberada (aba Proteção) nunca é bloqueada. As portas fechadas pelo painel não são afetadas aqui."));
        Add(Ui.Aviso(bloqMsg)); if (!prot["Disponivel"].B) { Add(Ui.Aviso("er", "Proteção indisponível", prot["Motivo"].Ou("Módulo Protect não encontrado."))); return; }
        Add(Ui.Box(Ui.Check("Manter a proteção sempre ativa", aut, AutoBloq, !bloqOcup, true), Ui.Det("Ao iniciar, e a cada 30 minutos, o Mais Detect confere se a proteção está instalada e instala sozinho se não estiver (com o nome do cliente e a rede local liberada). Ela continua protegendo mesmo com esta janela fechada." + (prot["AutoUltimo"].B ? "\nÚltima conferência: " + prot["AutoUltimo"].S : ""))));
        if (!S["Instalada"].B) { Add(Ui.Aviso("al", "A proteção ainda não está instalada", aut ? "Ela será instalada sozinha em instantes." : "Ligue a opção acima ou instale na aba Proteção.")); return; }
        Add(Ui.Box(Ui.Det("Bloqueios"), Ui.T(pausado ? "Parados" : "Ativos", 20, pausado ? "alerta" : "ok", true), Ui.Det(pausado ? "Parados desde " + Ui.Data(S["PausadoEm"]) + ". Os ataques continuam sendo registrados, mas nada é bloqueado." : "Força bruta, listas públicas e suas listas."), prot["PausaSuportada"].B ? (UIElement)Ui.Linha(Ui.Btn(pausado ? "Iniciar bloqueios" : "Parar bloqueios", delegate { PausarBloq(!pausado); }, pausado, !bloqOcup)) : Ui.Det("Para iniciar e parar, atualize a pasta mais-detect-protect.")));
        if (fb == null) fb = new FormBloq { Listas = !LA["Ativo"].Falso, Prontas = new HashSet<string>(LA["Catalogo"].L.Where(c => c["Ativa"].B).Select(c => c["Id"].S)), Abuse = !RepDe(LA, "AbuseIPDB")["Ativo"].Falso, Virus = !RepDe(LA, "VirusTotal")["Ativo"].Falso, Horas = LA["IntervaloPersonalizadasHoras"].B ? LA["IntervaloPersonalizadasHoras"].I : 6, Lim = RG["LimiteFalhas"].Ou("10"), Jan = RG["JanelaMinutos"].Ou("60"), Dur = RG["DuracaoBloqueioHoras"].Ou("24"), Fontes = LA["FontesPersonalizadas"].L.Select(f => new[] { f["Nome"].S, f["Url"].S }).ToList() };
        bool ok = prot["ConfigSuportada"].B; if (!ok) Add(Ui.Aviso("al", "Configuração pelo painel indisponível", "O módulo Protect desta pasta ainda não permite mudar o bloqueio pelo painel. Atualize a pasta mais-detect-protect."));
        Button desc2 = Ui.Btn("Descartar alterações", delegate { fb = null; bloqSujo = false; bloqMsg = null; Render(); }); TextBlock avs = Ui.Det("Há alterações não salvas."); Action suja = delegate { bloqSujo = true; desc2.Visibility = avs.Visibility = Visibility.Visible; }; desc2.Visibility = avs.Visibility = bloqSujo ? Visibility.Visible : Visibility.Collapsed;
        Add(Ui.Box(Ui.T("Força bruta", 15, "tx", true), Ui.Linha(Ui.T("Bloquear o IP depois de"), Campo("bLim", fb.Lim, v => { fb.Lim = v; suja(); }, 56, ok), Ui.T("senhas erradas em"), Campo("bJan", fb.Jan, v => { fb.Jan = v; suja(); }, 56, ok), Ui.T("minutos, por"), Campo("bDur", fb.Dur, v => { fb.Dur = v; suja(); }, 56, ok), Ui.T("horas")), Ui.Det("Rajadas muito rápidas (robôs) são bloqueadas na hora, mesmo antes desse limite.")));
        int[] hs = { 1, 2, 6, 12, 24 }; var btAd = Ui.Btn("Adicionar", AdicionarLista, false, ok); btAd.VerticalAlignment = VerticalAlignment.Bottom;
        var prontas = Ui.Pilha(LA["Catalogo"].L.Select(c => { string id = c["Id"].S; return (UIElement)Ui.Pilha(Ui.Check(c["Titulo"].S, fb.Prontas.Contains(id), v => { if (v) fb.Prontas.Add(id); else fb.Prontas.Remove(id); suja(); }, ok && fb.Listas, true), Ui.Det(c["Descricao"].S)); }).ToArray());
        Add(Ui.Box(Ui.T("Listas de atacantes", 15, "tx", true), Ui.Check("Bloquear as redes das listas", fb.Listas, v => { fb.Listas = v; suja(); Render(); }, ok), Ui.H3("Listas prontas"), prontas,
            Ui.H3("Minhas listas"), Ui.Sub("Cole o endereço https de uma lista com um IP ou faixa por linha (ex.: 203.0.113.0/24). Linhas com # são ignoradas. Pode adicionar quantas quiser."),
            fb.Fontes.Count == 0 ? Ui.Det("Nenhuma lista própria.") : Ui.Tabela("Nome|Endereço|", "a|*|a", fb.Fontes.Select(f => { var x = f; return new object[] { Ui.Neg(f[0]), Ui.Det(f[1]), Ui.Mini("Remover", delegate { fb.Fontes.Remove(x); bloqSujo = true; bloqMsg = new Msg("al", "Lista removida do formulário", "Ao salvar, os bloqueios dela são desfeitos."); Render(); }, ok) }; }).ToList()),
            Ui.Linha(Rotulo("Nome (opcional)", Campo("bNNome", fb.NNome, v => fb.NNome = v, 160, ok)), Rotulo("Endereço (https://...)", Campo("bNUrl", fb.NUrl, v => fb.NUrl = v, 360, ok)), btAd),
            Ui.Linha(Ui.T("Atualizar minhas listas a cada"), Lista("bInt", hs.Select(h => h + " h").ToArray(), Math.Max(0, Array.IndexOf(hs, fb.Horas)), i => { fb.Horas = hs[i]; suja(); }, 0, ok))));
        Add(Ui.Box(Ui.T("Consulta de reputação", 15, "tx", true), Ui.Det("Quando um IP de fora erra a senha e não está em nenhuma lista, o Mais Detect pergunta a estes sites se ele tem denúncias. Se tiver, bloqueia na hora. IPs da sua rede nunca são enviados."),
            LinhaRep("AbuseIPDB", RepDe(LA, "AbuseIPDB"), fb.Abuse, v => { fb.Abuse = v; suja(); }, "bKAbuse", fb.KAbuse, v => { fb.KAbuse = v; if (v != "") suja(); }, ok),
            LinhaRep("VirusTotal", RepDe(LA, "VirusTotal"), fb.Virus, v => { fb.Virus = v; suja(); }, "bKVirus", fb.KVirus, v => { fb.KVirus = v; if (v != "") suja(); }, ok)));
        Add(Ui.Linha(Ui.Btn(bloqOcup ? "Aplicando..." : "Salvar e aplicar", SalvarBloq, true, ok && !bloqOcup), desc2, avs));
        Add(Ui.H3("Situação das listas")); Add(Ui.Linha(Ui.T(LA["Ativo"].B ? Ui.Num(LA["RedesBloqueadas"].N) + " IPs e redes nas listas." : "Listas desligadas.", 13, "mut"), Ui.Mini("Atualizar listas agora", AtualizarListas, LA["Ativo"].B && !pausado && !bloqOcup)));
        Add(Ui.Tabela("Lista|Entradas|Bloqueio|Atualizada em|Situação", "2*|a|a|a|*", LA["Fontes"].L.Select(x => new object[] { Ui.NegDet(x["Titulo"].Ou(x["Nome"].S) + (x["Personalizada"].B ? " (sua)" : ""), x["Credito"].S), Ui.NegDet(Ui.Num(x["Entradas"].N), x["Ignoradas"].B ? x["Ignoradas"].S + " ignoradas (inválidas ou rede liberada/local)" : ""), x["RegrasAtivas"].B ? (x["Modo"].S == "Tentativa" ? "Na 1ª tentativa" : "No firewall") : "Não", Ui.Data(x["AtualizadoEm"]), x["Erro"].B ? Ui.Det(x["Erro"].S, "critico") : Ui.Det(x["AtualizadoEm"].B ? "OK" : "Aguardando a primeira baixa") }).ToList()));
    }
    void AdicionarLista() {
        string u = fb.NUrl.Trim(), n = fb.NNome.Trim(); if (n == "") n = NomeLista(u);
        if (!IdOk(n)) bloqMsg = new Msg("er", "Nome inválido", "Use só letras sem acento, números, ponto, hífen ou sublinhado."); else if (!Regex.IsMatch(u, @"^https://\S+$")) bloqMsg = new Msg("er", "Endereço inválido", "Precisa começar com https://"); else if (fb.Fontes.Any(x => string.Equals(x[0], n, StringComparison.OrdinalIgnoreCase))) bloqMsg = new Msg("er", "Já existe uma lista com esse nome", null);
        else { fb.Fontes.Add(new[] { n, u }); fb.NNome = fb.NUrl = ""; bloqSujo = true; bloqMsg = new Msg("al", "Lista adicionada ao formulário", "Clique em \"Salvar e aplicar\" para começar a bloquear."); } Render(); rol.ScrollToTop();
    }
    async void SalvarBloq() {
        bloqOcup = true; Render(); var r = await Post("api/bloqueio/salvar", new Obj().P("ListasAtivas", fb.Listas).P("ListasProntas", fb.Prontas.ToArray()).P("AbuseIPDBAtivo", fb.Abuse).P("AbuseIPDBChave", fb.KAbuse.Trim()).P("VirusTotalAtivo", fb.Virus).P("VirusTotalChave", fb.KVirus.Trim()).P("IntervaloPersonalizadasHoras", fb.Horas).P("LimiteFalhas", fb.Lim.Trim()).P("JanelaMinutos", fb.Jan.Trim()).P("DuracaoBloqueioHoras", fb.Dur.Trim()).P("FontesPersonalizadas", fb.Fontes.Select(f => new Obj().P("Nome", f[0]).P("Url", f[1])).ToArray()));
        FimBloq(r["Ok"].B ? new Msg("ok", "Configuração salva e aplicada", "Listas novas são baixadas em instantes; veja a situação abaixo.") : new Msg("er", "Não foi possível salvar", r["Mensagem"].S), r["Ok"].B);
    }
    async void FimBloq(Msg m, bool limpa) { bloqOcup = false; bloqMsg = m; if (limpa) bloqSujo = false; Render(); rol.ScrollToTop(); while (ocupado.Contains("prot")) await Task.Delay(200); if (limpa) fb = null; CarregarProt(); }
    async void AutoBloq(bool v) {
        bloqOcup = true; bloqMsg = v ? new Msg("in", "Conferindo a proteção...", "Se não estiver instalada, a instalação leva alguns segundos.") : null; Render(); var r = await Post("api/bloqueio/automatica", new Obj().P("Ativa", v));
        FimBloq(!r["Ok"].B ? new Msg("er", "Não foi possível alterar", r["Mensagem"].S) : v ? new Msg("ok", "Proteção sempre ativa ligada", r["Mensagem"].S) : new Msg("al", "Proteção sempre ativa desligada", "A proteção instalada continua como está. Para tirá-la, use \"Remover proteção\" na aba Proteção."), false);
    }
    async void PausarBloq(bool parar) {
        bloqOcup = true; Render(); var r = await Post("api/bloqueio/pausar", new Obj().P("Pausar", parar));
        FimBloq(!r["Ok"].B ? new Msg("er", "Não foi possível " + (parar ? "parar" : "iniciar"), r["Mensagem"].S) : parar ? new Msg("al", "Bloqueios parados", "As regras de bloqueio foram desativadas, sem apagar nada. Clique em \"Iniciar bloqueios\" para voltar.") : new Msg("ok", "Bloqueios iniciados", "As regras voltaram a valer."), false);
    }
    async void AtualizarListas() { bloqOcup = true; bloqMsg = new Msg("in", "Baixando as listas de ameaças...", "Pode levar até um minuto."); Render(); var r = await Post("api/protecao/listas", null); FimBloq(r["Ok"].B ? new Msg("ok", "Listas atualizadas", null) : new Msg("er", "Não foi possível atualizar as listas", r["Mensagem"].S), false); }

    // ------------------------------------------------ Limpeza
    J limp, limpAn; DateTime limpT; Msg limpMsg; string limpPedida = "", limpVer = "achados", limpNivel = "*", limpBusca = "", limpMarca = ""; bool limpOcup, lfPasta, lfProf; string lfCaminho = "", lrChave = "", lrDec = "";
    readonly HashSet<int> limpSel = new HashSet<int>(), limpQuar = new HashSet<int>(), limpAb = new HashSet<int>();
    static readonly Dictionary<string, string> Acentos = "nao=não ja=já so=só esta=está sera=será ate=até tambem=também numero=número padrao=padrão usuario=usuário publica=pública publico=público temporaria=temporária memoria=memória codigo=código politica=política execucao=execução inicializacao=inicialização extensao=extensão extensoes=extensões conteudo=conteúdo maquina=máquina maquinas=máquinas familia=família familias=famílias mineracao=mineração endereco=endereço copias=cópias copia=cópia seguranca=segurança servico=serviço servicos=serviços tecnica=técnica configuracao=configuração parametros=parâmetros valida=válida invalida=inválida possivel=possível provavel=provável injecao=injeção conexao=conexão exclusao=exclusão executavel=executável execucoes=execuções disfarcado=disfarçado vulneravel=vulnerável area=área antivirus=antivírus virus=vírus alteracao=alteração restauracao=restauração recuperacao=recuperação verificacao=verificação historico=histórico analise=análise atualizacoes=atualizações protecao=proteção indicios=indícios indicio=indício ultimos=últimos ultimo=último remocao=remoção acao=ação binario=binário logica=lógica gravacoes=gravações gravacao=gravação integras=íntegras integro=íntegro impressao=impressão sessao=sessão responsavel=responsável codigos=códigos pagina=página invalido=inválido valido=válido historia=história varias=várias unico=único apos=após alem=além ha=há sao=são voce=você nucleo=núcleo permissao=permissão automatico=automático automatica=automática padroes=padrões serao=serão proprio=próprio propria=própria autenticacao=autenticação vigilancia=vigilância minerio=minério proxima=próxima proximo=próximo relatorio=relatório midia=mídia sensivel=sensível sensiveis=sensíveis inicio=início nivel=nível possiveis=possíveis invisivel=invisível verificavel=verificável versao=versão versoes=versões atencao=atenção binaria=binária basica=básica politicas=políticas eletronico=eletrônico dominio=domínio trafego=tráfego diretorio=diretório sinonimo=sinônimo intrusao=intrusão reinicio=reinício decriptacao=decriptação estao=estão entao=então porem=porém poderao=poderão instalacao=instalação atualizacao=atualização manutencao=manutenção descricao=descrição proximas=próximas".Split(' ').Select(p => p.Split('=')).ToDictionary(p => p[0], p => p[1]);
    // O motor escreve sem acentos (funciona em qualquer Windows); aqui eles voltam. Caminhos e nomes de arquivo ficam como estao.
    static string Acen(string t) { return Regex.Replace(t ?? "", @"(?<![A-Za-z0-9_\\/.:-])[A-Za-z]+(?![A-Za-z0-9_\\/-]|:[\\/]|\.[A-Za-z0-9_])", m => { string v; if (!Acentos.TryGetValue(m.Value.ToLowerInvariant(), out v)) return m.Value; return char.IsUpper(m.Value[0]) ? char.ToUpper(v[0]) + v.Substring(1) : v; }); }
    static UIElement NvTag(string n) { return n == "CONFIRMADO" ? Ui.Selo("Confirmado", "critico") : n == "SUSPEITO" ? Ui.Selo("Suspeito", "alerta") : Ui.Selo("Conferir", "info"); }
    static string Onde(string a) { return Regex.Replace(Regex.Replace(a ?? "", @"^1 arquivo\(s\) com ", "1 arquivo com "), @"^(\d+) arquivo\(s\) com ", "$1 arquivos com "); }
    static bool Pode(J a) { return a["Nivel"].S != "INFO" && a["Acao"].B && a["Acao"].S != "manual"; }
    List<J> LimpAch { get { return limpAn == null ? new List<J>() : limpAn["Relatorio"]["achados"].L; } }
    async void CarregarLimp() {
        if (!ocupado.Add("limp")) return; J r = null; string t = ""; try { t = await Task.Run(() => Http("api/limpeza", null, null, 90000)); r = J.Ler(t); } catch { } ocupado.Remove("limp"); limpT = DateTime.Now;
        if (r == null) { if (limp == null) { limp = SemResposta(new Exception("tentando de novo.")); if (aba == "limpeza") RenderAuto(); } return; }
        bool rodava = limp != null && limp["Rodando"].B, mudou = t != limpMarca; limp = r; limpMarca = t;
        if (rodava && !r["Rodando"].B) {
            J u = r["Ultima"]; string s = u["Status"].S; if (u["Mensagem"].B) limpMsg = new Msg(!u["Ok"].B || s == "Critico" ? "er" : s == "OK" ? "ok" : s == "Alerta" ? "al" : "in", u["Mensagem"].S.Replace(" Abra a aba Limpeza para tratar.", ""), Acen(u["Detalhe"].S));
            if (u["Nome"].B) { if (u["Tipo"].S == "varrer" || u["Tipo"].S == "limpar") limpVer = "achados"; AbrirLimp(u["Nome"].S); return; }
        } else if (limpAn == null && !r["Rodando"].B && limpPedida == "" && r["Analises"].L.Count > 0) { AbrirLimp(r["Analises"].L[0]["Nome"].S); return; }
        if (aba == "limpeza" && (mudou || rodava)) RenderAuto();
    }
    async void AbrirLimp(string nome) {
        limpPedida = nome; J r; try { r = await Get("api/limpeza/analise?nome=" + Uri.EscapeDataString(nome)); } catch (Exception e) { r = new J(new Obj().P("Ok", false).P("Mensagem", ErroRede(e))); }
        limpSel.Clear(); limpQuar.Clear(); limpAb.Clear(); limpNivel = "*";
        if (r["Ok"].B) { limpAn = r; for (int i = 0; i < LimpAch.Count; i++) if (Pode(LimpAch[i])) limpSel.Add(i); } else { limpAn = null; if (limpMsg == null) limpMsg = new Msg("er", "Não foi possível abrir a análise", r["Mensagem"].S); }
        if (aba == "limpeza") RenderAuto();
    }
    async Task<bool> PedirLimp(string rota, object corpo) {
        limpOcup = true; limpMsg = null; Render(); var r = await Post("api/limpeza/" + rota, corpo); limpOcup = false; bool ok = r["Ok"].B; if (!ok) limpMsg = new Msg("er", "Não deu certo", r["Mensagem"].S); else if (rota != "parar") limp["Rodando"] = new J(true); limpMarca = ""; Render(); CarregarLimp(); return ok;
    }
    static string Tempo(double s) { var t = TimeSpan.FromSeconds(s); return t.TotalHours >= 1 ? (int)t.TotalHours + ":" + t.ToString(@"mm\:ss") : t.ToString(@"mm\:ss"); }
    void TelaLimpeza() {
        if (limp == null) { Add(Ui.Vazio("Carregando...")); return; } if (limp["Disponivel"].Falso) { Add(Ui.Aviso("er", "Limpeza indisponível", limp["Motivo"].S)); return; } bool run = limp["Rodando"].B;
        if (limp["RedeIsolada"].B && !run) Add(Ui.Aviso("al", "A rede desta máquina está desligada pela limpeza", "Religue quando terminar de conferir.", Ui.Linha(Ui.Btn("Religar a rede", async delegate { await PedirLimp("rede", null); }))));
        Add(Ui.Aviso(limpMsg)); if (run) { LimpAndamento(); return; } LimpInicio(); if (limpAn != null) LimpResultado();
    }
    void LimpAndamento() {
        string t = limp["Tipo"].S; string nome = t == "varrer" ? "Varrendo a máquina. Nada é alterado." : t == "limpar" ? "Limpando. Não desligue a máquina." : t == "recuperar" ? "Tentando recuperar arquivos" : t == "restaurar" ? "Restaurando itens" : t == "rede" ? "Religando a rede" : t == "regras" ? "Baixando as regras novas" : "Começando";
        var barra = new ProgressBar { IsIndeterminate = true, Height = 6, Margin = new Thickness(0, 10, 0, 6), Foreground = Tema.P("acc"), Background = Tema.P("bd"), BorderThickness = new Thickness(0) };
        Add(Ui.Box(Ui.T(nome, 15, "tx", true), Ui.Det(Acen(limp["Fase"].Ou("Preparando"))), limp["Arquivos"].B ? Ui.Det(Ui.Pl(limp["Arquivos"].N, "arquivo lido", "arquivos lidos") + (limp["Atual"].B ? " · " + limp["Atual"].S : "")) : null, barra, Ui.Linha(Ui.T(Tempo(limp["Segundos"].N), 18, "tx", true), limp["PodeParar"].B ? Ui.Btn(limp["Parando"].B ? "Parando..." : "Parar", async delegate { await PedirLimp("parar", null); }, false, !limp["Parando"].B && !limpOcup) : null)));
        if (t != "varrer" && t != "limpar") return; var v = limp["AoVivo"].L; Add(Ui.H3("Encontrado até agora")); if (v.Count == 0) Add(Ui.Vazio("Nada até agora.")); else Add(Ui.Tabela("Nível|Tipo|Onde|Por quê", "a|a|2*|2*", Enumerable.Reverse(v).Select(a => new object[] { NvTag(a["Nivel"].S), Acen(a["Categoria"].S), Ui.Det(Onde(a["Alvo"].S)), Ui.Det(Acen(a["Motivo"].S)) }).ToList()));
    }
    void LimpInicio() {
        J G = limp["Regras"]; var ls = limp["Analises"].L; DateTime dt; double dias = -1; if (DateTime.TryParse(G["Data"].S, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out dt)) dias = Math.Floor((DateTime.Now - dt).TotalDays);
        var r1 = new RadioButton { Content = "Máquina inteira", IsChecked = !lfPasta, Foreground = Tema.P("tx"), GroupName = "lpOnde" }; var r2 = new RadioButton { Content = "Só uma pasta", IsChecked = lfPasta, Foreground = Tema.P("tx"), GroupName = "lpOnde" }; r1.Click += delegate { lfPasta = false; Render(); }; r2.Click += delegate { lfPasta = true; Render(); };
        int at = ls.FindIndex(a => limpAn != null && a["Nome"].S == limpAn["Nome"].S);
        Add(Ui.Box(Ui.T("Procurar mineradores, ransomware e outros malwares", 15, "tx", true), Ui.Sub("A varredura olha arquivos, processos, memória, tarefas, serviços, registro e WMI. Ela não altera nada: no fim, você escolhe o que limpar."), Ui.Linha(r1, r2, Ui.Check("Incluir os componentes do Windows (mais lento)", lfProf, v => lfProf = v)),
            lfPasta ? Rotulo("Caminho da pasta", Ui.Linha(Campo("lpPasta", lfCaminho, v => lfCaminho = v), Ui.Btn("Escolher...", delegate { var d = new System.Windows.Forms.FolderBrowserDialog(); if (d.ShowDialog() == System.Windows.Forms.DialogResult.OK) { lfCaminho = d.SelectedPath; Render(); } }))) : null,
            Ui.Linha(Ui.Btn(ls.Count > 0 ? "Varrer de novo" : "Começar a varredura", async delegate { if (lfPasta && lfCaminho.Trim() == "") { limpMsg = new Msg("al", "Escreva o caminho da pasta", null); Render(); return; } await PedirLimp("iniciar", new Obj().P("Pasta", lfPasta ? lfCaminho : "").P("Profunda", lfProf)); }, true, !limpOcup), Ui.Btn("Atualizar regras", async delegate { await PedirLimp("regras", null); }, false, !limpOcup)),
            Ui.Det("Regras de detecção: " + (dias < 0 ? "data desconhecida" : DataIso(G["Data"].S)) + (dias > 14 ? " (" + dias + " dias, atualize antes de varrer)" : ""), dias > 14 ? "alerta" : "mut"), G["Yara"].Falso ? Ui.Det("O arquivo yara64.exe não está na pasta: o antivírus pode ter removido. A varredura roda, mas sem reconhecer as famílias de malware.", "alerta") : null,
            ls.Count > 0 ? Rotulo("Análises guardadas", Lista("lpHist", ls.Select(a => Ui.Data(a["Data"]) + " · " + (a["Limpeza"].B ? "Limpeza" : "Varredura") + " · " + Ui.Pl(a["confirmados"].N, "confirmado", "confirmados")).ToArray(), at, i => { limpMsg = null; AbrirLimp(ls[i]["Nome"].S); }, 360)) : null));
    }
    void LimpResultado() {
        J R = limpAn["Relatorio"]; bool ehL = R["modo"].S == "Limpeza"; var ach = LimpAch; Func<string, int> n = k => ach.Count(a => a["Nivel"].S == k); int cf = n("CONFIRMADO"), su = n("SUSPEITO"), inf = n("INFO"); double cr = R["criptografados"].N; var av = string.Join("\n", R["avisos"].L.Where(x => x.B).Select(x => Acen(x.S))); var g = limpAn["Guardados"].L; var hi = R["historico"].L.Where(x => x.B).ToList();
        Add(Ui.H3((ehL ? "Limpeza" : "Varredura") + " de " + Ui.Data(R["data"]) + " · " + Ui.Pl(R["arquivosLidos"].N, "arquivo lido", "arquivos lidos")));
        if (R["incompleto"].B) Add(Ui.Aviso("al", "Parte da análise não terminou. Não considere a máquina limpa.", av)); else if (ehL && R["restantes"].N > 0) Add(Ui.Aviso("er", Ui.Pl(R["restantes"].N, "item continua", "itens continuam") + " na máquina", "Reinicie e limpe de novo. Se voltarem, salve os dados e formate.")); else if (cf + su == 0 && cr == 0) Add(Ui.Aviso("ok", "Nada malicioso encontrado", inf > 0 ? Ui.Pl(inf, "item ficou", "itens ficaram") + " para você conferir." : null));
        if (!R["incompleto"].B && av != "") Add(Ui.Aviso("in", "Observações da análise", av)); if (R["reiniciar"].B) Add(Ui.Aviso("al", "Reinicie a máquina para concluir", "Depois, varra de novo."));
        Add(Ui.Cartoes(Ui.Cartao("Confirmados", cf.ToString(), cf > 0 ? "critico" : "tx"), Ui.Cartao("Suspeitos", su.ToString(), su > 0 ? "alerta" : "tx"), Ui.Cartao("Para conferir", inf.ToString()), Ui.Cartao("Arquivos criptografados", Ui.Num(cr), cr > 0 ? "critico" : "tx"), Ui.Cartao("Recuperados", Ui.Num(limpAn["NRecuperados"].N))));
        Func<string, string, Button> ver = (k, t) => Ui.Chip(t, limpVer == k, delegate { limpVer = k; Render(); }); Add(Ui.Chips(ver("achados", "Achados (" + ach.Count + ")"), ver("cripto", "Arquivos criptografados (" + Ui.Num(cr) + ")"), ver("tempo", "Linha do tempo (" + hi.Count + ")"), ver("quar", "Guardados (" + g.Count(x => !x["Restaurado"].B) + ")")));
        if (limpVer == "cripto") LimpCripto(R, cr, ehL); else if (limpVer == "quar") LimpGuardados(g, ehL); else if (limpVer != "tempo") LimpTabela(ehL, ach);
        else if (hi.Count == 0) Add(Ui.Vazio("Os registros do Windows não mostraram eventos ligados a um ataque."));
        else { Add(Ui.Sub("Montada com os registros do Windows dos últimos 30 dias.")); Add(Ui.Tabela("Quando|O que aconteceu|Detalhe", "a|*|2*", Enumerable.Reverse(hi).Take(300).Select(x => new object[] { Ui.Curto(Ui.Data(x["data"])), Ui.Neg(Acen(x["evento"].S)), Ui.Det(x["detalhe"].S) }).ToList())); }
    }
    void LimpTabela(bool ehL, List<J> ach) {
        var mk = Enumerable.Range(0, ach.Count).Where(i => Pode(ach[i])).ToList(); string q = limpBusca.Trim().ToLower(Ui.Br); int ns = limpSel.Count;
        Add(Ui.Linha(new UIElement[] { Ui.Chips(new[] { new[] { "*", "Todos" }, new[] { "CONFIRMADO", "Confirmados" }, new[] { "SUSPEITO", "Suspeitos" }, new[] { "INFO", "Para conferir" } }.Select(x => Ui.Chip(x[1], limpNivel == x[0], delegate { limpNivel = x[0]; Render(); })).ToArray()) }.Concat(new UIElement[] { Ui.Det("Buscar:"), Campo("lpBusca", limpBusca, v => { limpBusca = v; Dispatcher.BeginInvoke(new Action(Render)); }, 200) }).ToArray()));
        if (!ehL && mk.Count > 0) Add(ComRespiro(Ui.Linha(Ui.Btn("Limpar " + Ui.Pl(ns, "selecionado", "selecionados"), ConfirmarLimpeza, true, ns > 0 && !limpOcup), Ui.Btn(ns == mk.Count ? "Desmarcar todos" : "Marcar todos", delegate { bool t = ns == mk.Count; limpSel.Clear(); if (!t) foreach (var i in mk) limpSel.Add(i); Render(); }))));
        var lin = new List<object[]>(); var ids = new List<int>();
        for (int k = 0; k < ach.Count; k++) {
            int i = k; J a = ach[i]; if (limpNivel != "*" && a["Nivel"].S != limpNivel) continue; if (q != "" && !(a["Categoria"].S + " " + a["Alvo"].S + " " + a["Motivo"].S + " " + Acen(a["Motivo"].S)).ToLower(Ui.Br).Contains(q)) continue;
            string rs = a["Resultado"].S; bool ruim = Regex.IsMatch(rs, "^(FALHOU|AINDA|precisa de acao)"), ab = limpAb.Contains(i); UIElement p1 = NvTag(a["Nivel"].S), p2 = Ui.Neg(Acen(a["Categoria"].S)), p3 = Ui.Det(Onde(a["Alvo"].S)), p4 = Ui.Det(Acen(a["Motivo"].S)), pf = Ui.Det(ab ? "▲" : "▼");
            // A caixinha fica clicavel; o resto da linha abre os detalhes
            lin.Add(ehL ? new object[] { p1, p2, p3, p4, Ui.Det(rs == "" || rs == "nao tratado" ? "-" : Acen(rs), ruim ? "critico" : "mut"), pf } : new object[] { Pode(a) ? Ui.Check("", limpSel.Contains(i), v => { if (v) limpSel.Add(i); else limpSel.Remove(i); Render(); }) : null, p1, p2, p3, p4, pf }); ids.Add(i);
            if (ab) { lin.Add(new object[] { LimpDetalhe(a, ehL) }); ids.Add(-1); }
        }
        Add(Ui.Tabela(ehL ? "Nível|Tipo|Onde|Por quê|Resultado|" : "|Nível|Tipo|Onde|Por quê|", ehL ? "a|a|2*|2*|*|a" : "a|a|a|2*|2*|a", lin, x => { int i = ids[x]; if (i < 0) return; if (!limpAb.Remove(i)) limpAb.Add(i); Render(); }));
    }
    static string Tam(double n) { return n >= 1048576 ? (n / 1048576).ToString("0.0", Ui.Br) + " MB" : n >= 1024 ? (n / 1024).ToString("0.0", Ui.Br) + " KB" : n + " bytes"; }
    static readonly Dictionary<string, string> OQue = new Dictionary<string, string> { { "arquivo", "Vai para a quarentena, embaralhado para não executar." }, { "processo", "O programa é encerrado." }, { "regvalor", "O valor do registro é removido ou corrigido, com cópia." }, { "regchave", "A chave do registro é removida, com cópia." }, { "tarefa", "A tarefa agendada é removida, com cópia." }, { "servico", "O serviço é parado e removido, com cópia." }, { "wmi", "A assinatura WMI é removida. Não dá para desfazer pelo painel." }, { "bits", "O download em segundo plano é cancelado." }, { "defexc", "A exclusão do Defender é removida. Não dá para desfazer pelo painel." }, { "hosts", "As linhas que bloqueiam sites de segurança saem do arquivo hosts." }, { "cripto", "Os arquivos vão para a pasta _LimpaMaquina do mesmo disco. Nenhum é apagado." }, { "isolar", "A nota de resgate vai para a pasta _LimpaMaquina do mesmo disco." }, { "reparo", "A defesa do Windows é religada, se houver malware confirmado." }, { "manual", "Precisa de ação manual." } };
    static readonly Dictionary<string, string> Assin = new Dictionary<string, string> { { "SemAssinatura", "Nenhuma" }, { "Invalida", "Inválida" }, { "Valida", "Válida" }, { "Microsoft", "Microsoft" }, { "Erro", "Não foi possível verificar" } };
    UIElement LimpDetalhe(J a, bool ehL) {
        J d = a["Detalhes"]; string que, asn; OQue.TryGetValue(a["Acao"].S, out que); Assin.TryGetValue(d["Assinatura"].S, out asn); var kv = new List<object>(); Action<string, string> p = (k, v) => { if (!string.IsNullOrEmpty(v)) { kv.Add(k); kv.Add(v); } };
        p("Caminho", d["Caminho"].S); p("Assinatura digital", asn); p("Uso durante a varredura", d["Uso"].S); p("Conectado a", d["Rede"].S); p("Linha de comando", d["Comando"].S); if (d["Iniciado"].B) p("Iniciado em", Ui.Data(d["Iniciado"])); if (!d["Tamanho"].Nulo) p("Tamanho", Tam(d["Tamanho"].N)); if (d["Modificado"].B) p("Modificado em", Ui.Data(d["Modificado"])); p("SHA-256", d["Sha256"].S); if (!ehL) p("Se limpar", que);
        return kv.Count == 0 ? (UIElement)Ui.Det("Sem mais detalhes deste item.") : Ui.Kv(kv.ToArray());
    }
    async void ConfirmarLimpeza() {
        int ns = limpSel.Count, tot = LimpAch.Count(Pode); bool so = limpAn["SoPasta"].B, apagar = false, reparar = false, blindar = false, isolar = false, frente = false; string def = "Nao"; Button bt = null; string[] dk = { "Nao", "Rapido", "Completo", "Offline" };
        var fr = Ui.Aviso("er", "Você perde o acesso remoto", "A rede continua desligada depois da limpeza e só volta por este painel, na frente da máquina.", Ui.Check("Estou na frente da máquina", false, v => { frente = v; bt.IsEnabled = !isolar || frente; })); fr.Visibility = Visibility.Collapsed;
        bool ok = Dialogo.Confirmar(this, "Limpar " + Ui.Pl(ns, "item", "itens") + "?", "Programas maliciosos são encerrados e removidos. " + (tot > ns ? Ui.Pl(tot - ns, "item que você desmarcou fica como está", "itens que você desmarcou ficam como estão") + ". " : "") + "A limpeza confere tudo de novo antes: se achar algo novo do mesmo tipo, trata também. Depois de começar, ela não pode ser interrompida.", "Limpar agora", b => { bt = b; b.IsDefault = false; },
            Ui.Pilha(Ui.Check("Apagar de vez os confirmados", false, v => apagar = v), Ui.Det("Sem marcar, tudo fica guardado e pode ser restaurado em Guardados.")),
            so ? null : Rotulo("Varredura do Defender no fim", Lista("lpDef", new[] { "não fazer", "rápida", "completa (pode levar horas)", "offline (reinicia a máquina)" }, 0, i => def = dk[i])),
            so ? null : Ui.Pilha(Ui.Check("Reparar os arquivos do Windows", false, v => reparar = v), Ui.Det("DISM e SFC, cerca de 30 minutos.")),
            so ? null : Ui.Pilha(Ui.Check("Reforçar as defesas", false, v => blindar = v), Ui.Det("Liga as regras do Defender contra ransomware e desliga o SMB 1. Pode afetar macros do Office e impressoras ou NAS antigos. Não dá para desfazer pelo painel.")),
            so ? null : Ui.Check("Desligar a rede desta máquina durante a limpeza", false, v => { isolar = v; fr.Visibility = v ? Visibility.Visible : Visibility.Collapsed; bt.IsEnabled = !isolar || frente; }), fr);
        campos.Remove("lpDef"); if (!ok) return;
        await PedirLimp("limpar", new Obj().P("Nome", limpAn["Nome"].S).P("Selecionados", limpSel.OrderBy(x => x).ToArray()).P("ApagarDeVez", apagar).P("Defender", def).P("Reparar", reparar).P("Blindar", blindar).P("IsolarRede", isolar));
    }
    void LimpCripto(J R, double cr, bool ehL) {
        if (cr == 0) { Add(Ui.Vazio("Nenhum arquivo criptografado encontrado.")); return; } double nr = limpAn["NRecuperados"].N; var l = limpAn["Cripto"].L; var rc = limpAn["Recuperados"].L; var cp = limpAn["Copias"].L;
        Add(Ui.Sub(ehL ? Ui.Num(nr) + " de " + Ui.Pl(cr, "arquivo recuperado", "arquivos recuperados") + ". Os originais criptografados continuam guardados na pasta _LimpaMaquina de cada disco." : "Nenhum é apagado. Na limpeza, vão para a pasta _LimpaMaquina do mesmo disco e o Mais Detect tenta recuperar com as chaves e as cópias de sombra que encontrar."));
        foreach (var f in R["familias"].L.Where(x => x.B).OrderByDescending(x => x["Arquivos"].N + x["Notas"].N).Take(3)) Add(Ui.Aviso("in", "Família provável: " + f["Nome"].S, Acen(f["Dica"].S)));
        if (ehL && nr < cr) Add(Ui.Box(Ui.T("Conseguiu a chave ou um decriptador?", 14, "tx", true), Ui.Det("Procure o decriptador da família no site No More Ransom (www.nomoreransom.org), de qualquer computador. Ele é usado só em cópias dos arquivos."), Rotulo("Chave, senha ou caminho do arquivo da chave", Campo("lpChave", lrChave, v => lrChave = v)), limp["Servico"].B ? null : Rotulo("Decriptador (caminho completo do .exe)", Campo("lpDec", lrDec, v => lrDec = v)),
            Ui.Linha(Ui.Btn("Tentar recuperar", async delegate { if (await PedirLimp("recuperar", new Obj().P("Nome", limpAn["Nome"].S).P("Chave", lrChave).P("Decriptador", lrDec))) lrChave = lrDec = ""; }, true, !limpOcup), Ui.Btn("Abrir o No More Ransom no navegador", delegate { AbrirLink("https://www.nomoreransom.org/pt/decryption-tools.html"); }))));
        if (rc.Count > 0) { Add(Ui.H3("Recuperados")); Add(Ui.Tabela("Arquivo|Como", "2*|*", rc.Select(x => new object[] { x["Arquivo"].S, Ui.Det(Acen(x["Metodo"].S)) }).ToList())); }
        if (cp.Count > 0) { Add(Ui.H3("Cópias com o mesmo nome em outras pastas")); Add(Ui.Sub("Podem ser outra versão do arquivo, então nada foi copiado.")); Add(Ui.Tabela("Arquivo perdido|Cópia encontrada|Modificada em", "*|*|a", cp.Select(x => new object[] { x["Perdido"].S, x["Copia"].S, Ui.Data(x["Modificada"]) }).ToList())); }
        Add(Ui.H3("Arquivos criptografados")); Add(Ui.Tabela("Arquivo|Extensão|Situação", "*|a|a", l.Select(x => new object[] { Ui.Det(x["Caminho"].S), x["Ext"].S, x["Recuperado"].B ? Ui.Selo("Recuperado", "ok") : (object)(x["Isolado"].B ? "Guardado" : "No lugar") }).ToList()));
        if (cr > l.Count) Add(Ui.Sub("Mostrando " + l.Count + " de " + Ui.Num(cr) + ". A lista completa está em " + limp["PastaDados"].S + "\\" + limpAn["Nome"].S + "\\arquivos-criptografados.csv."));
    }
    void LimpGuardados(List<J> g, bool ehL) {
        if (g.Count == 0) { Add(Ui.Vazio(ehL ? "Esta limpeza não guardou itens." : "Esta análise foi só uma varredura: nada foi removido.")); return; } int n = limpQuar.Count;
        Add(Ui.Sub("Itens removidos que podem voltar ao lugar. Os arquivos ficam embaralhados e não executam."));
        Add(Ui.Linha(Ui.Btn("Restaurar " + Ui.Pl(n, "selecionado", "selecionados"), async delegate { if (Dialogo.Confirmar(this, "Restaurar " + Ui.Pl(n, "item", "itens") + "?", "Se algum for malware de verdade, ele volta para a máquina.", "Restaurar")) await PedirLimp("restaurar", new Obj().P("Nome", limpAn["Nome"].S).P("Itens", limpQuar.OrderBy(x => x).ToArray())); }, false, n > 0 && !limpOcup)));
        Add(Ui.Tabela("|Tipo|Onde|Por quê|Quando|Situação", "a|a|2*|2*|a|a", g.Select(x => { int i = x["N"].I; string t = x["Tipo"].S; return new object[] { x["Restaurado"].B ? null : Ui.Check("", limpQuar.Contains(i), v => { if (v) limpQuar.Add(i); else limpQuar.Remove(i); Render(); }), t == "arquivo" ? "Arquivo" : t == "registro" ? "Registro" : t == "servico" ? "Serviço" : t == "tarefa" ? "Tarefa" : t, Ui.Det(x["Onde"].S), Ui.Det(Acen(x["Motivo"].S)), Ui.Curto(Ui.Data(x["Hora"])), x["Restaurado"].B ? "Restaurado" : "Guardado" }; }).ToList()));
    }
}
}
