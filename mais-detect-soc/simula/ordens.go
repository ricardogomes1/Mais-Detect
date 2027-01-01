package main

import (
	"fmt"
	"math/rand"
	"sync/atomic"
	"time"
)

type ordem struct {
	Id                    int64
	Tipo, Motivo, Usuario string
	Par                   map[string]any
}

// Responde às ordens como uma máquina de verdade, sem mexer em nada.
func atende(o ordem, isolada *atomic.Int64, resp func(m map[string]any)) {
	r := map[string]any{"Id": o.Id, "Estado": "Feita", "Texto": "Feito."}
	hoje := time.Now()
	h := func(m int) string { return hoje.Add(-time.Duration(m) * time.Minute).UTC().Format(time.RFC3339) }
	switch o.Tipo {
	case "listar":
		var l []map[string]any
		switch o.Par["Que"] {
		case "programas":
			for i, x := range [][]any{{"sqlservr.exe", "SQL Server Windows NT", "Microsoft Corporation", `C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\Binn\sqlservr.exe`, "SISTEMA", 21.4, 6120, "Conhecido"}, {"suporte-remoto.exe", "Suporte Remoto", "", `C:\Users\recepcao\Downloads\suporte-remoto.exe`, `EXEMPLO\recepcao`, 3.1, 88, "Novo na máquina"}, {"chrome.exe", "Google Chrome", "Google LLC", `C:\Program Files\Google\Chrome\Application\chrome.exe`, `EXEMPLO\vendas`, 6.2, 640, "Conhecido"}, {"backup.exe", "Backup Agent", "Exemplo Backup", `C:\Program Files\Backup\backup.exe`, "SISTEMA", 2.0, 210, "Conhecido"}, {"svchost.exe", "Processo de Host para Serviços do Windows", "Microsoft Corporation", `C:\Windows\System32\svchost.exe`, "SISTEMA", 0.4, 45, "Conhecido"}, {"lsass.exe", "Local Security Authority Process", "Microsoft Corporation", `C:\Windows\System32\lsass.exe`, "SISTEMA", 0.1, 60, "Conhecido"}} {
				l = append(l, map[string]any{"Pid": 1000 + i, "Nome": x[0], "Descricao": x[1], "Fabricante": x[2], "Caminho": x[3], "Usuario": x[4], "Sessao": 1, "Cpu": x[5], "MB": x[6], "Inicio": "639342301407876599", "Situacao": x[7], "Fixo": x[0] == "lsass.exe"})
			}
			for i := range 14 {
				l = append(l, map[string]any{"Pid": 2000 + i, "Nome": fmt.Sprintf("servico%02d.exe", i), "Descricao": "Serviço do sistema", "Caminho": `C:\Windows\System32\servico.exe`, "Usuario": "SISTEMA", "Cpu": 0, "MB": 12 + i, "Inicio": "639342301407876599", "Situacao": "Conhecido", "Fixo": false})
			}
		case "aplicativos":
			for i, x := range [][]any{{"Google Chrome", "Google LLC", "143.0.7499.41", true}, {"Suporte Remoto 4", "Empresa Desconhecida", "4.1", true}, {"7-Zip 24.09 (x64)", "Igor Pavlov", "24.09", true}, {"Sistema Fiscal", "Exemplo Sistemas", "11.2", false}} {
				l = append(l, map[string]any{"Chave": fmt.Sprintf("0|app%d", i), "Nome": x[0], "Fabricante": x[1], "Versao": x[2], "Instalado": "12/11/2026", "MB": 120, "Sozinho": x[3]})
			}
		case "conexoes":
			for _, x := range [][]any{{"suporte-remoto.exe", false, 51022, "203.0.113.90", 443}, {"chrome.exe", false, 52011, "198.51.100.20", 443}, {"sqlservr.exe", false, 1433, "192.168.0.31", 50233}, {"sqlservr.exe", true, 1433, "", 0}, {"svchost.exe", true, 3389, "", 0}} {
				l = append(l, map[string]any{"Programa": x[0], "Pid": 1001, "Escuta": x[1], "PortaLocal": x[2], "Ip": x[3], "Porta": x[4]})
			}
		case "logins":
			l = []map[string]any{{"Tipo": "Sessao", "Id": 2, "Usuario": `EXEMPLO\financeiro`, "Estado": "Ativa", "Origem": "FIN-NOTE, 203.0.113.24", "Quando": h(34), "Parada": ""}, {"Tipo": "Sessao", "Id": 3, "Usuario": `EXEMPLO\vendas`, "Estado": "Desconectada", "Origem": "", "Quando": h(300), "Parada": h(120)}, {"Tipo": "Entrada", "Id": 0, "Usuario": `EXEMPLO\financeiro`, "Estado": "Área de Trabalho Remota", "Origem": "203.0.113.24", "Quando": h(34), "Parada": ""}, {"Tipo": "Entrada", "Id": 0, "Usuario": `EXEMPLO\administrador`, "Estado": "na própria máquina", "Origem": "", "Quando": h(1600), "Parada": ""}}
		case "bloqueados":
			l = []map[string]any{{"Ip": "203.0.113.24", "Lista": false, "Motivo": "Força bruta: 14 senhas erradas", "Quando": h(40), "Ate": h(-1400)}, {"Ip": "Spamhaus DROP", "Lista": true, "Motivo": "Bloqueio preventivo: 1400 redes", "Quando": h(9000), "Ate": ""}}
		}
		r["Texto"], r["Dados"] = "", l
	case "logs":
		var l []map[string]any
		for i := range 5 {
			e := evento()
			e["Quando"], e["Mensagem"] = h(i*97), fmt.Sprint(e["Mensagem"], " Busca: ", o.Par["Texto"])
			l = append(l, e)
		}
		r["Dados"] = map[string]any{"Itens": l, "Total": 5, "Cortado": false, "Dias": 90}
	case "isolar":
		hs, _ := o.Par["Horas"].(float64)
		isolada.Store(time.Now().Add(time.Duration(hs) * time.Hour).UnixMilli())
		r["Isolada"], r["Texto"] = isolada.Load(), "Máquina fora da rede. Só o SOC conversa com ela."
	case "liberar":
		isolada.Store(0)
		r["Isolada"], r["Texto"] = 0, "A máquina voltou à rede."
	case "analise", "limpeza":
		for p := 20; p < 100; p += 30 {
			resp(map[string]any{"Id": o.Id, "Estado": "Andamento", "Texto": fmt.Sprintf("Análise em andamento, %d.412 arquivos vistos. Pastas dos usuários", p), "Progresso": p})
			time.Sleep(3 * time.Second)
		}
		res := ""
		if o.Tipo == "limpeza" {
			res = "Removido, cópia na quarentena"
		}
		r["Texto"] = "Terminou: 1 confirmados, 1 suspeitos."
		r["Dados"] = map[string]any{"Analise": hoje.Format("2006-01-02_150405"), "Limpeza": o.Tipo == "limpeza", "Incompleto": false, "confirmados": 1, "suspeitos": 1, "criptografados": 0, "Achados": []map[string]any{{"N": 0, "Nivel": "CONFIRMADO", "Categoria": "Arquivo malicioso", "Alvo": `C:\Users\recepcao\Downloads\fatura.exe`, "Motivo": "Conhecido como ransomware pelo antivírus", "Pode": true, "Resultado": res}, {"N": 1, "Nivel": "SUSPEITO", "Categoria": "Tarefa agendada", "Alvo": `\Atualizador`, "Motivo": "Abre um programa na pasta Downloads", "Pode": true, "Resultado": ""}}}
	case "evidencias":
		r["Texto"], r["Dados"] = "Evidências coletadas.", map[string]any{"Programas": []any{}, "Registros": []any{evento()}}
	case "encerrar":
		r["Texto"] = fmt.Sprint(o.Par["Nome"], " encerrado.")
	}
	time.Sleep(time.Duration(300+rand.Intn(900)) * time.Millisecond)
	resp(r)
}

const regrasSim = "AAAAAAAAAOAOAAAAAAAAAAAAAAAAAAAAAAAAOAOAAAOOAAOAAOOOOOAOOOAOOOOAAOOOAAAAAAAAAAAAAAOOOOOOOAAOOOAAAAOAOOOOOOOAAAAAAAAAA"
