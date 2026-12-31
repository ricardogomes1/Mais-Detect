// Simula N máquinas conversando com um SOC de teste, com o ritmo de verdade ou acelerado.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var nomes = []string{"SRV-AD", "SRV-RDP", "SRV-SQL", "SRV-WEB", "FIN", "RH", "VENDAS", "RECEP", "PC", "NOTE"}
var sos = []string{"Microsoft Windows Server 2022 Datacenter", "Microsoft Windows Server 2019 Standard", "Microsoft Windows 11 Pro", "Microsoft Windows 10 Pro"}

func main() {
	url := flag.String("url", "https://localhost:9443", "")
	codigos := flag.String("codigos", "", "códigos dos clientes, separados por vírgula")
	n := flag.Int("n", 500, "")
	cada := flag.Duration("cada", 60*time.Second, "")
	dura := flag.Duration("dura", 60*time.Second, "")
	evs := flag.Float64("eventos", 0.3, "média de eventos por envio")
	espera := flag.Bool("ordens", true, "deixa a conexão de ordens esperando, como a máquina de verdade")
	flag.Parse()
	cs := strings.Split(*codigos, ",")
	var ok, ruim atomic.Int64
	var mu sync.Mutex
	var tempos []float64
	fim := time.Now().Add(*dura)
	var wg sync.WaitGroup
	for i := 0; i < *n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(rand.Int63n(int64(min(*cada, *dura/3)))))
			cl := &http.Client{Timeout: 70 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, IdleConnTimeout: 100 * time.Second}}
			post := func(rota, chave string, v any, saida any) bool {
				b, _ := json.Marshal(v)
				r, _ := http.NewRequest("POST", *url+rota, bytes.NewReader(b))
				r.Header.Set("Authorization", "Bearer "+chave)
				t := time.Now()
				p, err := cl.Do(r)
				if err != nil {
					ruim.Add(1)
					return false
				}
				defer p.Body.Close()
				c, _ := io.ReadAll(p.Body)
				if p.StatusCode != 200 {
					if ruim.Add(1) < 5 {
						fmt.Println(p.StatusCode, string(c))
					}
					return false
				}
				ok.Add(1)
				if rota == "/api/v1/ordens" {
					json.Unmarshal(c, saida)
					return true
				}
				mu.Lock()
				tempos = append(tempos, float64(time.Since(t).Microseconds())/1000)
				mu.Unlock()
				json.Unmarshal(c, saida)
				return true
			}
			nome := fmt.Sprintf("%s-%02d", nomes[i%len(nomes)], i/len(nomes)+1)
			var e struct{ Chave string }
			if !post("/api/v1/entrar", cs[i%len(cs)], map[string]string{"Guid": fmt.Sprintf("simulada-%08d-0000", i), "Maquina": nome, "Versao": "0.18.0"}, &e) {
				return
			}
			so := sos[i%len(sos)]
			ach := []map[string]string{{"Categoria": "Contas", "Item": "Área de Trabalho Remota exposta", "Status": "Alerta", "Detalhe": "Porta 3389 aberta para a internet", "Recomendacao": "Libere só pela VPN"}}
			crit := 0
			if i%9 == 0 {
				crit = 1
				ach = append(ach, map[string]string{"Categoria": "Windows Update", "Item": "Atualizações pendentes", "Status": "Critico", "Detalhe": "3 atualizações de segurança aguardando", "Recomendacao": "Instale pelo Windows Update e reinicie"})
			}
			for len(ach) < 25 {
				ach = append(ach, map[string]string{"Categoria": "Sistema", "Item": fmt.Sprint("Item simulado ", len(ach)), "Status": "Alerta", "Detalhe": strings.Repeat("detalhe do item ", 8), "Recomendacao": strings.Repeat("o que fazer ", 5)})
			}
			var isolada atomic.Int64
			if *espera {
				go func() {
					ultima := int64(0)
					for time.Now().Before(fim) {
						var r struct{ Ordens []ordem }
						if !post("/api/v1/ordens", e.Chave, map[string]any{"Ultima": ultima, "Isolada": isolada.Load()}, &r) {
							time.Sleep(5 * time.Second)
						}
						for _, o := range r.Ordens {
							ultima = o.Id
							go atende(o, &isolada, func(m map[string]any) {
								post("/api/v1/resultado", e.Chave, map[string]any{"Itens": []any{m}}, nil)
							})
						}
					}
				}()
			}
			hash := fmt.Sprint("h", i)
			manda := true
			cpu := 10 + rand.Float64()*40
			for time.Now().Before(fim) {
				cpu = max(1, min(99, cpu+rand.Float64()*12-6))
				var es []map[string]any
				for rand.Float64() < *evs/(1+*evs) {
					es = append(es, evento())
				}
				c := map[string]any{"Maquina": nome, "Versao": "0.18.0", "EstadoHash": hash, "Acoes": true, "Pulso": map[string]any{"Sentinela": true, "Regras": regrasSim[:[]int{69, 80, len(regrasSim)}[i%3]], "Usuarios": i % 7, "Enviado": rand.Int63n(8 << 20), "Cpu": cpu, "Ram": 40 + cpu/2, "Disco": 55.5}, "Eventos": es}
				if manda {
					c["Estado"] = map[string]any{"Agente": "0.28.0", "Atualizacoes": 3, "Pontuacao": 90 - 10*crit - i%20, "Resumo": map[string]int{"Critico": crit, "Alerta": len(ach) - crit}, "Achados": ach, "Portas": []string{"3389 svchost", "445 System", "80 httpd"}, "Administradores": []string{"Administrador", "suporte"},
						"Sistema": map[string]any{"SO": so, "Dominio": "EXEMPLO", "Fabricante": "Dell", "Modelo": "PowerEdge T330", "MemoriaGB": 16, "UltimoBoot": time.Now().AddDate(0, 0, -12).Format("2006-01-02T15:04:05")}}
				}
				var r struct{ PedirEstado bool }
				if post("/api/v1/envio", e.Chave, c, &r) {
					manda = r.PedirEstado
				}
				time.Sleep(*cada)
			}
		}()
	}
	wg.Wait()
	sort.Float64s(tempos)
	if len(tempos) > 0 {
		fmt.Printf("certos %d, errados %d, tempo de resposta: metade em %.1f ms, 99%% em %.1f ms, pior %.1f ms\n", ok.Load(), ruim.Load(), tempos[len(tempos)/2], tempos[len(tempos)*99/100], tempos[len(tempos)-1])
	}
}

func evento() map[string]any {
	ip := fmt.Sprintf("203.0.113.%d", rand.Intn(250)+1)
	e := map[string]any{"Id": fmt.Sprintf("%016x", rand.Uint64()), "Quando": time.Now().Format(time.RFC3339Nano), "Regra": 0, "Origem": ip, "Usuario": "", "Referencia": ""}
	p := func(t, g, a, m string, r int) {
		e["Tipo"], e["Gravidade"], e["Acao"], e["Mensagem"], e["Regra"] = t, g, a, m, r
	}
	switch x := rand.Intn(100); {
	case x < 60:
		p("ForcaBruta", "Info", "Bloqueou", "O IP "+ip+" errou a senha 12 vezes em 3 minutos e foi bloqueado por 24 horas.", 0)
		e["Usuario"] = "administrador"
	case x < 75:
		p("Regra", "Alerta", "Avisou", "Login certo de financeiro depois de 14 senhas erradas, vindo de "+ip+".", 38)
		e["Usuario"] = "financeiro"
	case x < 78:
		p("Ransomware", "Critico", "Removeu", "O programa fatura.exe começou a criptografar arquivos e foi encerrado e removido.", 0)
	default:
		p("Verificação", "Info", "Registrou", "Porta nova aberta: TCP 8080 (java.exe).", 0)
	}
	return e
}
