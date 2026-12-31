package main

import (
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var arquivosWeb embed.FS

type tratador func(w http.ResponseWriter, r *http.Request, u *sessao)

func (s *SOC) rotasPainel() http.Handler {
	m := http.NewServeMux()
	web, _ := fs.Sub(arquivosWeb, "web")
	m.Handle("GET /", http.FileServerFS(web))
	m.HandleFunc("POST /api/entrar", s.entrar)
	m.HandleFunc("POST /api/convite/ver", s.verConvite)
	m.HandleFunc("POST /api/convite/usar", s.usarConvite)
	com := func(rota string, admin bool, f tratador) {
		m.HandleFunc(rota, func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("__Host-soc")
			var u *sessao
			if err == nil {
				u = s.ses.ver(c.Value)
			}
			if u == nil {
				erro(w, 401, "Entre de novo.")
				return
			}
			if admin && !u.admin {
				erro(w, 403, "Só um administrador pode fazer isso.")
				return
			}
			f(w, r, u)
		})
	}
	com("GET /api/eu", false, func(w http.ResponseWriter, r *http.Request, u *sessao) {
		responde(w, 200, map[string]any{"Nome": u.nome, "Admin": u.admin, "Versao": Versao, "Reservas": s.quantasReservas(u.id)})
	})
	com("POST /api/eu/senha", false, s.apiMinhaSenha)
	com("POST /api/eu/celular", false, s.apiMeuCelular)
	com("POST /api/eu/celular/novo", false, s.apiMeuCelularNovo)
	com("POST /api/eu/reservas", false, s.apiMinhasReservas)
	com("POST /api/equipe/{id}/papel", true, s.apiPapel)
	com("POST /api/sair", false, func(w http.ResponseWriter, r *http.Request, u *sessao) {
		c, _ := r.Cookie("__Host-soc")
		s.ses.sair(c.Value)
		responde(w, 200, map[string]any{"Ok": true})
	})
	com("GET /api/geral", false, s.apiGeral)
	com("GET /api/clientes", false, s.apiClientes)
	com("POST /api/clientes", true, s.apiNovoCliente)
	com("POST /api/clientes/{id}/renomear", true, s.apiRenomear)
	com("DELETE /api/clientes/{id}", true, s.apiExcluirCliente)
	com("POST /api/clientes/{id}/ligar", true, s.apiLigar)
	com("GET /api/maquinas", false, s.apiMaquinas)
	com("GET /api/maquinas/{id}", false, s.apiMaquina)
	com("DELETE /api/maquinas/{id}", true, s.apiExcluirMaquina)
	com("GET /api/eventos", false, s.apiEventos)
	com("GET /api/avisos", false, s.apiAvisos)
	com("GET /api/incidentes", false, s.apiIncidentes)
	com("GET /api/incidentes/{id}", false, s.apiIncidente)
	com("POST /api/incidentes/{id}", false, s.apiMudarIncidente)
	com("DELETE /api/silencios/{id}", false, s.apiTirarSilencio)
	com("POST /api/maquinas/{id}/ordens", false, s.apiNovaOrdem)
	com("POST /api/varias", false, s.apiVarias)
	com("GET /api/ips", false, s.apiIps)
	com("GET /api/regras", false, s.apiRegras)
	com("GET /api/relatorio", false, s.apiRelatorio)
	com("GET /api/ordens", false, s.apiOrdens)
	com("GET /api/ordens/{id}", false, s.apiOrdem)
	com("POST /api/ordens/{id}/cancelar", false, s.apiCancelarOrdem)
	com("GET /api/equipe", true, s.apiEquipe)
	com("POST /api/equipe", true, s.apiNovoUsuario)
	com("POST /api/equipe/{id}/convite", true, s.apiNovoConvite)
	com("DELETE /api/equipe/{id}", true, s.apiExcluirUsuario)
	com("GET /api/pedidos", true, s.apiPedidos)
	com("POST /api/pedidos/aceitar", true, s.apiAceitar)
	com("POST /api/pedidos/recusar", true, s.apiRecusar)
	com("GET /api/sistema", true, s.apiSistema)
	com("POST /api/sistema/endereco", true, s.apiEndereco)
	com("POST /api/sistema/aceite", true, s.apiAceite)
	com("POST /api/maquinas/{id}/cliente", true, s.apiMudarCliente)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-cache")
		// Página de outro site não consegue mandar este cabeçalho.
		if r.Method != "GET" && r.Method != "HEAD" && r.Header.Get("X-Soc") != "1" {
			erro(w, 403, "Pedido recusado.")
			return
		}
		m.ServeHTTP(w, r)
	})
}

type cacheado struct {
	mu  sync.Mutex
	em  time.Time
	val map[int64]map[int]int
}

var cacheContagem cacheado

// Eventos por cliente e gravidade em 24 h. Guardado por 15 s: várias telas abertas custam uma consulta só.
func (s *SOC) contagem24h() map[int64]map[int]int {
	c := &cacheContagem
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.val != nil && time.Since(c.em) < 15*time.Second {
		return c.val
	}
	val := map[int64]map[int]int{}
	rs, err := s.b.r.Query("SELECT maquina, CASE WHEN acao LIKE 'Bloqueou%' THEN 10 ELSE grav END, count(*) FROM eventos INDEXED BY ev_quando WHERE quando > ? GROUP BY 1, 2", time.Now().Add(-24*time.Hour).UnixMilli())
	if err != nil {
		log.Printf("contagem: %v", err)
		return c.val
	}
	defer rs.Close()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for rs.Next() {
		var maq int64
		var g, n int
		rs.Scan(&maq, &g, &n)
		if m := s.maqs[maq]; m != nil {
			if val[m.Cliente] == nil {
				val[m.Cliente] = map[int]int{}
			}
			val[m.Cliente][g] += n
		}
	}
	c.val, c.em = val, time.Now()
	return val
}

func aoVivo(m *Maquina) bool { return time.Now().UnixMilli()-m.Ultimo < 5*60000 }

func (s *SOC) apiGeral(w http.ResponseWriter, r *http.Request, u *sessao) {
	abertos := s.casosAbertos()
	c := s.contagem24h()
	tot := map[int]int{}
	for _, x := range c {
		for g, n := range x {
			tot[g] += n
		}
	}
	var total, vivas, criticas, casosCrit int
	mudo := int64(0) // a que parou de enviar por último
	for _, i := range abertos {
		if i.Grav == 3 {
			casosCrit++
		}
	}
	s.mu.RLock()
	iso := s.isoladas()
	for _, m := range s.maqs {
		total++
		if aoVivo(m) {
			vivas++
		} else {
			mudo = max(mudo, m.Ultimo)
		}
		if m.Resumo.Criticos > 0 {
			criticas++
		}
	}
	s.mu.RUnlock()
	ale, err := s.eventos("e.grav >= 2", nil, 12)
	if err != nil {
		erro(w, 503, "Banco ocupado.")
		return
	}
	ult, _ := s.eventos("1", nil, 14)
	responde(w, 200, map[string]any{"Maquinas": total, "AoVivo": vivas, "ComCriticos": criticas, "Bloqueios24h": tot[10], "Criticos24h": tot[gCritico], "Alertas24h": tot[gAlerta],
		"Isoladas": iso, "Incidentes": abertos[:min(len(abertos), 8)], "Abertos": len(abertos), "CasosCriticos": casosCrit, "MudoHa": mudo, "Alertas": ale, "Ultimos": ult, "Clientes": s.listaClientes(c)})
}

type clienteResp struct {
	Id                                                                   int64
	Nome                                                                 string
	Maquinas, SemSinal, Criticos24h, Alertas24h, Bloqueios24h, Pontuacao int
	Incidentes, PiorCaso                                                 int
}

func (s *SOC) listaClientes(c map[int64]map[int]int) []clienteResp {
	abertos := s.casosAbertos()
	s.mu.RLock()
	defer s.mu.RUnlock()
	por := map[int64]*clienteResp{}
	soma := map[int64][2]int{}
	for id, n := range s.clientes {
		por[id] = &clienteResp{Id: id, Nome: n, Criticos24h: c[id][gCritico], Alertas24h: c[id][gAlerta], Bloqueios24h: c[id][10], Pontuacao: -1}
	}
	for _, i := range abertos {
		if p := por[i.Cliente]; p != nil {
			p.Incidentes++
			p.PiorCaso = max(p.PiorCaso, i.Grav)
		}
	}
	for _, m := range s.maqs {
		p := por[m.Cliente]
		if p == nil {
			continue
		}
		p.Maquinas++
		if !aoVivo(m) {
			p.SemSinal++
		}
		if m.Resumo.Tem {
			x := soma[m.Cliente]
			soma[m.Cliente] = [2]int{x[0] + m.Resumo.Pontuacao, x[1] + 1}
		}
	}
	l := make([]clienteResp, 0, len(por))
	for id, p := range por {
		if x := soma[id]; x[1] > 0 {
			p.Pontuacao = x[0] / x[1]
		}
		l = append(l, *p)
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].PiorCaso != l[j].PiorCaso {
			return l[i].PiorCaso > l[j].PiorCaso
		}
		if l[i].Criticos24h != l[j].Criticos24h {
			return l[i].Criticos24h > l[j].Criticos24h
		}
		if l[i].Alertas24h != l[j].Alertas24h {
			return l[i].Alertas24h > l[j].Alertas24h
		}
		return strings.ToLower(l[i].Nome) < strings.ToLower(l[j].Nome)
	})
	return l
}

func (s *SOC) apiClientes(w http.ResponseWriter, r *http.Request, u *sessao) {
	responde(w, 200, s.listaClientes(s.contagem24h()))
}

func idRota(r *http.Request) int64 { n, _ := strconv.ParseInt(r.PathValue("id"), 10, 64); return n }

func nomeValido(w http.ResponseWriter, r *http.Request) (string, bool) {
	var p struct{ Nome string }
	if !lerCorpo(w, r, 4096, &p) {
		return "", false
	}
	n := strings.TrimSpace(p.Nome)
	if n == "" || len([]rune(n)) > 80 {
		erro(w, 400, "Digite um nome de até 80 letras.")
		return "", false
	}
	return n, true
}

func (s *SOC) apiNovoCliente(w http.ResponseWriter, r *http.Request, u *sessao) {
	n, ok := nomeValido(w, r)
	if !ok {
		return
	}
	res, err := s.b.w.Exec("INSERT INTO clientes(nome, criado) VALUES(?,?)", n, time.Now().UnixMilli())
	if err != nil {
		erro(w, 409, "Já existe um cliente com esse nome.")
		return
	}
	id, _ := res.LastInsertId()
	s.mu.Lock()
	s.clientes[id] = n
	s.mu.Unlock()
	s.auditar(u.nome, ipDe(r), "Criou o cliente "+n)
	responde(w, 200, map[string]any{"Id": id})
}

func (s *SOC) apiRenomear(w http.ResponseWriter, r *http.Request, u *sessao) {
	n, ok := nomeValido(w, r)
	if !ok {
		return
	}
	id := idRota(r)
	s.mu.RLock()
	velho, tem := s.clientes[id]
	s.mu.RUnlock()
	if !tem {
		erro(w, 404, "Cliente não encontrado.")
		return
	}
	if _, err := s.b.w.Exec("UPDATE clientes SET nome = ? WHERE id = ?", n, id); err != nil {
		erro(w, 409, "Já existe um cliente com esse nome.")
		return
	}
	s.mu.Lock()
	s.clientes[id] = n
	s.mu.Unlock()
	s.auditar(u.nome, ipDe(r), "Renomeou o cliente "+velho+" para "+n)
	responde(w, 200, map[string]any{"Ok": true})
}

// Tira máquinas da memória e do banco. Os eventos somem em segundo plano, em lotes.
func (s *SOC) tirarMaquinas(ids map[int64]bool) error {
	tx, err := s.b.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for id := range ids {
		if _, err := tx.Exec("DELETE FROM maquinas WHERE id = ?", id); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM ordens WHERE maquina = ?", id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.mu.Lock()
	for id := range ids {
		delete(s.maqs, id)
	}
	for h, id := range s.chaves {
		if ids[id] {
			delete(s.chaves, h)
		}
	}
	s.mu.Unlock()
	s.ord.mu.Lock()
	for id := range ids {
		delete(s.ord.ativas, id)
		s.ord.acorda(id)
	}
	s.ord.mu.Unlock()
	s.tirarCasos(ids)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for id := range ids {
			for {
				res, err := s.b.w.Exec("DELETE FROM eventos WHERE id IN (SELECT id FROM eventos WHERE maquina = ? LIMIT 2000)", id)
				if err != nil {
					return
				}
				if n, _ := res.RowsAffected(); n == 0 {
					break
				}
				select {
				case <-s.fim:
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
			s.b.w.Exec("DELETE FROM medidas WHERE maquina = ?", id)
		}
	}()
	return nil
}

func (s *SOC) apiExcluirCliente(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	ids := map[int64]bool{}
	s.mu.RLock()
	nome, tem := s.clientes[id]
	for _, m := range s.maqs {
		if m.Cliente == id {
			ids[m.ID] = true
		}
	}
	s.mu.RUnlock()
	if !tem {
		erro(w, 404, "Cliente não encontrado.")
		return
	}
	if err := s.tirarMaquinas(ids); err != nil {
		erro(w, 503, "Não consegui excluir.")
		return
	}
	if _, err := s.b.w.Exec("DELETE FROM clientes WHERE id = ?", id); err != nil {
		erro(w, 503, "Não consegui excluir.")
		return
	}
	s.mu.Lock()
	delete(s.clientes, id)
	s.mu.Unlock()
	s.auditar(u.nome, ipDe(r), fmt.Sprintf("Excluiu o cliente %s e %d máquinas", nome, len(ids)))
	responde(w, 200, map[string]any{"Ok": true})
}

func (s *SOC) apiExcluirMaquina(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	s.mu.RLock()
	m := s.maqs[id]
	nome := ""
	if m != nil {
		nome = m.Nome + " (" + s.clientes[m.Cliente] + ")"
	}
	s.mu.RUnlock()
	if m == nil {
		erro(w, 404, "Máquina não encontrada.")
		return
	}
	if err := s.tirarMaquinas(map[int64]bool{id: true}); err != nil {
		erro(w, 503, "Não consegui excluir.")
		return
	}
	s.auditar(u.nome, ipDe(r), "Excluiu a máquina "+nome)
	responde(w, 200, map[string]any{"Ok": true})
}

// Gera o arquivo que liga as máquinas de um cliente. O código dentro dele vale 7 dias e só serve para entrar.
func (s *SOC) apiLigar(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	s.mu.RLock()
	nome, tem := s.clientes[id]
	s.mu.RUnlock()
	if !tem {
		erro(w, 404, "Cliente não encontrado.")
		return
	}
	ender := s.endereco()
	if ender == "" {
		erro(w, 409, "Falta o endereço do SOC. Informe em Sistema o IP ou nome deste servidor.")
		return
	}
	t := "mds_" + sorteia(24)
	ate := time.Now().AddDate(0, 0, 7)
	if _, err := s.b.w.Exec("INSERT INTO entradas(hash, cliente, expira) VALUES(?,?,?)", hashTxt(t), id, ate.UnixMilli()); err != nil {
		erro(w, 503, "Não consegui gravar.")
		return
	}
	s.auditar(u.nome, ipDe(r), "Gerou o arquivo para ligar máquinas do cliente "+nome)
	url := fmt.Sprintf("https://%s:%d", ender, s.cfg.PortaMaquinas)
	cmd := "@echo off\r\n" +
		"rem Mais Detect SOC - liga esta maquina ao SOC. Vale ate " + ate.Format("02/01/2006") + ".\r\n" +
		"set \"LIGAR=%ProgramFiles%\\MaisDetect\\Ligar-SOC.ps1\"\r\n" +
		"if not exist \"%LIGAR%\" echo O Mais Detect desta maquina nao tem o envio ao SOC. Instale a versao nova e rode de novo.\r\n" +
		"if not exist \"%LIGAR%\" pause\r\n" +
		"if exist \"%LIGAR%\" powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%LIGAR%\" -Url \"" + url + "\" -Codigo \"" + t + "\" -Pin \"" + s.pin + "\"\r\n"
	responde(w, 200, map[string]any{"Arquivo": cmd, "Ate": ate.UnixMilli(), "Url": url})
}

type maqResp struct {
	Id, Cliente                               int64
	Nome, NomeCliente, Versao, SO, Ip         string
	Ultimo                                    int64
	AoVivo, Duplicada, TemEstado              bool
	Cpu, Ram, Disco                           *float64
	Usuarios                                  *int
	Sentinela                                 bool
	Pontuacao, Criticos, Alertas, Descartados int
	Isolada                                   int64
	Acoes                                     int
	Regras                                    string
}

func (s *SOC) paraResp(m *Maquina) maqResp {
	d := 0
	if m.dia == time.Now().Format("2006-01-02") {
		d = m.descartados
	}
	return maqResp{m.ID, m.Cliente, m.Nome, s.clientes[m.Cliente], m.Versao, m.Resumo.SO, m.Ip, m.Ultimo, aoVivo(m), m.Duplicada, m.Resumo.Tem, m.Pulso.Cpu, m.Pulso.Ram, m.Pulso.Disco,
		m.Pulso.Usuarios, m.Pulso.Sentinela, m.Resumo.Pontuacao, m.Resumo.Criticos, m.Resumo.Alertas, d, m.Isolada, m.Acoes, m.Pulso.Regras}
}

type normalResp struct {
	Dias, Amostras  int
	Cpu, Ram, Disco float64
	Enviado, Agora  int64 // bytes numa hora: o de costume e o da hora mais cheia entre a atual e a anterior
	Vezes           float64
}

// O costume da máquina neste horário, uma hora para mais ou para menos, nos últimos 14 dias. Sai do que já está guardado por hora.
func (s *SOC) normal(id int64) *normalResp {
	h := time.Now().Unix() / 3600
	var x normalResp
	var cpu, ram, dis sql.NullFloat64
	var env sql.NullFloat64
	s.b.r.QueryRow(`SELECT count(*), count(DISTINCT hora/24), avg(cpu/n), avg(ram/n), avg(disco/n), avg(CASE WHEN enviado > 0 THEN enviado END) FROM medidas
		WHERE maquina = ? AND hora BETWEEN ? AND ? AND ((hora - ?) % 24 IN (-23, -1, 0))`, id, h-24*14-1, h-22, h).Scan(&x.Amostras, &x.Dias, &cpu, &ram, &dis, &env)
	if x.Dias < 3 {
		return nil
	}
	x.Cpu, x.Ram, x.Disco, x.Enviado = cpu.Float64, ram.Float64, dis.Float64, int64(env.Float64)
	s.b.r.QueryRow("SELECT coalesce(max(enviado), 0) FROM medidas WHERE maquina = ? AND hora >= ?", id, h-1).Scan(&x.Agora)
	// Abaixo de 200 MB numa hora, a diferença não quer dizer nada.
	if x.Enviado > 0 && x.Agora > 200<<20 {
		x.Vezes = float64(x.Agora) / float64(x.Enviado)
	}
	return &x
}

func (s *SOC) apiMaquinas(w http.ResponseWriter, r *http.Request, u *sessao) {
	cli, _ := strconv.ParseInt(r.URL.Query().Get("cliente"), 10, 64)
	l := []maqResp{}
	s.mu.RLock()
	for _, m := range s.maqs {
		if cli == 0 || m.Cliente == cli {
			l = append(l, s.paraResp(m))
		}
	}
	s.mu.RUnlock()
	sort.Slice(l, func(i, j int) bool {
		if l[i].Criticos != l[j].Criticos {
			return l[i].Criticos > l[j].Criticos
		}
		return l[i].Nome < l[j].Nome
	})
	responde(w, 200, l)
}

func (s *SOC) apiMaquina(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	s.mu.RLock()
	m := s.maqs[id]
	var mr maqResp
	cod := ""
	if m != nil {
		mr, cod = s.paraResp(m), m.codigo
	}
	s.mu.RUnlock()
	if m == nil {
		erro(w, 404, "Máquina não encontrada.")
		return
	}
	var est string
	var em int64
	s.b.r.QueryRow("SELECT estado, estadoem FROM maquinas WHERE id = ?", id).Scan(&est, &em)
	if est == "" || !json.Valid([]byte(est)) {
		est = "null"
	}
	type medida struct {
		Hora                     int64
		Cpu, CpuMax, Ram, RamMax float64
	}
	med := []medida{}
	if rs, err := s.b.r.Query("SELECT hora*3600000, cpu/n, cpumax, ram/n, rammax FROM medidas WHERE maquina = ? AND hora > ? ORDER BY hora", id, time.Now().Unix()/3600-168); err == nil {
		for rs.Next() {
			var x medida
			rs.Scan(&x.Hora, &x.Cpu, &x.CpuMax, &x.Ram, &x.RamMax)
			med = append(med, x)
		}
		rs.Close()
	}
	ev, _ := s.eventos("e.maquina = ?", []any{id}, 30)
	ords, _ := s.lerOrdens("maquina = ?", []any{id}, 20)
	casos := []*Incidente{}
	doCaso := s.maquinasDosCasos()
	for _, i := range s.casosAbertos() {
		if doCaso[i.Id][id] {
			casos = append(casos, i)
		}
	}
	responde(w, 200, map[string]any{"Maquina": mr, "Estado": json.RawMessage(est), "EstadoEm": em, "Medidas": med, "Eventos": ev, "Ordens": s.paraTela(ords), "Normal": s.normal(id), "Incidentes": casos, "Codigo": cod})
}

type evResp struct {
	Id, Quando                                              int64
	Regra, Gravidade                                        int
	Tipo, Acao, Mensagem, Origem, Usuario, Maquina, Cliente string
	MaquinaId                                               int64
}

func (s *SOC) eventos(onde string, args []any, n int) ([]evResp, error) {
	rs, err := s.b.r.Query("SELECT e.id, e.quando, e.regra, e.grav, e.tipo, e.acao, e.msg, e.origem, e.usuario, e.maquina FROM eventos e WHERE "+onde+" ORDER BY e.id DESC LIMIT "+strconv.Itoa(n), args...)
	if err != nil {
		log.Printf("eventos: %v", err)
		return nil, err
	}
	defer rs.Close()
	l := []evResp{}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for rs.Next() {
		var x evResp
		if err := rs.Scan(&x.Id, &x.Quando, &x.Regra, &x.Gravidade, &x.Tipo, &x.Acao, &x.Mensagem, &x.Origem, &x.Usuario, &x.MaquinaId); err != nil {
			return nil, err
		}
		if m := s.maqs[x.MaquinaId]; m != nil {
			x.Maquina, x.Cliente = m.Nome, s.clientes[m.Cliente]
		}
		l = append(l, x)
	}
	return l, rs.Err()
}

func (s *SOC) apiEventos(w http.ResponseWriter, r *http.Request, u *sessao) {
	q := r.URL.Query()
	onde, args := []string{"1"}, []any{}
	soma := func(c string, a ...any) { onde = append(onde, c); args = append(args, a...) }
	nq := func(k string) int64 { n, _ := strconv.ParseInt(q.Get(k), 10, 64); return n }
	if n := nq("antes"); n > 0 {
		soma("e.id < ?", n)
	}
	if n := nq("maquina"); n > 0 {
		soma("e.maquina = ?", n)
	}
	if n := nq("cliente"); n > 0 {
		soma("e.maquina IN (SELECT id FROM maquinas WHERE cliente = ?)", n)
	}
	if n := nq("grav"); n == 2 {
		soma("e.grav >= 2")
	} else if n == 3 {
		soma("e.grav >= 2 AND e.grav = 3")
	}
	if n := nq("dias"); n > 0 && n < 4000 {
		soma("e.quando > ?", time.Now().AddDate(0, 0, -int(n)).UnixMilli())
	}
	if t := strings.TrimSpace(corta(q.Get("texto"), 100)); t != "" {
		t = "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(t) + "%"
		soma(`(e.msg LIKE ? ESCAPE '\' OR e.origem LIKE ? ESCAPE '\' OR e.usuario LIKE ? ESCAPE '\' OR e.tipo LIKE ? ESCAPE '\' OR e.maquina IN (SELECT id FROM maquinas WHERE nome LIKE ? ESCAPE '\'))`, t, t, t, t, t)
	}
	l, err := s.eventos(strings.Join(onde, " AND "), args, 101)
	if err != nil {
		erro(w, 503, "Banco ocupado.")
		return
	}
	mais := len(l) > 100
	if mais {
		l = l[:100]
	}
	responde(w, 200, map[string]any{"Itens": l, "Mais": mais})
}

func (s *SOC) apiEquipe(w http.ResponseWriter, r *http.Request, u *sessao) {
	type pessoa struct {
		Id              int64
		Nome            string
		Admin, Pendente bool
		Vencido         bool
		Refaz, Reservas int
		Entrou          int64
	}
	type acao struct {
		Quando             int64
		Usuario, Ip, Texto string
	}
	ps, as := []pessoa{}, []acao{}
	if rs, err := s.b.r.Query("SELECT id, nome, admin, convite <> '', convite <> '' AND conviteate < ?, refaz, (SELECT count(*) FROM reservas WHERE usuario = usuarios.id), entrou FROM usuarios ORDER BY nome", time.Now().UnixMilli()); err == nil {
		for rs.Next() {
			var p pessoa
			rs.Scan(&p.Id, &p.Nome, &p.Admin, &p.Pendente, &p.Vencido, &p.Refaz, &p.Reservas, &p.Entrou)
			ps = append(ps, p)
		}
		rs.Close()
	}
	if rs, err := s.b.r.Query("SELECT quando, usuario, ip, texto FROM auditoria ORDER BY id DESC LIMIT 100"); err == nil {
		for rs.Next() {
			var a acao
			rs.Scan(&a.Quando, &a.Usuario, &a.Ip, &a.Texto)
			as = append(as, a)
		}
		rs.Close()
	}
	responde(w, 200, map[string]any{"Pessoas": ps, "Historico": as, "Eu": u.id})
}

func (s *SOC) apiNovoUsuario(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct {
		Nome  string
		Admin bool
	}
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	c, err := criarConvite(s.b, p.Nome, p.Admin, true, refazTudo)
	if err != nil {
		erro(w, 400, strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
		return
	}
	papel := "analista"
	if p.Admin {
		papel = "administrador"
	}
	s.auditar(u.nome, ipDe(r), "Convidou "+strings.TrimSpace(p.Nome)+" como "+papel)
	responde(w, 200, map[string]any{"Convite": c, "Base": s.basePainel(r)})
}

func (s *SOC) pessoa(id int64) (nome string, admin bool) {
	s.b.r.QueryRow("SELECT nome, admin FROM usuarios WHERE id = ?", id).Scan(&nome, &admin)
	return
}

func (s *SOC) apiNovoConvite(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	var p struct{ Refaz int }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	if p.Refaz < refazTudo || p.Refaz > refazCelular {
		erro(w, 400, "Escolha o que refazer.")
		return
	}
	nome, _ := s.pessoa(id)
	if nome == "" || id == u.id {
		erro(w, 400, "Escolha outra pessoa da equipe.")
		return
	}
	c, err := criarConvite(s.b, nome, false, false, p.Refaz)
	if err != nil {
		erro(w, 400, "Não consegui gerar o convite.")
		return
	}
	s.ses.derrubar(id)
	s.auditar(u.nome, ipDe(r), "Gerou novo acesso para "+nome+" ("+[]string{"senha e celular", "só a senha", "só o celular"}[p.Refaz]+")")
	responde(w, 200, map[string]any{"Convite": c, "Base": s.basePainel(r)})
}

func (s *SOC) apiExcluirUsuario(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	nome, _ := s.pessoa(id)
	if nome == "" || id == u.id {
		erro(w, 400, "Você não pode excluir o seu próprio acesso.")
		return
	}
	if _, err := s.b.w.Exec("DELETE FROM usuarios WHERE id = ?", id); err != nil {
		erro(w, 503, "Não consegui excluir.")
		return
	}
	s.ses.derrubar(id)
	s.auditar(u.nome, ipDe(r), "Excluiu o acesso de "+nome)
	responde(w, 200, map[string]any{"Ok": true})
}

func (s *SOC) apiSistema(w http.ResponseWriter, r *http.Request, u *sessao) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	var n, antigo int64
	s.b.r.QueryRow("SELECT count(*), coalesce(min(quando),0) FROM eventos").Scan(&n, &antigo)
	seg := time.Since(s.inicio).Seconds()
	var d int64
	hora := ""
	if s.b.r.QueryRow("SELECT desvio FROM usuarios WHERE id = ?", u.id).Scan(&d); d < -folgaCodigo || d > folgaCodigo {
		hora = textoDesvio(d)
	}
	responde(w, 200, map[string]any{"HoraErrada": hora, "Versao": Versao, "Ligado": int(seg), "MemoriaMB": float64(ms.Sys-ms.HeapReleased) / 1048576, "TetoMemoriaMB": s.cfg.TetoMemoriaMB,
		"DiscoMB": s.b.usadoMB(), "TetoDiscoMB": s.cfg.TetoDiscoMB, "Eventos": n, "MaisAntigo": antigo, "GuardarDias": s.cfg.GuardarDias,
		"Envios": s.recebidos.Load(), "RecebidoMB": float64(s.bytesRec.Load()) / 1048576, "PorSegundo": float64(s.recebidos.Load()) / max(seg, 1),
		"PedirAceite": s.pedirAceite(), "Endereco": s.endereco(), "PortaMaquinas": s.cfg.PortaMaquinas, "PortaPainel": s.cfg.PortaPainel, "Pin": s.pin})
}
