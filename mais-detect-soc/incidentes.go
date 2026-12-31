package main

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Incidentes: os alertas de uma mesma história viram um caso só, com dono, linha do tempo e próximos passos.
// Quem agrupa é o gravador, um de cada vez, logo depois de os eventos estarem no disco.

const (
	juntaSemDono = 6 * time.Hour  // alerta novo na mesma máquina entra no caso aberto que mexeu nesse prazo
	juntaComDono = 48 * time.Hour // com alguém atendendo, o caso segue juntando por mais tempo
	juntaOrigem  = time.Hour      // mesma origem de fora em outra máquina do cliente
	maxNoCaso    = 500            // acima disso o caso só conta
)

const (
	iAberto, iAtendendo, iEncerrado = "Aberto", "Em atendimento", "Encerrado"
)

type Incidente struct {
	Id, Cliente, Maquina     int64
	Grav, Regra              int // 3 crítico, 2 alto, 1 médio
	Tipo, Mensagem           string
	Origem, Usuario          string
	Dono, Estado, Resultado  string
	Aberto, Ultimo, Fim      int64
	Alertas, Maquinas        int
	Passos                   map[string]passo
	NomeMaquina, NomeCliente string
	origens                  map[string]bool
	maqs                     map[int64]bool
	eventos                  int
}

type passo struct {
	Quem   string
	Quando int64
}

type casos struct {
	mu       sync.Mutex
	abertos  map[int64]*Incidente
	silencio map[string]bool
}

type evNovo struct {
	id, maq, quando int64
	Evento
	grav int
}

func chaveSil(maq int64, regra int, tipo string) string {
	return strconv.FormatInt(maq, 10) + "|" + strconv.Itoa(regra) + "|" + tipo
}

func deFora(o string) bool {
	ip := net.ParseIP(o)
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

const colInc = "id, cliente, maquina, grav, regra, tipo, msg, origem, usuario, dono, estado, resultado, aberto, ultimo, fim, alertas, maquinas, passos"

func (s *SOC) lerIncidentes(onde string, args []any, n int) ([]*Incidente, error) {
	rs, err := s.b.r.Query("SELECT "+colInc+" FROM incidentes WHERE "+onde+" ORDER BY id DESC LIMIT "+strconv.Itoa(n), args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	l := []*Incidente{}
	for rs.Next() {
		i := &Incidente{}
		var p string
		if err := rs.Scan(&i.Id, &i.Cliente, &i.Maquina, &i.Grav, &i.Regra, &i.Tipo, &i.Mensagem, &i.Origem, &i.Usuario, &i.Dono, &i.Estado, &i.Resultado, &i.Aberto, &i.Ultimo, &i.Fim, &i.Alertas, &i.Maquinas, &p); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(p), &i.Passos)
		l = append(l, i)
	}
	return l, rs.Err()
}

// Traz de volta as origens e máquinas que já estão no caso.
func (s *SOC) lembrarCaso(i *Incidente) error {
	i.origens, i.maqs, i.eventos = map[string]bool{}, map[int64]bool{i.Maquina: true}, 0
	rs, err := s.b.r.Query("SELECT origem, maquina, count(*) FROM eventos WHERE incidente = ? AND incidente > 0 GROUP BY 1, 2", i.Id)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var o string
		var m int64
		var n int
		if err := rs.Scan(&o, &m, &n); err != nil {
			return err
		}
		if o != "" {
			i.origens[o] = true
		}
		i.maqs[m] = true
		i.eventos += n
	}
	return rs.Err()
}

// A máquina mudou de cliente: os casos dela vão junto.
func (s *SOC) mudarCasos(maq, cliente int64) {
	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	if _, err := s.b.w.Exec("UPDATE incidentes SET cliente = ? WHERE maquina = ?", cliente, maq); err != nil {
		log.Printf("casos da máquina %d: %v", maq, err)
		return
	}
	for _, i := range s.inc.abertos {
		if i.Maquina == maq {
			i.Cliente = cliente
		}
	}
}

func (s *SOC) carregarIncidentes() error {
	s.inc.abertos, s.inc.silencio = map[int64]*Incidente{}, map[string]bool{}
	l, err := s.lerIncidentes("fim = 0", nil, 5000)
	if err != nil {
		return err
	}
	for _, i := range l {
		if err := s.lembrarCaso(i); err != nil {
			return err
		}
		s.inc.abertos[i.Id] = i
	}
	rs, err := s.b.r.Query("SELECT maquina, regra, tipo FROM silencios")
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var m int64
		var r int
		var t string
		rs.Scan(&m, &r, &t)
		s.inc.silencio[chaveSil(m, r, t)] = true
	}
	return rs.Err()
}

func (s *SOC) guardarIncidente(i *Incidente) error {
	p, _ := json.Marshal(i.Passos)
	_, err := s.b.w.Exec("UPDATE incidentes SET maquina=?, grav=?, regra=?, tipo=?, msg=?, origem=?, usuario=?, dono=?, estado=?, resultado=?, ultimo=?, fim=?, alertas=?, maquinas=?, passos=? WHERE id=?",
		i.Maquina, i.Grav, i.Regra, i.Tipo, i.Mensagem, i.Origem, i.Usuario, i.Dono, i.Estado, i.Resultado, i.Ultimo, i.Fim, i.Alertas, i.Maquinas, string(p), i.Id)
	if err != nil {
		log.Printf("incidente %d: %v", i.Id, err)
	}
	return err
}

func (s *SOC) notar(inc int64, quem, texto string) {
	if _, err := s.b.w.Exec("INSERT INTO notas(incidente, quando, usuario, texto) VALUES(?,?,?,?)", inc, time.Now().UnixMilli(), quem, texto); err != nil {
		log.Printf("nota do incidente %d: %v", inc, err)
	}
}

// O caso aberto a que o evento pertence. Chamar com s.inc.mu travado.
func (s *SOC) casoDe(e *evNovo, cliente int64) *Incidente {
	agora := time.Now().UnixMilli()
	var melhor *Incidente
	for _, i := range s.inc.abertos {
		prazo := juntaSemDono
		if i.Dono != "" {
			prazo = juntaComDono
		}
		serve := i.maqs[e.maq] && agora-i.Ultimo < prazo.Milliseconds()
		if !serve && i.Cliente == cliente && deFora(e.Origem) && i.origens[e.Origem] {
			serve = agora-i.Ultimo < juntaOrigem.Milliseconds()
		}
		// O caso da própria máquina vale mais que o de outra atacada pela mesma origem.
		if serve && (melhor == nil || (i.maqs[e.maq] && !melhor.maqs[e.maq]) || (i.maqs[e.maq] == melhor.maqs[e.maq] && i.Ultimo > melhor.Ultimo)) {
			melhor = i
		}
	}
	return melhor
}

func (s *SOC) agrupar(evs []evNovo) {
	clis := map[int64]int64{}
	s.mu.RLock()
	for _, e := range evs {
		if m := s.maqs[e.maq]; m != nil {
			clis[e.maq] = m.Cliente
		}
	}
	s.mu.RUnlock()
	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	mudou := map[int64]*Incidente{}
	for k := range evs {
		e := &evs[k]
		cli := clis[e.maq]
		// Mudança de configuração e resultado de ação pedida aqui não são ataque.
		if cli == 0 || e.Tipo == "SOC" || (e.Tipo == "Configuração" && e.grav < gCritico) {
			continue
		}
		g := e.grav
		if e.Tipo == "Sinal" {
			g = 1
		}
		i := s.casoDe(e, cli)
		if e.grav < gAlerta {
			if i == nil {
				continue
			}
			if e.Tipo == "Sinal" {
				// Só estava sem sinal e ninguém pegou: a volta encerra sozinha.
				if i.Tipo == "Sinal" && i.Grav == 1 && i.Dono == "" {
					i.Estado, i.Resultado, i.Fim = iEncerrado, "A máquina voltou a enviar dados.", time.Now().UnixMilli()
					delete(s.inc.abertos, i.Id)
				}
			} else if e.Origem == "" || !i.origens[e.Origem] {
				continue
			}
		} else if s.inc.silencio[chaveSil(e.maq, e.Regra, e.Tipo)] {
			continue
		}
		if i == nil {
			i = &Incidente{Cliente: cli, Maquina: e.maq, Grav: g, Regra: e.Regra, Tipo: e.Tipo, Mensagem: e.Mensagem, Origem: e.Origem, Usuario: e.Usuario, Estado: iAberto, Aberto: e.quando, Maquinas: 1, Passos: map[string]passo{},
				origens: map[string]bool{}, maqs: map[int64]bool{e.maq: true}}
			r, err := s.b.w.Exec("INSERT INTO incidentes(cliente, maquina, grav, regra, tipo, msg, origem, usuario, estado, aberto, ultimo) VALUES(?,?,?,?,?,?,?,?,?,?,?)", cli, e.maq, g, e.Regra, e.Tipo, e.Mensagem, e.Origem, e.Usuario, i.Estado, i.Aberto, e.quando)
			if err != nil {
				log.Printf("abrir incidente: %v", err)
				return
			}
			i.Id, _ = r.LastInsertId()
			s.inc.abertos[i.Id] = i
			// O que a mesma origem ou o mesmo usuário fez nesta máquina pouco antes já entra na história.
			if e.Origem != "" || e.Usuario != "" {
				if r, err := s.b.w.Exec("UPDATE eventos SET incidente = ? WHERE maquina = ? AND id BETWEEN ? AND ? AND incidente = 0 AND quando >= ? AND ((origem <> '' AND origem = ?) OR (usuario <> '' AND usuario = ?))",
					i.Id, e.maq, e.id-5000, e.id-1, e.quando-15*60000, e.Origem, e.Usuario); err == nil {
					n, _ := r.RowsAffected()
					if i.eventos += int(n); n > 0 {
						s.b.w.QueryRow("SELECT count(*) FROM eventos WHERE incidente = ? AND grav >= 2", i.Id).Scan(&i.Alertas)
					}
				}
			}
		} else if e.grav >= gAlerta && g > i.Grav {
			// O caso leva o nome do que aconteceu de mais grave.
			i.Grav, i.Regra, i.Tipo, i.Mensagem = g, e.Regra, e.Tipo, e.Mensagem
			if e.Usuario != "" {
				i.Usuario = e.Usuario
			}
			if e.Origem != "" {
				i.Origem = e.Origem
			}
		}
		if i.Usuario == "" {
			i.Usuario = e.Usuario
		}
		if i.Origem == "" {
			i.Origem = e.Origem
		}
		if e.Origem != "" && len(i.origens) < 200 {
			i.origens[e.Origem] = true
		}
		i.maqs[e.maq] = true
		i.Maquinas = len(i.maqs)
		if e.grav >= gAlerta {
			i.Alertas++
			i.Ultimo = time.Now().UnixMilli()
		}
		if i.eventos < maxNoCaso || e.grav >= gCritico {
			s.b.w.Exec("UPDATE eventos SET incidente = ? WHERE id = ?", i.Id, e.id)
			i.eventos++
		}
		mudou[i.Id] = i
	}
	for _, i := range mudou {
		s.guardarIncidente(i)
	}
}

// Caso aberto da máquina, para a ação pedida entrar na linha do tempo dele.
func (s *SOC) casoDaMaquina(maq int64) int64 {
	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	var m *Incidente
	for _, i := range s.inc.abertos {
		if i.maqs[maq] && (m == nil || i.Ultimo > m.Ultimo) {
			m = i
		}
	}
	if m == nil {
		return 0
	}
	return m.Id
}

// Cópias dos casos abertos, do mais grave e antigo para o mais leve, já com os nomes.
func (s *SOC) casosAbertos() []*Incidente {
	s.inc.mu.Lock()
	l := make([]*Incidente, 0, len(s.inc.abertos))
	for _, i := range s.inc.abertos {
		c := *i
		c.Passos = nil
		l = append(l, &c)
	}
	s.inc.mu.Unlock()
	sort.Slice(l, func(a, b int) bool {
		if l[a].Grav != l[b].Grav {
			return l[a].Grav > l[b].Grav
		}
		return l[a].Aberto > l[b].Aberto
	})
	s.nomesInc(l)
	return l
}

func (s *SOC) nomesInc(l []*Incidente) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, i := range l {
		i.NomeCliente = s.clientes[i.Cliente]
		if m := s.maqs[i.Maquina]; m != nil {
			i.NomeMaquina = m.Nome
		}
	}
}

func (s *SOC) tirarCasos(maqs map[int64]bool) {
	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	for id, i := range s.inc.abertos {
		if maqs[i.Maquina] {
			delete(s.inc.abertos, id)
		}
	}
	for m := range maqs {
		s.b.w.Exec("DELETE FROM notas WHERE incidente IN (SELECT id FROM incidentes WHERE maquina = ?)", m)
		s.b.w.Exec("DELETE FROM incidentes WHERE maquina = ?", m)
		s.b.w.Exec("DELETE FROM silencios WHERE maquina = ?", m)
	}
}

// ---- painel

func (s *SOC) apiIncidentes(w http.ResponseWriter, r *http.Request, u *sessao) {
	fe, err := s.lerIncidentes("fim > 0", nil, 100)
	if err != nil {
		erro(w, 503, "Banco ocupado.")
		return
	}
	s.nomesInc(fe)
	type sil struct {
		Id, Maquina      int64
		Regra            int
		Tipo, Quem, Nome string
		Quando           int64
	}
	si := []sil{}
	if rs, err := s.b.r.Query("SELECT id, maquina, regra, tipo, quem, quando FROM silencios ORDER BY id DESC LIMIT 200"); err == nil {
		for rs.Next() {
			var x sil
			rs.Scan(&x.Id, &x.Maquina, &x.Regra, &x.Tipo, &x.Quem, &x.Quando)
			si = append(si, x)
		}
		rs.Close()
	}
	s.mu.RLock()
	for i := range si {
		if m := s.maqs[si[i].Maquina]; m != nil {
			si[i].Nome = m.Nome + ", " + s.clientes[m.Cliente]
		}
	}
	s.mu.RUnlock()
	responde(w, 200, map[string]any{"Abertos": s.casosAbertos(), "Encerrados": fe, "Silencios": si, "Eu": u.nome})
}

func (s *SOC) apiIncidente(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	l, err := s.lerIncidentes("id = ?", []any{id}, 1)
	if err != nil || len(l) == 0 {
		erro(w, 404, "Incidente não encontrado.")
		return
	}
	i := l[0]
	s.nomesInc(l)
	evs, _ := s.eventos("e.incidente = ? AND e.incidente > 0", []any{id}, 300)
	ords, _ := s.lerOrdens("incidente = ? AND incidente > 0", []any{id}, 100)
	type nota struct {
		Quando         int64
		Usuario, Texto string
	}
	ns := []nota{}
	if rs, err := s.b.r.Query("SELECT quando, usuario, texto FROM notas WHERE incidente = ? ORDER BY id DESC LIMIT 200", id); err == nil {
		for rs.Next() {
			var n nota
			rs.Scan(&n.Quando, &n.Usuario, &n.Texto)
			ns = append(ns, n)
		}
		rs.Close()
	}
	ids := map[int64]bool{i.Maquina: true}
	for _, e := range evs {
		ids[e.MaquinaId] = true
	}
	ms, total := []maqResp{}, 0
	s.mu.RLock()
	for _, m := range s.maqs {
		if m.Cliente == i.Cliente {
			total++
		}
		if ids[m.ID] {
			ms = append(ms, s.paraResp(m))
		}
	}
	s.mu.RUnlock()
	sort.Slice(ms, func(a, b int) bool {
		return ms[a].Id == i.Maquina || (ms[b].Id != i.Maquina && ms[a].Nome < ms[b].Nome)
	})
	responde(w, 200, map[string]any{"Incidente": i, "Eventos": evs, "Ordens": s.paraTela(ords), "Notas": ns, "Maquinas": ms, "NoCliente": total, "Pessoas": s.pessoas(), "Eu": u.nome})
}

func (s *SOC) pessoas() []string {
	l := []string{}
	if rs, err := s.b.r.Query("SELECT nome FROM usuarios WHERE senha <> '' ORDER BY nome"); err == nil {
		for rs.Next() {
			var n string
			rs.Scan(&n)
			l = append(l, n)
		}
		rs.Close()
	}
	return l
}

var rePasso = regexp.MustCompile(`^[a-z]{2,20}$`)

func (s *SOC) apiMudarIncidente(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	var p struct {
		Fazer, Usuario, Passo, Texto, Resultado string
		Feito, Silenciar                        bool
	}
	if !lerCorpo(w, r, 16<<10, &p) {
		return
	}
	p.Texto = curto(p.Texto, 1000)
	var gente []string
	if p.Fazer == "dono" {
		gente = s.pessoas()
	}
	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	i := s.inc.abertos[id]
	if i == nil {
		l, err := s.lerIncidentes("id = ?", []any{id}, 1)
		if err != nil || len(l) == 0 {
			erro(w, 404, "Incidente não encontrado.")
			return
		}
		if p.Fazer != "reabrir" && p.Fazer != "nota" {
			erro(w, 409, "Este incidente já foi encerrado.")
			return
		}
		i = l[0]
	}
	velho, nota := *i, ""
	agora := time.Now().UnixMilli()
	switch p.Fazer {
	case "dono":
		if p.Usuario == "" {
			i.Dono, i.Estado, nota = "", iAberto, "Deixou o caso sem dono."
			break
		}
		if !slices.Contains(gente, p.Usuario) {
			erro(w, 400, "Esta pessoa não está na equipe.")
			return
		}
		i.Dono, i.Estado = p.Usuario, iAtendendo
		if nota = "Passou o caso para " + p.Usuario + "."; p.Usuario == u.nome {
			nota = "Assumiu o caso."
		}
	case "passo":
		if !rePasso.MatchString(p.Passo) || (len(i.Passos) >= 20 && p.Feito) {
			erro(w, 400, "Passo desconhecido.")
			return
		}
		n := map[string]passo{}
		for k, v := range i.Passos {
			n[k] = v
		}
		if delete(n, p.Passo); p.Feito {
			n[p.Passo] = passo{u.nome, agora}
		}
		i.Passos = n
	case "nota":
		if p.Texto == "" {
			erro(w, 400, "Escreva a anotação.")
			return
		}
		s.notar(id, u.nome, p.Texto)
		responde(w, 200, map[string]any{"Ok": true})
		return
	case "encerrar":
		switch p.Resultado {
		case "Resolvido", "Falso positivo", "Já era esperado":
		default:
			erro(w, 400, "Escolha como terminou.")
			return
		}
		if i.Estado, i.Resultado, i.Fim, nota = iEncerrado, p.Resultado, agora, "Encerrou o caso: "+p.Resultado+"."; p.Texto != "" {
			i.Resultado += ". " + p.Texto
			nota += " " + p.Texto
		}
		if i.Dono == "" {
			i.Dono = u.nome
		}
	case "reabrir":
		if i.Fim == 0 {
			erro(w, 409, "Este incidente já está aberto.")
			return
		}
		i.Estado, i.Resultado, i.Fim, i.Dono, i.Ultimo, nota = iAtendendo, "", 0, u.nome, agora, "Reabriu o caso."
	default:
		erro(w, 400, "Pedido desconhecido.")
		return
	}
	if s.guardarIncidente(i) != nil {
		*i = velho
		erro(w, 503, "Não consegui gravar.")
		return
	}
	if nota != "" {
		s.notar(id, u.nome, nota)
	}
	switch p.Fazer {
	case "encerrar":
		delete(s.inc.abertos, id)
		if p.Silenciar {
			if _, err := s.b.w.Exec("INSERT OR IGNORE INTO silencios(maquina, regra, tipo, quem, quando) VALUES(?,?,?,?,?)", i.Maquina, i.Regra, i.Tipo, u.nome, agora); err == nil {
				s.inc.silencio[chaveSil(i.Maquina, i.Regra, i.Tipo)] = true
			}
		}
		s.auditar(u.nome, ipDe(r), "Encerrou o incidente "+strconv.FormatInt(id, 10)+": "+i.Resultado)
	case "reabrir":
		if i.origens == nil {
			if err := s.lembrarCaso(i); err != nil {
				log.Printf("reabrir incidente %d: %v", id, err)
			}
		}
		s.inc.abertos[id] = i
	}
	responde(w, 200, map[string]any{"Ok": true})
}

func (s *SOC) apiTirarSilencio(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	var m int64
	var re int
	var t string
	if s.b.r.QueryRow("SELECT maquina, regra, tipo FROM silencios WHERE id = ?", id).Scan(&m, &re, &t) != nil {
		erro(w, 404, "Não existe mais.")
		return
	}
	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	if _, err := s.b.w.Exec("DELETE FROM silencios WHERE id = ?", id); err != nil {
		erro(w, 503, "Não consegui gravar.")
		return
	}
	delete(s.inc.silencio, chaveSil(m, re, t))
	s.auditar(u.nome, ipDe(r), "Voltou a abrir incidentes de "+t+" em uma máquina")
	responde(w, 200, map[string]any{"Ok": true})
}

func (s *SOC) maquinasDosCasos() map[int64]map[int64]bool {
	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	r := map[int64]map[int64]bool{}
	for id, i := range s.inc.abertos {
		r[id] = map[int64]bool{}
		for m := range i.maqs {
			r[id][m] = true
		}
	}
	return r
}
