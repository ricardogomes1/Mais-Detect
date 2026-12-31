package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	gInfo    = 1
	gAlerta  = 2
	gCritico = 3

	maxCorpo      = 2 << 20
	maxEstado     = 256 << 10 // o resumo de uma máquina tem poucos KB
	maxDia        = 5000      // eventos comuns por máquina por dia
	maxDiaCritico = 20000     // com os críticos
	semSinalMin   = 10
)

var reRegras = regexp.MustCompile(`^[AOD-]{0,200}$`)

type Pulso struct {
	Cpu, Ram, Disco *float64
	Usuarios        *int
	Boot            string
	Sentinela       bool
	Enviado         *int64 `json:",omitempty"` // bytes que saíram pela rede desde o sinal anterior
	Regras          string `json:",omitempty"` // uma letra por regra: A, O, D
}

type Maquina struct {
	ID, Cliente            int64
	Guid, Nome, Versao     string
	Ip                     string
	Ultimo                 int64 // ms
	Pulso                  Pulso
	EstadoHash             string
	EstadoEm               int64
	Resumo                 Resumo
	SemSinal, Duplicada    bool
	sujo                   bool
	dia                    string
	noDia, descartados     int
	hora                   int64
	n                      int
	sCpu, mCpu, sRam, mRam float64
	sDisco                 float64
	enviado                int64
	outroNome              string
	outroEm                int64
	criada                 int64
	sozinha                string // rede de onde entrou sozinha, sem código nem aceite da equipe
	codigo                 string // o mesmo que aparece na máquina
	Isolada                int64  // até quando fica fora da rede, em ms
	Acoes                  int    // aceita ordens do SOC?
}

const (
	acoesNaoSei = iota // proteção antiga, que só envia
	acoesSim
	acoesRecusa
)

// O que a lista de máquinas precisa do estado, sem abrir o JSON inteiro a cada tela.
type Resumo struct {
	Pontuacao, Criticos, Alertas int
	SO                           string
	Tem                          bool
}

type Evento struct {
	Id, Quando, Tipo, Gravidade, Acao, Mensagem, Origem, Usuario string
	Regra                                                        int
}

type pedidoGravar struct {
	maq    int64
	evs    []Evento
	quando []int64
	estado string
	hash   string
	ip     string
	nome   string
	versao string
	pronto chan error
}

type SOC struct {
	cfg                 Config
	pasta               string
	b                   *Banco
	mu                  sync.RWMutex
	maqs                map[int64]*Maquina
	chaves              map[string]int64 // hash da chave -> máquina
	clientes            map[int64]string
	pedidos             map[string]*pedidoMaq // hash da chave -> máquina esperando ser aceita
	recusados           map[string]int64
	fila                chan pedidoGravar
	inicio              time.Time
	recebidos, bytesRec atomic.Int64
	tent, tentMaq       tentativas // painel e porta das máquinas: encher um não fecha o outro
	cheio               atomic.Bool
	avisoCota           string
	ses                 sessoes
	senhaSem            chan struct{}
	acertos             acertos
	troca               trocas
	ord                 ordens
	inc                 casos
	pin                 string
	fim                 chan struct{}
	wg                  sync.WaitGroup
}

func hashTxt(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func sorteia(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func corta(s string, n int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "?")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func novoSOC(pasta string, cfg Config) (*SOC, error) {
	b, err := abrirBanco(pasta)
	if err != nil {
		return nil, err
	}
	s := &SOC{cfg: cfg, pasta: pasta, b: b, maqs: map[int64]*Maquina{}, chaves: map[string]int64{}, clientes: map[int64]string{}, pedidos: map[string]*pedidoMaq{}, recusados: map[string]int64{},
		fila: make(chan pedidoGravar, 256), inicio: time.Now(), senhaSem: make(chan struct{}, 1), fim: make(chan struct{})}
	s.tent.m, s.tentMaq.m = map[string]*tentativa{}, map[string]*tentativa{}
	s.ses.m = map[string]*sessao{}
	if err := s.carregar(); err != nil {
		b.fechar()
		return nil, err
	}
	if err := s.carregarIncidentes(); err != nil {
		b.fechar()
		return nil, err
	}
	if err := s.carregarOrdens(); err != nil {
		b.fechar()
		return nil, err
	}
	s.wg.Add(2)
	go s.gravador()
	go s.rotina()
	return s, nil
}

func (s *SOC) carregar() error {
	rs, err := s.b.r.Query("SELECT id, nome FROM clientes")
	if err != nil {
		return err
	}
	for rs.Next() {
		var id int64
		var n string
		if err := rs.Scan(&id, &n); err != nil {
			rs.Close()
			return err
		}
		s.clientes[id] = n
	}
	rs.Close()
	rs, err = s.b.r.Query("SELECT id, cliente, guid, nome, chave, versao, ultimo, ip, pulso, estado, estadohash, estadoem, criada, sozinha, codigo FROM maquinas")
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		m := &Maquina{}
		var chave, pulso, estado string
		if err := rs.Scan(&m.ID, &m.Cliente, &m.Guid, &m.Nome, &chave, &m.Versao, &m.Ultimo, &m.Ip, &pulso, &estado, &m.EstadoHash, &m.EstadoEm, &m.criada, &m.sozinha, &m.codigo); err != nil {
			return err
		}
		json.Unmarshal([]byte(pulso), &m.Pulso)
		m.Resumo = resumir(estado)
		// Quem já estava sem sinal antes de o SOC reiniciar não gera aviso de novo.
		m.SemSinal = time.Since(time.UnixMilli(m.Ultimo)) > time.Hour
		s.maqs[m.ID] = m
		s.chaves[chave] = m.ID
	}
	return rs.Err()
}

func resumir(estado string) Resumo {
	var e struct {
		Pontuacao int
		Resumo    struct{ Critico, Alerta int }
		Sistema   struct{ SO string }
	}
	if estado == "" || json.Unmarshal([]byte(estado), &e) != nil {
		return Resumo{}
	}
	return Resumo{e.Pontuacao, e.Resumo.Critico, e.Resumo.Alerta, corta(e.Sistema.SO, 120), true}
}

func responde(w http.ResponseWriter, cod int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(cod)
	json.NewEncoder(w).Encode(v)
}

type erroResp struct{ Erro string }

func erro(w http.ResponseWriter, cod int, t string) { responde(w, cod, erroResp{t}) }

func portador(r *http.Request) string {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(t) > 200 {
		return ""
	}
	return strings.TrimSpace(t)
}

func lerCorpo(w http.ResponseWriter, r *http.Request, max int64, v any) bool {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		var g *http.MaxBytesError
		if errors.As(err, &g) {
			erro(w, 413, "Envio grande demais.")
		} else {
			erro(w, 400, "Envio incompleto.")
		}
		return false
	}
	if json.Unmarshal(b, v) != nil {
		erro(w, 400, "Envio ilegível.")
		return false
	}
	return true
}

func (s *SOC) rotasMaquinas() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /api/v1/entrar", s.entrarMaquina)
	m.HandleFunc("POST /api/v1/pedir", s.pedirEntrada)
	m.HandleFunc("POST /api/v1/envio", s.envio)
	m.HandleFunc("POST /api/v1/ordens", s.esperarOrdens)
	m.HandleFunc("POST /api/v1/resultado", s.receberResultado)
	return m
}

// Primeira conversa: troca o código do cliente (vale 7 dias) por uma chave só daquela máquina.
func (s *SOC) entrarMaquina(w http.ResponseWriter, r *http.Request) {
	ip := ipDe(r)
	if s.tentMaq.bloqueado("m|"+redeDe(ip), 30) {
		erro(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
		return
	}
	var cliente int64
	err := s.b.r.QueryRow("SELECT cliente FROM entradas WHERE hash = ? AND expira > ?", hashTxt(portador(r)), time.Now().UnixMilli()).Scan(&cliente)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.tentMaq.falhou("m|" + redeDe(ip))
			erro(w, 401, "Código inválido ou vencido.")
		} else {
			erro(w, 503, "Banco ocupado.")
		}
		return
	}
	var p struct{ Guid, Maquina, Versao string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	p.Guid, p.Maquina, p.Versao = corta(strings.ToLower(p.Guid), 64), corta(p.Maquina, 64), corta(p.Versao, 20)
	if len(p.Guid) < 16 || p.Maquina == "" {
		erro(w, 400, "Falta a identificação da máquina.")
		return
	}
	chave := "mdm_" + sorteia(32)
	h := hashTxt(chave)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.registrarMaquina(cliente, p.Guid, p.Maquina, p.Versao, ip, h, time.Now().UnixMilli()); err != nil {
		log.Printf("entrada de máquina: %v", err)
		erro(w, 503, "Não consegui gravar.")
		return
	}
	responde(w, 200, map[string]any{"Chave": chave, "Cliente": s.clientes[cliente]})
}

// Cria a máquina no cliente, ou troca a chave se ela já existe. Chamar com s.mu travado.
func (s *SOC) registrarMaquina(cliente int64, guid, nome, versao, ip, h string, agora int64) error {
	var id int64
	var velha string
	err := s.b.w.QueryRow("SELECT id, chave FROM maquinas WHERE cliente = ? AND guid = ?", cliente, guid).Scan(&id, &velha)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var res sql.Result
		if res, err = s.b.w.Exec("INSERT INTO maquinas(cliente, guid, nome, chave, versao, criada, ultimo, ip) VALUES(?,?,?,?,?,?,?,?)", cliente, guid, nome, h, versao, agora, agora, ip); err == nil {
			id, _ = res.LastInsertId()
			s.maqs[id] = &Maquina{ID: id, Cliente: cliente, Guid: guid, Nome: nome, Versao: versao, Ultimo: agora, Ip: ip, criada: agora}
		}
	case err == nil:
		// Mesma máquina ligada de novo: a chave antiga deixa de valer.
		if _, err = s.b.w.Exec("UPDATE maquinas SET chave = ?, nome = ? WHERE id = ?", h, nome, id); err == nil {
			delete(s.chaves, velha)
			if m := s.maqs[id]; m != nil {
				m.Nome = nome
			}
		}
	}
	if err != nil {
		return err
	}
	s.chaves[h] = id
	return nil
}

func gravidade(t string) int {
	switch t {
	case "Critico":
		return gCritico
	case "Alerta":
		return gAlerta
	}
	return gInfo
}

func num(p *float64) *float64 {
	if p == nil || !(*p >= 0 && *p <= 100) {
		return nil
	}
	return p
}

func (s *SOC) envio(w http.ResponseWriter, r *http.Request) {
	h := hashTxt(portador(r))
	s.mu.RLock()
	id, ok := s.chaves[h]
	s.mu.RUnlock()
	if !ok {
		erro(w, 401, "Chave recusada.")
		return
	}
	var p struct {
		Maquina, Versao, EstadoHash string
		Pulso                       Pulso
		Eventos                     []json.RawMessage
		Estado                      json.RawMessage
		Acoes                       *bool
	}
	if r.ContentLength > 0 {
		s.bytesRec.Add(r.ContentLength)
	}
	if !lerCorpo(w, r, maxCorpo, &p) {
		return
	}
	if len(p.Eventos) > 1000 {
		erro(w, 400, "Eventos demais num envio.")
		return
	}
	s.recebidos.Add(1)
	agora := time.Now()
	ms := agora.UnixMilli()
	ip := ipDe(r)
	ped := pedidoGravar{maq: id, ip: ip}
	hoje := agora.Format("2006-01-02")

	s.mu.Lock()
	m := s.maqs[id]
	if m == nil {
		s.mu.Unlock()
		erro(w, 401, "Máquina removida.")
		return
	}
	if s.cheio.Load() && m.estreante(ms) {
		s.mu.Unlock()
		erro(w, 503, "O SOC está sem espaço em disco.")
		return
	}
	voltou := m.SemSinal
	parada := m.Ultimo
	m.SemSinal = false
	if n := corta(p.Maquina, 64); n != "" && n != m.Nome {
		// Imagem copiada: duas máquinas usando a mesma chave ficam trocando o nome.
		m.Duplicada = m.outroNome == n && ms-m.outroEm < 15*60000
		m.outroNome, m.outroEm, m.Nome = m.Nome, ms, n
	} else if m.Duplicada && ms-m.outroEm > 15*60000 {
		m.Duplicada = false
	}
	if p.Versao != "" {
		m.Versao = corta(p.Versao, 20)
	}
	p.Pulso.Cpu, p.Pulso.Ram, p.Pulso.Disco, p.Pulso.Boot = num(p.Pulso.Cpu), num(p.Pulso.Ram), num(p.Pulso.Disco), corta(p.Pulso.Boot, 40)
	if !reRegras.MatchString(p.Pulso.Regras) {
		p.Pulso.Regras = ""
	}
	m.Pulso, m.Ultimo, m.Ip, m.sujo = p.Pulso, ms, ip, true
	if p.Pulso.Cpu != nil && p.Pulso.Ram != nil {
		m.n++
		m.sCpu += *p.Pulso.Cpu
		m.sRam += *p.Pulso.Ram
		m.mCpu, m.mRam = max(m.mCpu, *p.Pulso.Cpu), max(m.mRam, *p.Pulso.Ram)
		if p.Pulso.Disco != nil {
			m.sDisco += *p.Pulso.Disco
		}
	}
	if e := p.Pulso.Enviado; e != nil && *e > 0 && *e < 1<<43 {
		m.enviado += *e
	}
	switch {
	case p.Acoes == nil:
		m.Acoes = acoesNaoSei
	case *p.Acoes:
		m.Acoes = acoesSim
	default:
		m.Acoes = acoesRecusa
	}
	if m.dia != hoje {
		m.dia, m.noDia, m.descartados = hoje, 0, 0
	}
	for _, bruto := range p.Eventos {
		var e Evento
		if json.Unmarshal(bruto, &e) != nil || e.Id == "" {
			continue // linha estragada não pode travar as seguintes
		}
		if m.noDia >= maxDiaCritico || (m.noDia >= maxDia && e.Gravidade != "Critico") {
			m.descartados++
			continue
		}
		m.noDia++
		q := ms
		if t, err := time.Parse(time.RFC3339Nano, e.Quando); err == nil && t.UnixMilli() < ms+5*60000 && t.UnixMilli() > 0 {
			q = t.UnixMilli()
		}
		e.Id, e.Tipo, e.Acao, e.Mensagem, e.Origem, e.Usuario = corta(e.Id, 64), corta(e.Tipo, 60), corta(e.Acao, 80), corta(e.Mensagem, 2000), corta(e.Origem, 200), corta(e.Usuario, 200)
		ped.evs = append(ped.evs, e)
		ped.quando = append(ped.quando, q)
	}
	if voltou && parada > 0 {
		ped.evs = append(ped.evs, Evento{Id: "soc-" + sorteia(8), Tipo: "Sinal", Gravidade: "Info", Acao: "Registrou", Mensagem: "A máquina voltou a enviar dados. Estava sem sinal desde " + time.UnixMilli(parada).Format("02/01 15:04") + "."})
		ped.quando = append(ped.quando, ms)
	}
	pedir := false
	temEstado := len(p.Estado) > 2 && p.Estado[0] == '{'
	if len(p.Estado) > maxEstado { // não guarda nem pede de novo: fica o anterior
		log.Printf("estado grande demais de %s: %d KB", m.Nome, len(p.Estado)>>10)
		m.EstadoHash, temEstado = corta(p.EstadoHash, 80), false
	} else if temEstado {
		ped.estado, ped.hash = string(p.Estado), corta(p.EstadoHash, 80)
	} else if p.EstadoHash != "" && p.EstadoHash != m.EstadoHash {
		pedir = true
	}
	ped.nome, ped.versao = m.Nome, m.Versao
	s.mu.Unlock()

	if len(ped.evs) > 0 || temEstado {
		ped.pronto = make(chan error, 1)
		select {
		case s.fila <- ped:
		case <-time.After(5 * time.Second):
			erro(w, 503, "Servidor ocupado.")
			return
		}
		// Só confirma o que já está gravado no disco: a máquina apaga da fila dela depois desta resposta.
		if err := <-ped.pronto; err != nil {
			erro(w, 503, "Não consegui gravar.")
			return
		}
		if temEstado {
			res := resumir(ped.estado)
			s.mu.Lock()
			if m := s.maqs[id]; m != nil {
				m.EstadoHash, m.EstadoEm, m.Resumo = ped.hash, ms, res
			}
			s.mu.Unlock()
		}
	}
	responde(w, 200, map[string]any{"Ok": true, "Proximo": s.cfg.Intervalo, "PedirEstado": pedir})
}

// Um só gravador, que junta vários envios numa gravação.
func (s *SOC) gravador() {
	defer s.wg.Done()
	for {
		var lote []pedidoGravar
		select {
		case p := <-s.fila:
			lote = append(lote, p)
		case <-s.fim:
			for {
				select {
				case p := <-s.fila:
					lote = append(lote, p)
					continue
				default:
				}
				break
			}
			if len(lote) > 0 {
				s.gravarLote(lote)
			}
			return
		}
		espera := time.After(150 * time.Millisecond)
	junta:
		for len(lote) < 200 {
			select {
			case p := <-s.fila:
				lote = append(lote, p)
			case <-espera:
				break junta
			}
		}
		s.gravarLote(lote)
	}
}

func (s *SOC) gravarLote(lote []pedidoGravar) {
	err := s.gravarTx(lote)
	if err != nil && len(lote) > 1 {
		// Um envio com problema não derruba os outros do mesmo lote.
		for _, p := range lote {
			p.pronto <- s.gravarTx([]pedidoGravar{p})
		}
		return
	}
	for _, p := range lote {
		p.pronto <- err
	}
}

func (s *SOC) gravarTx(lote []pedidoGravar) error {
	tx, err := s.b.w.Begin()
	if err != nil {
		log.Printf("gravar: %v", err)
		return err
	}
	defer tx.Rollback()
	st, err := tx.Prepare("INSERT OR IGNORE INTO eventos(maquina, eid, quando, regra, tipo, grav, acao, msg, origem, usuario) VALUES(?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer st.Close()
	var novos []evNovo
	for _, p := range lote {
		for i, e := range p.evs {
			res, err := st.Exec(p.maq, e.Id, p.quando[i], e.Regra, e.Tipo, gravidade(e.Gravidade), e.Acao, e.Mensagem, e.Origem, e.Usuario)
			if err != nil {
				log.Printf("gravar evento: %v", err)
				return err
			}
			if n, _ := res.RowsAffected(); n == 1 {
				id, _ := res.LastInsertId()
				novos = append(novos, evNovo{id, p.maq, p.quando[i], e, gravidade(e.Gravidade)})
			}
		}
		if p.estado != "" {
			if _, err := tx.Exec("UPDATE maquinas SET estado = ?, estadohash = ?, estadoem = ? WHERE id = ?", p.estado, p.hash, time.Now().UnixMilli(), p.maq); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		log.Printf("gravar: %v", err)
		return err
	}
	if len(novos) > 0 {
		s.agrupar(novos)
	}
	return nil
}

// Sinais de vida ficam na memória e vão para o disco uma vez por minuto, todos juntos.
func (s *SOC) gravarPulsos(fechar bool) {
	type linha struct {
		id, ultimo            int64
		nome, versao, ip, pul string
		hora                  int64
		n                     int
		sc, mc, sr, mr, sd    float64
		env                   int64
	}
	var ls []linha
	hora := time.Now().Unix() / 3600
	s.mu.Lock()
	for _, m := range s.maqs {
		if !m.sujo {
			continue
		}
		b, _ := json.Marshal(m.Pulso)
		ls = append(ls, linha{m.ID, m.Ultimo, m.Nome, m.Versao, m.Ip, string(b), hora, m.n, m.sCpu, m.mCpu, m.sRam, m.mRam, m.sDisco, m.enviado})
		m.sujo, m.n, m.sCpu, m.mCpu, m.sRam, m.mRam, m.sDisco = false, 0, 0, 0, 0, 0, 0
		if ls[len(ls)-1].n > 0 {
			m.enviado = 0
		}
	}
	s.mu.Unlock()
	if len(ls) == 0 {
		return
	}
	tx, err := s.b.w.Begin()
	if err != nil {
		log.Printf("sinais de vida: %v", err)
		return
	}
	defer tx.Rollback()
	for _, l := range ls {
		if _, err := tx.Exec("UPDATE maquinas SET ultimo=?, nome=?, versao=?, ip=?, pulso=? WHERE id=?", l.ultimo, l.nome, l.versao, l.ip, l.pul, l.id); err != nil {
			log.Printf("sinais de vida: %v", err)
			return
		}
		if l.n > 0 {
			// cpu e ram guardam a soma; a média sai na leitura.
			if _, err := tx.Exec(`INSERT INTO medidas(maquina,hora,n,cpu,cpumax,ram,rammax,disco,enviado) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(maquina,hora) DO UPDATE SET n=n+excluded.n, cpu=cpu+excluded.cpu,
				cpumax=max(cpumax,excluded.cpumax), ram=ram+excluded.ram, rammax=max(rammax,excluded.rammax), disco=disco+excluded.disco, enviado=enviado+excluded.enviado`, l.id, l.hora, l.n, l.sc, l.mc, l.sr, l.mr, l.sd, l.env); err != nil {
				log.Printf("medidas: %v", err)
				return
			}
		}
	}
	if err := tx.Commit(); err != nil {
		log.Printf("sinais de vida: %v", err)
	}
}

func (s *SOC) verSemSinal() {
	// Depois de ligar o SOC, dá tempo de todas voltarem a falar.
	if time.Since(s.inicio) < semSinalMin*time.Minute {
		return
	}
	corte := time.Now().Add(-semSinalMin * time.Minute).UnixMilli()
	var peds []pedidoGravar
	s.mu.Lock()
	for _, m := range s.maqs {
		if m.SemSinal || m.Ultimo == 0 || m.Ultimo > corte {
			continue
		}
		m.SemSinal = true
		g, t := "Info", "Pode estar desligada."
		if strings.Contains(m.Resumo.SO, "Server") {
			g, t = "Alerta", "É um servidor: confira se está ligado, com internet e com o Mais Detect rodando."
		}
		peds = append(peds, pedidoGravar{maq: m.ID, evs: []Evento{{Id: "soc-" + sorteia(8), Tipo: "Sinal", Gravidade: g, Acao: "Avisou", Mensagem: "A máquina parou de enviar dados às " + time.UnixMilli(m.Ultimo).Format("15:04") + ". " + t}},
			quando: []int64{time.Now().UnixMilli()}, pronto: make(chan error, 1)})
	}
	s.mu.Unlock()
	for _, p := range peds {
		select {
		case s.fila <- p:
		case <-s.fim:
			return
		}
	}
}

func (s *SOC) rotina() {
	defer s.wg.Done()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	limpa, aperto := time.Now().Add(5*time.Minute), time.Time{}
	for {
		select {
		case <-s.fim:
			s.gravarPulsos(true)
			return
		case <-t.C:
		}
		s.gravarPulsos(false)
		s.verSemSinal()
		s.rotinaOrdens()
		s.tent.limpar()
		s.tentMaq.limpar()
		s.limparPedidos()
		s.ses.limpar()
		cheio := s.b.usadoMB() > float64(s.cfg.TetoDiscoMB)
		s.cheio.Store(cheio)
		if cheio && time.Now().After(aperto) {
			aperto = time.Now().Add(10 * time.Minute)
			log.Printf("limite de disco atingido: %d MB", s.cfg.TetoDiscoMB)
			if _, err := s.b.limpar(s.cfg.GuardarDias, s.cfg.TetoDiscoMB, s.estreantes()); err != nil {
				log.Printf("limpeza: %v", err)
			}
			s.cheio.Store(s.b.usadoMB() > float64(s.cfg.TetoDiscoMB))
		}
		if time.Now().After(limpa) {
			limpa = time.Now().Add(time.Hour)
			if n, err := s.b.limpar(s.cfg.GuardarDias, s.cfg.TetoDiscoMB, s.estreantes()); err != nil {
				log.Printf("limpeza: %v", err)
			} else if n > 0 {
				log.Printf("limpeza: %d registros antigos apagados", n)
			}
			p := s.cfg.PastaBackup
			if p == "" {
				p = s.pasta + "/backup"
			}
			if err := s.b.backup(p); err != nil {
				log.Printf("backup em %s: %v", p, err)
			}
		}
	}
}

func (s *SOC) parar() {
	s.dispensarEspera()
	close(s.fim)
	s.wg.Wait()
	s.b.fechar()
}
