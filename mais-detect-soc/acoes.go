package main

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Ordens para as máquinas. A lista de ações é fechada: não existe "rode este comando".
// A máquina é que busca a ordem, numa conexão que ela mesma deixa esperando; nenhuma porta é aberta nela.

const (
	esperaOrdem  = 50 * time.Second // quanto a conexão da máquina fica esperando por uma ordem
	validadeOrd  = 10 * time.Minute // ordem que a máquina não buscou nesse tempo não vale mais
	semResposta  = 20 * time.Minute // ordem entregue sem nenhuma notícia
	confirmaVale = 5 * time.Minute  // código do celular vale por esse tempo nas ações comuns
	maxDados     = 1 << 20
)

const (
	oEspera, oEntregue, oAndamento = "Espera", "Entregue", "Andamento"
	oFeita, oFalhou                = "Feita", "Falhou"
	oCancelada, oVencida           = "Cancelada", "Vencida"
)

// livre: só consulta, não entra no histórico. comum: pede motivo e código (um código vale 5 minutos). forte: pede código sempre.
const (
	nLivre = iota
	nComum
	nForte
)

type acaoTipo struct {
	titulo  string
	nivel   int
	confere func(p *params) (alvo string, err error)
}

// Todos os campos que uma ordem pode levar. O que não é da ação é descartado antes de ir para a máquina.
type params struct {
	Que      string `json:",omitempty"`
	Horas    int    `json:",omitempty"`
	Pid      int    `json:",omitempty"`
	Inicio   string `json:",omitempty"`
	Nome     string `json:",omitempty"`
	Chave    string `json:",omitempty"`
	Sessao   *int   `json:",omitempty"`
	Usuario  string `json:",omitempty"`
	Profunda bool   `json:",omitempty"`
	Analise  string `json:",omitempty"`
	Itens    []int  `json:",omitempty"`
	Ip       string `json:",omitempty"`
	Ativa    *bool  `json:",omitempty"`
	Regra    int    `json:",omitempty"`
	Estagio  string `json:",omitempty"`
	Texto    string `json:",omitempty"`
	Dias     int    `json:",omitempty"`
}

var (
	reNumero  = regexp.MustCompile(`^\d{1,20}$`)
	reAnalise = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}_\d{6}(_\d+)?$`)
)

func curto(s string, n int) string { return strings.TrimSpace(corta(s, n)) }

var acoes = map[string]acaoTipo{
	"listar": {"Consultar", nLivre, func(p *params) (string, error) {
		switch p.Que {
		case "programas", "aplicativos", "conexoes", "logins", "bloqueados":
			*p = params{Que: p.Que}
			return p.Que, nil
		}
		return "", errors.New("Lista desconhecida.")
	}},
	"logs": {"Buscar nos logs", nLivre, func(p *params) (string, error) {
		*p = params{Texto: curto(p.Texto, 100), Dias: min(max(p.Dias, 1), 90)}
		return p.Texto, nil
	}},
	"isolar": {"Isolar da rede", nForte, func(p *params) (string, error) {
		if p.Horas == 0 {
			p.Horas = 4
		}
		if p.Horas < 1 || p.Horas > 72 {
			return "", errors.New("Escolha de 1 a 72 horas.")
		}
		*p = params{Horas: p.Horas}
		return "por " + strconv.Itoa(p.Horas) + " h", nil
	}},
	"liberar": {"Voltar à rede", nComum, func(p *params) (string, error) { *p = params{}; return "", nil }},
	"encerrar": {"Encerrar programa", nComum, func(p *params) (string, error) {
		*p = params{Pid: p.Pid, Inicio: p.Inicio, Nome: curto(p.Nome, 200)}
		if p.Pid <= 4 || !reNumero.MatchString(p.Inicio) || p.Nome == "" {
			return "", errors.New("Escolha o programa na lista.")
		}
		return p.Nome, nil
	}},
	"desinstalar": {"Excluir aplicativo", nForte, func(p *params) (string, error) {
		*p = params{Chave: curto(p.Chave, 300), Nome: curto(p.Nome, 200)}
		if p.Chave == "" || p.Nome == "" {
			return "", errors.New("Escolha o aplicativo na lista.")
		}
		return p.Nome, nil
	}},
	"sessao": {"Derrubar sessão", nComum, func(p *params) (string, error) {
		*p = params{Sessao: p.Sessao, Usuario: curto(p.Usuario, 120)}
		if p.Sessao == nil || *p.Sessao < 1 || *p.Sessao > 65535 || p.Usuario == "" {
			return "", errors.New("Escolha a sessão na lista.")
		}
		return p.Usuario, nil
	}},
	"analise": {"Iniciar análise", nComum, func(p *params) (string, error) {
		*p = params{Profunda: p.Profunda}
		if p.Profunda {
			return "completa", nil
		}
		return "rápida", nil
	}},
	"pararanalise": {"Parar análise", nComum, func(p *params) (string, error) { *p = params{}; return "", nil }},
	"limpeza": {"Iniciar limpeza", nForte, func(p *params) (string, error) {
		*p = params{Analise: p.Analise, Itens: p.Itens}
		if !reAnalise.MatchString(p.Analise) {
			return "", errors.New("Faça uma análise antes: a limpeza trata o que ela achou.")
		}
		if len(p.Itens) == 0 || len(p.Itens) > 5000 {
			return "", errors.New("Marque pelo menos um item.")
		}
		if len(p.Itens) == 1 {
			return "1 item", nil
		}
		return strconv.Itoa(len(p.Itens)) + " itens", nil
	}},
	"bloquearip": {"Bloquear IP", nComum, func(p *params) (string, error) {
		ip, err := ipOrdem(p.Ip)
		if err != nil {
			return "", err
		}
		if p.Horas < 0 || p.Horas > 8760 {
			return "", errors.New("Prazo inválido.")
		}
		*p = params{Ip: ip, Horas: p.Horas}
		return ip, nil
	}},
	"desbloquearip": {"Desbloquear IP", nComum, func(p *params) (string, error) {
		ip, err := ipOrdem(p.Ip)
		*p = params{Ip: ip}
		return ip, err
	}},
	"reiniciar": {"Reiniciar", nForte, func(p *params) (string, error) { *p = params{}; return "", nil }},
	"conta": {"Desativar conta", nForte, func(p *params) (string, error) {
		*p = params{Usuario: curto(p.Usuario, 120), Ativa: p.Ativa}
		if p.Usuario == "" || strings.ContainsAny(p.Usuario, "\"/[]:;|=,+*?<>") {
			return "", errors.New("Informe a conta.")
		}
		if p.Ativa == nil {
			f := false
			p.Ativa = &f
		}
		return p.Usuario, nil
	}},
	"evidencias": {"Coletar evidências", nComum, func(p *params) (string, error) { *p = params{}; return "", nil }},
	"regra": {"Mudar regra", nComum, func(p *params) (string, error) {
		*p = params{Regra: p.Regra, Estagio: p.Estagio}
		if p.Regra < 1 || p.Regra > 999 {
			return "", errors.New("Regra desconhecida.")
		}
		switch p.Estagio {
		case "Ativado", "Observar", "Desligado":
			return "regra " + strconv.Itoa(p.Regra) + " para " + p.Estagio, nil
		}
		return "", errors.New("Situação inválida.")
	}},
}

func ipOrdem(t string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(t))
	if ip == nil {
		return "", errors.New("Informe um IP válido, por exemplo 185.10.20.30.")
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return "", errors.New("Este IP não pode ser bloqueado.")
	}
	return ip.String(), nil
}

type Ordem struct {
	Id, Maquina                    int64
	Tipo, Alvo                     string
	Par                            json.RawMessage
	Motivo, Usuario                string
	Criada, Entregue, Noticia, Fim int64
	Estado, Texto                  string
	Progresso                      int
	Dados                          json.RawMessage `json:",omitempty"`
	TemDados                       bool
	leve                           bool
	Lote                           int64 // a mesma ordem em várias máquinas: o número da primeira
}

func (o *Ordem) acabou() bool { return o.Fim > 0 }

type ordens struct {
	mu     sync.Mutex
	ativas map[int64][]*Ordem // por máquina, só as que ainda não acabaram
	leves  map[int64]*Ordem   // consultas: ficam poucos minutos na memória e nunca vão ao disco
	avisa  map[int64]chan struct{}
	ultimo int64
	saindo chan struct{}
	porto  sync.Once
}

func (s *SOC) carregarOrdens() error {
	s.ord.ativas, s.ord.leves, s.ord.avisa, s.ord.saindo = map[int64][]*Ordem{}, map[int64]*Ordem{}, map[int64]chan struct{}{}, make(chan struct{})
	s.b.r.QueryRow("SELECT coalesce(max(id), 0) FROM ordens").Scan(&s.ord.ultimo)
	l, err := s.lerOrdens("fim = 0", nil, 5000)
	if err != nil {
		return err
	}
	for i := len(l) - 1; i >= 0; i-- {
		s.ord.ativas[l[i].Maquina] = append(s.ord.ativas[l[i].Maquina], l[i])
	}
	return nil
}

// Solta as conexões que estão esperando, para o serviço parar na hora.
func (s *SOC) dispensarEspera() { s.ord.porto.Do(func() { close(s.ord.saindo) }) }

func (s *SOC) lerOrdens(onde string, args []any, n int) ([]*Ordem, error) {
	rs, err := s.b.r.Query("SELECT id, maquina, tipo, alvo, par, motivo, usuario, criada, entregue, noticia, fim, estado, texto, progresso, dados <> '', lote FROM ordens WHERE "+onde+" ORDER BY id DESC LIMIT "+strconv.Itoa(n), args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	l := []*Ordem{}
	for rs.Next() {
		o := &Ordem{}
		var par string
		if err := rs.Scan(&o.Id, &o.Maquina, &o.Tipo, &o.Alvo, &par, &o.Motivo, &o.Usuario, &o.Criada, &o.Entregue, &o.Noticia, &o.Fim, &o.Estado, &o.Texto, &o.Progresso, &o.TemDados, &o.Lote); err != nil {
			return nil, err
		}
		o.Par = json.RawMessage(par)
		l = append(l, o)
	}
	return l, rs.Err()
}

// Avisa a conexão que está esperando. Chamar com s.ord.mu travado.
func (o *ordens) acorda(maq int64) {
	if c := o.avisa[maq]; c != nil {
		close(c)
		delete(o.avisa, maq)
	}
}

func (s *SOC) guardarOrdem(o *Ordem, dados string) error {
	if o.leve {
		return nil
	}
	q, a := "UPDATE ordens SET entregue=?, noticia=?, fim=?, estado=?, texto=?, progresso=? WHERE id=?", []any{o.Entregue, o.Noticia, o.Fim, o.Estado, o.Texto, o.Progresso, o.Id}
	if dados != "" {
		q, a = "UPDATE ordens SET entregue=?, noticia=?, fim=?, estado=?, texto=?, progresso=?, dados=? WHERE id=?", []any{o.Entregue, o.Noticia, o.Fim, o.Estado, o.Texto, o.Progresso, dados, o.Id}
	}
	_, err := s.b.w.Exec(q, a...)
	if err != nil {
		log.Printf("ordem %d: %v", o.Id, err)
	}
	return err
}

// Cria a ordem já conferida. Chamar sem travas.
func (s *SOC) novaOrdem(maq int64, tipo, alvo string, par params, motivo, usuario string) (*Ordem, error) {
	return s.novaOrdemLote(maq, tipo, alvo, par, motivo, usuario, nil)
}

func (s *SOC) novaOrdemLote(maq int64, tipo, alvo string, par params, motivo, usuario string, lote *int64) (*Ordem, error) {
	t := acoes[tipo]
	b, _ := json.Marshal(par)
	agora := time.Now().UnixMilli()
	s.ord.mu.Lock()
	defer s.ord.mu.Unlock()
	n := 0
	for _, o := range s.ord.ativas[maq] {
		if o.leve {
			n++
		}
	}
	if len(s.ord.ativas[maq]) >= 30 || (t.nivel == nLivre && n >= 6) {
		return nil, errors.New("Esta máquina já tem muitos pedidos esperando. Aguarde alguns segundos.")
	}
	// A hora em milésimos serve de número: continua crescendo mesmo se o banco voltar de uma cópia antiga.
	s.ord.ultimo = max(s.ord.ultimo+1, agora)
	o := &Ordem{Id: s.ord.ultimo, Maquina: maq, Tipo: tipo, Alvo: alvo, Par: b, Motivo: motivo, Usuario: usuario, Criada: agora, Estado: oEspera, leve: t.nivel == nLivre}
	if lote != nil {
		if o.Lote = *lote; o.Lote == 0 {
			o.Lote = o.Id
		}
	}
	if o.leve {
		if len(s.ord.leves) > 300 {
			return nil, errors.New("Consultas demais ao mesmo tempo. Aguarde alguns segundos.")
		}
		s.ord.leves[o.Id] = o
	} else if _, err := s.b.w.Exec("INSERT INTO ordens(id, maquina, tipo, alvo, par, motivo, usuario, criada, estado, incidente, lote) VALUES(?,?,?,?,?,?,?,?,?,?,?)", o.Id, maq, tipo, alvo, string(b), motivo, usuario, agora, o.Estado, s.casoDaMaquina(maq), o.Lote); err != nil {
		log.Printf("ordem: %v", err)
		return nil, errors.New("Não consegui gravar.")
	}
	s.ord.ativas[maq] = append(s.ord.ativas[maq], o)
	s.ord.acorda(maq)
	c := *o
	return &c, nil
}

// Tira das ativas o que acabou. Chamar com s.ord.mu travado.
func (o *ordens) enxuga(maq int64) {
	l := o.ativas[maq][:0:0]
	for _, x := range o.ativas[maq] {
		if !x.acabou() {
			l = append(l, x)
		}
	}
	if len(l) == 0 {
		delete(o.ativas, maq)
	} else {
		o.ativas[maq] = l
	}
}

func (s *SOC) rotinaOrdens() {
	agora := time.Now()
	ms := agora.UnixMilli()
	s.ord.mu.Lock()
	defer s.ord.mu.Unlock()
	for maq, l := range s.ord.ativas {
		mudou := false
		for _, o := range l {
			switch {
			case o.Estado == oEspera && agora.Sub(time.UnixMilli(o.Criada)) > validadeOrd:
				o.Estado, o.Texto, o.Fim = oVencida, "A máquina não buscou a ordem em 10 minutos. Nada foi feito.", ms
			case o.Estado != oEspera && agora.Sub(time.UnixMilli(max(o.Noticia, o.Entregue))) > semResposta:
				o.Estado, o.Texto, o.Fim = oFalhou, "A máquina recebeu a ordem e não deu mais notícia. Confira a situação dela.", ms
			default:
				continue
			}
			mudou = true
			s.guardarOrdem(o, "")
		}
		if mudou {
			s.ord.enxuga(maq)
		}
	}
	for id, o := range s.ord.leves {
		if agora.Sub(time.UnixMilli(o.Criada)) > 5*time.Minute {
			if !o.acabou() {
				o.Fim = ms
				s.ord.enxuga(o.Maquina)
			}
			delete(s.ord.leves, id)
		}
	}
}

// ---- lado das máquinas

func (s *SOC) maquinaDaChave(r *http.Request) int64 {
	h := hashTxt(portador(r))
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.chaves[h]
}

type ordemEnviada struct {
	Id      int64
	Tipo    string
	Par     json.RawMessage
	Motivo  string
	Usuario string
}

func (s *SOC) esperarOrdens(w http.ResponseWriter, r *http.Request) {
	id := s.maquinaDaChave(r)
	if id == 0 {
		erro(w, 401, "Chave recusada.")
		return
	}
	var p struct {
		Ultima  int64
		Isolada int64 // até quando, em ms; 0 = na rede
	}
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	s.mu.Lock()
	if m := s.maqs[id]; m != nil {
		m.Isolada, m.Acoes = max(p.Isolada, 0), acoesSim
	}
	s.mu.Unlock()
	// Se a hora deste servidor foi atrasada, a máquina já viu números maiores: os próximos continuam dali.
	if p.Ultima < time.Now().Add(48*time.Hour).UnixMilli() {
		s.ord.mu.Lock()
		s.ord.ultimo = max(s.ord.ultimo, p.Ultima)
		s.ord.mu.Unlock()
	}
	fim := time.NewTimer(esperaOrdem)
	defer fim.Stop()
	for {
		s.ord.mu.Lock()
		var vai []ordemEnviada
		ms := time.Now().UnixMilli()
		for _, o := range s.ord.ativas[id] {
			if o.acabou() || o.Id <= p.Ultima || (o.Estado != oEspera && o.Estado != oEntregue) || ms-o.Criada > validadeOrd.Milliseconds() {
				continue
			}
			vai = append(vai, ordemEnviada{o.Id, o.Tipo, o.Par, o.Motivo, o.Usuario})
			if o.Estado == oEspera {
				o.Estado, o.Entregue = oEntregue, ms
				s.guardarOrdem(o, "")
			}
		}
		if len(vai) > 0 {
			s.ord.mu.Unlock()
			responde(w, 200, map[string]any{"Ordens": vai})
			return
		}
		// Só uma conexão por máquina fica esperando: a nova dispensa a anterior.
		s.ord.acorda(id)
		c := make(chan struct{})
		s.ord.avisa[id] = c
		s.ord.mu.Unlock()
		volta := false
		select {
		case <-c:
			// Se quem acordou foi outra conexão da mesma máquina, esta sai sem levar nada.
			s.ord.mu.Lock()
			volta = s.ord.avisa[id] == nil
			s.ord.mu.Unlock()
		case <-fim.C:
		case <-s.ord.saindo:
		case <-r.Context().Done():
		}
		if !volta {
			s.ord.mu.Lock()
			if s.ord.avisa[id] == c {
				delete(s.ord.avisa, id)
			}
			s.ord.mu.Unlock()
			responde(w, 200, map[string]any{"Ordens": []ordemEnviada{}})
			return
		}
	}
}

func (s *SOC) receberResultado(w http.ResponseWriter, r *http.Request) {
	id := s.maquinaDaChave(r)
	if id == 0 {
		erro(w, 401, "Chave recusada.")
		return
	}
	var p struct {
		Itens []struct {
			Id            int64
			Estado, Texto string
			Progresso     int
			Dados         json.RawMessage
			Isolada       *int64
		}
	}
	if !lerCorpo(w, r, maxCorpo, &p) {
		return
	}
	ms := time.Now().UnixMilli()
	s.ord.mu.Lock()
	defer s.ord.mu.Unlock()
	for _, x := range p.Itens {
		if x.Isolada != nil {
			s.mu.Lock()
			if m := s.maqs[id]; m != nil {
				m.Isolada = max(*x.Isolada, 0)
			}
			s.mu.Unlock()
		}
		var o *Ordem
		for _, y := range s.ord.ativas[id] { // só mexe em ordem da própria máquina
			if y.Id == x.Id {
				o = y
			}
		}
		if o == nil || o.Estado == oEspera {
			continue
		}
		d := ""
		if len(x.Dados) > 1 && len(x.Dados) <= maxDados {
			d = string(x.Dados)
			o.TemDados = true
			if o.leve {
				o.Dados = x.Dados
			}
		}
		velho := *o
		switch x.Estado {
		case oFeita, oFalhou:
			o.Estado, o.Fim = x.Estado, ms
		default:
			o.Estado = oAndamento
		}
		o.Texto, o.Progresso, o.Noticia = corta(x.Texto, 1000), min(max(x.Progresso, 0), 100), ms
		if s.guardarOrdem(o, d) != nil {
			*o = velho
			erro(w, 503, "Não consegui gravar.")
			return
		}
	}
	s.ord.enxuga(id)
	responde(w, 200, map[string]any{"Ok": true})
}

// ---- lado do painel

// Confere o código do celular de quem já está com a sessão aberta. "" = certo.
func (s *SOC) confirmarCelular(u *sessao, ip, cod string) string {
	k := "c|" + strconv.FormatInt(u.id, 10)
	if !s.tent.tenta(k, 10) {
		return "Muitos códigos errados. Aguarde 10 minutos."
	}
	var seg string
	var passo, desvio int64
	if s.b.r.QueryRow("SELECT segredo, passo, desvio FROM usuarios WHERE id = ?", u.id).Scan(&seg, &passo, &desvio) != nil {
		return "Entre de novo."
	}
	novo, nd, aviso := s.confereCelular(u.id, seg, cod, passo, desvio)
	if novo > 0 {
		if res, err := s.b.w.Exec("UPDATE usuarios SET passo = ?, desvio = ? WHERE id = ? AND passo < ?", novo, nd, u.id, novo); err != nil {
			return "Não consegui gravar."
		} else if n, _ := res.RowsAffected(); n == 1 {
			s.tent.acertou(k)
			u.conf.Store(time.Now().UnixMilli())
			return ""
		}
	}
	s.auditar(u.nome, ip, "Código do celular errado ao confirmar uma ação")
	if aviso == "" {
		aviso = "Código incorreto ou já usado. Cada código vale uma vez só: espere aparecer o próximo no celular."
	}
	return aviso
}

// Ação forte, e também desligar uma regra, pede um código novo sempre, mesmo que a pessoa tenha confirmado outra há pouco.
func pedeSempre(tipo string, p *params) bool {
	return acoes[tipo].nivel == nForte || tipo == "regra" && p.Estagio == "Desligado"
}

func (u *sessao) confirmado() bool {
	return time.Now().UnixMilli()-u.conf.Load() < confirmaVale.Milliseconds()
}

func (s *SOC) apiNovaOrdem(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	var p struct {
		Tipo, Motivo, Codigo string
		Par                  params
	}
	if !lerCorpo(w, r, 64<<10, &p) {
		return
	}
	t, ok := acoes[p.Tipo]
	if !ok {
		erro(w, 400, "Ação desconhecida.")
		return
	}
	alvo, err := t.confere(&p.Par)
	if err != nil {
		erro(w, 400, err.Error())
		return
	}
	s.mu.RLock()
	m := s.maqs[id]
	var nome, cli string
	ac, vivo, versao := 0, false, ""
	if m != nil {
		nome, cli, ac, vivo, versao = m.Nome, s.clientes[m.Cliente], m.Acoes, aoVivo(m), m.Versao
	}
	s.mu.RUnlock()
	switch {
	case m == nil:
		erro(w, 404, "Máquina não encontrada.")
	case !vivo:
		erro(w, 409, "A máquina está sem sinal. As ações voltam a funcionar quando ela se conectar.")
	case ac == acoesRecusa:
		erro(w, 409, "Esta máquina não aceita ações do SOC. Para liberar, ligue a opção na aba Sistema do Mais Detect dela.")
	case ac != acoesSim:
		erro(w, 409, "A máquina está com a proteção "+versao+", que só envia informações. Instale nela o Mais Detect 0.28.0 ou mais novo.")
	default:
		ip := ipDe(r)
		motivo := curto(p.Motivo, 300)
		if t.nivel != nLivre {
			if len([]rune(motivo)) < 3 {
				erro(w, 400, "Escreva o motivo.")
				return
			}
			if pedeSempre(p.Tipo, &p.Par) || !u.confirmado() {
				if av := s.confirmarCelular(u, ip, p.Codigo); av != "" {
					erro(w, 403, av)
					return
				}
			}
			if pedeSempre(p.Tipo, &p.Par) {
				u.conf.Store(0) // o código de uma ação forte vale só para ela
			}
		}
		o, err := s.novaOrdem(id, p.Tipo, alvo, p.Par, motivo, u.nome)
		if err != nil {
			erro(w, 503, err.Error())
			return
		}
		if t.nivel != nLivre {
			s.auditar(u.nome, ip, tituloOrdem(o)+", em "+nome+" ("+cli+"). Motivo: "+motivo)
		} else if p.Tipo == "logs" {
			s.auditar(u.nome, ip, "Buscou \""+alvo+"\" nos logs de "+nome+" ("+cli+")")
		}
		responde(w, 200, o)
	}
}

func tituloOrdem(o *Ordem) string {
	t := acoes[o.Tipo].titulo
	if o.Tipo == "conta" && strings.Contains(string(o.Par), `"Ativa":true`) {
		t = "Reativar conta"
	}
	if o.Alvo != "" {
		t += ": " + o.Alvo
	}
	return t
}

type ordemResp struct {
	Ordem
	Titulo, NomeMaquina, Cliente string
	NoLote, Feitas, Falhas       int `json:",omitempty"`
}

func (s *SOC) paraTela(l []*Ordem) []ordemResp {
	r := []ordemResp{}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, o := range l {
		x := ordemResp{Ordem: *o, Titulo: tituloOrdem(o)}
		if m := s.maqs[o.Maquina]; m != nil {
			x.NomeMaquina, x.Cliente = m.Nome, s.clientes[m.Cliente]
		}
		r = append(r, x)
	}
	return r
}

func (s *SOC) apiOrdens(w http.ResponseWriter, r *http.Request, u *sessao) {
	// Um pedido para várias máquinas aparece uma vez só, com a conta de quantas já fizeram.
	onde, args := "(lote = 0 OR lote = id)", []any{}
	if n, _ := strconv.ParseInt(r.URL.Query().Get("maquina"), 10, 64); n > 0 {
		onde, args = "maquina = ?", []any{n}
	}
	if n, _ := strconv.ParseInt(r.URL.Query().Get("lote"), 10, 64); n > 0 {
		onde, args = "lote = ?", []any{n}
	}
	l, err := s.lerOrdens(onde, args, map[bool]int{true: 200, false: 5000}[len(args) == 0 || onde[0] == 'm'])
	if err != nil {
		erro(w, 503, "Banco ocupado.")
		return
	}
	t := s.paraTela(l)
	if len(args) == 0 {
		s.contarLotes(t)
	}
	responde(w, 200, t)
}

func (s *SOC) contarLotes(t []ordemResp) {
	for i := range t {
		if t[i].Lote == 0 {
			continue
		}
		s.b.r.QueryRow("SELECT count(*), coalesce(sum(estado = 'Feita'), 0), coalesce(sum(fim > 0 AND estado <> 'Feita'), 0) FROM ordens WHERE lote = ?", t[i].Lote).Scan(&t[i].NoLote, &t[i].Feitas, &t[i].Falhas)
	}
}

func (s *SOC) apiOrdem(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	s.ord.mu.Lock()
	if o := s.ord.leves[id]; o != nil {
		c := *o
		s.ord.mu.Unlock()
		responde(w, 200, s.paraTela([]*Ordem{&c})[0])
		return
	}
	s.ord.mu.Unlock()
	l, err := s.lerOrdens("id = ?", []any{id}, 1)
	if err != nil || len(l) == 0 {
		erro(w, 404, "Este pedido não existe mais.")
		return
	}
	var d string
	s.b.r.QueryRow("SELECT dados FROM ordens WHERE id = ?", id).Scan(&d)
	if d != "" && json.Valid([]byte(d)) {
		l[0].Dados = json.RawMessage(d)
	}
	responde(w, 200, s.paraTela(l)[0])
}

func (s *SOC) apiCancelarOrdem(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	s.ord.mu.Lock()
	defer s.ord.mu.Unlock()
	for maq, l := range s.ord.ativas {
		for _, o := range l {
			if o.Id != id {
				continue
			}
			if o.Estado != oEspera {
				erro(w, 409, "A máquina já recebeu esta ordem.")
				return
			}
			o.Estado, o.Texto, o.Fim = oCancelada, "Cancelada por "+u.nome+" antes de chegar à máquina.", time.Now().UnixMilli()
			s.guardarOrdem(o, "")
			s.ord.enxuga(maq)
			s.auditar(u.nome, ipDe(r), "Cancelou: "+tituloOrdem(o))
			responde(w, 200, map[string]any{"Ok": true})
			return
		}
	}
	erro(w, 404, "Esta ordem já terminou.")
}

// Números do menu e do sino, leves o bastante para todas as telas consultarem.
func (s *SOC) apiAvisos(w http.ResponseWriter, r *http.Request, u *sessao) {
	n, lotes := 0, map[int64]bool{}
	s.ord.mu.Lock()
	for _, l := range s.ord.ativas {
		for _, o := range l {
			if o.Lote > 0 {
				lotes[o.Lote] = true
			} else if !o.leve {
				n++
			}
		}
	}
	n += len(lotes)
	s.ord.mu.Unlock()
	viv, tot := 0, 0
	abertos, sem, novo := s.casosAbertos(), 0, int64(0)
	for _, i := range abertos {
		if i.Dono == "" {
			sem++
			novo = max(novo, i.Id)
		}
	}
	s.mu.RLock()
	for _, m := range s.maqs {
		tot++
		if aoVivo(m) {
			viv++
		}
	}
	s.mu.RUnlock()
	responde(w, 200, map[string]any{"Ordens": n, "AoVivo": viv, "Maquinas": tot, "Confirmado": u.confirmado(), "Incidentes": len(abertos), "SemDono": sem, "Novo": novo})
}

type isoladaResp struct {
	Id            int64
	Nome, Cliente string
	Ate           int64
}

// Chamar com s.mu travado para leitura.
func (s *SOC) isoladas() []isoladaResp {
	l := []isoladaResp{}
	ms := time.Now().UnixMilli()
	for _, m := range s.maqs {
		if m.Isolada > ms {
			l = append(l, isoladaResp{m.ID, m.Nome, s.clientes[m.Cliente], m.Isolada})
		}
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Nome < l[j].Nome })
	return l
}
