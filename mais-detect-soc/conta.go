package main

import (
	"crypto/rand"
	"encoding/base64"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"rsc.io/qr"
)

// O acesso de cada pessoa: códigos de reserva, troca da própria senha e do próprio celular, e o que o administrador faz pela equipe.

// O que um convite refaz.
const (
	refazTudo = iota
	refazSenha
	refazCelular
)

// ---- códigos de reserva: valem uma vez, no lugar do código do celular, e sempre junto com a senha

const (
	quantasReservas = 10
	tamReserva      = 10
	letrasReserva   = "abcdefghjkmnpqrstuvwxyz23456789" // sem as que se confundem
)

func limpaReserva(c string) string {
	c = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(corta(c, 40)))
	if len(c) != tamReserva {
		return ""
	}
	return c
}

func hashReserva(id int64, c string) string { return hashTxt(strconv.FormatInt(id, 10) + "|" + c) }

// Troca todos os códigos da pessoa por novos. Só aqui eles aparecem inteiros; o banco guarda o resumo.
func (s *SOC) novasReservas(id int64) ([]string, error) {
	tx, err := s.b.w.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM reservas WHERE usuario = ?", id); err != nil {
		return nil, err
	}
	l := []string{}
	for range quantasReservas {
		var c strings.Builder
		for range tamReserva {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(letrasReserva))))
			if err != nil {
				return nil, err
			}
			c.WriteByte(letrasReserva[n.Int64()])
		}
		t := c.String()
		if _, err := tx.Exec("INSERT INTO reservas(usuario, hash) VALUES(?,?)", id, hashReserva(id, t)); err != nil {
			return nil, err
		}
		l = append(l, t[:5]+"-"+t[5:])
	}
	return l, tx.Commit()
}

func (s *SOC) quantasReservas(id int64) (n int) {
	s.b.r.QueryRow("SELECT count(*) FROM reservas WHERE usuario = ?", id).Scan(&n)
	return
}

func (s *SOC) usaReserva(id int64, cod string) bool {
	if cod = limpaReserva(cod); cod == "" {
		return false
	}
	r, err := s.b.w.Exec("DELETE FROM reservas WHERE usuario = ? AND hash = ?", id, hashReserva(id, cod))
	if err != nil {
		return false
	}
	n, _ := r.RowsAffected()
	return n == 1
}

// ---- QR do aplicativo autenticador

func qrCelular(nome, segredo string, desde time.Time) (conta, img string) {
	conta = nome + desde.Format(" 02/01 15:04") // cada vez a chave é nova: o nome mostra qual entrada do aplicativo vale
	link := "otpauth://totp/" + url.PathEscape("Mais Detect SOC:"+conta) + "?secret=" + segredo + "&issuer=" + url.QueryEscape("Mais Detect SOC")
	if q, err := qr.Encode(link, qr.M); err == nil {
		img = "data:image/png;base64," + base64.StdEncoding.EncodeToString(q.PNG())
	}
	return
}

func novoSegredo() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// ---- Meu acesso

type trocaCel struct {
	segredo string
	ate     time.Time
}
type trocas struct {
	mu sync.Mutex
	m  map[int64]trocaCel
}

// Senha atual e código, antes de mexer no próprio acesso: sessão aberta sozinha não basta. "" = certo.
func (s *SOC) confirmarEu(u *sessao, ip, senha, cod string, comReserva bool) string {
	k := "s|" + strconv.FormatInt(u.id, 10)
	if !s.tent.tenta(k, 10) {
		return "Muitas tentativas. Aguarde 10 minutos."
	}
	var g string
	s.b.r.QueryRow("SELECT senha FROM usuarios WHERE id = ?", u.id).Scan(&g)
	s.senhaSem <- struct{}{}
	ok := len(senha) <= 200 && confereSenha(g, senha)
	<-s.senhaSem
	if !ok {
		s.auditar(u.nome, ip, "Senha errada em Meu acesso")
		return "A senha atual não confere."
	}
	if comReserva && limpaReserva(cod) != "" {
		if !s.usaReserva(u.id, cod) {
			return "Código de reserva incorreto ou já usado."
		}
	} else if a := s.confirmarCelular(u, ip, cod); a != "" {
		return a
	}
	s.tent.acertou(k)
	return ""
}

func senhaBoa(w http.ResponseWriter, t string) bool {
	if n := len([]rune(t)); n < 12 || len(t) > 200 {
		erro(w, 400, "Use uma senha com pelo menos 12 caracteres.")
		return false
	}
	return true
}

func (s *SOC) guardaSenha(t string) string {
	s.senhaSem <- struct{}{}
	defer func() { <-s.senhaSem }()
	return hashSenha(t)
}

func (s *SOC) apiMinhaSenha(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct{ Atual, Nova, Codigo string }
	if !lerCorpo(w, r, 4096, &p) || !senhaBoa(w, p.Nova) {
		return
	}
	if a := s.confirmarEu(u, ipDe(r), p.Atual, p.Codigo, false); a != "" {
		erro(w, 403, a)
		return
	}
	if _, err := s.b.w.Exec("UPDATE usuarios SET senha = ? WHERE id = ?", s.guardaSenha(p.Nova), u.id); err != nil {
		erro(w, 503, "Não consegui gravar.")
		return
	}
	s.derrubarOutras(r, u.id)
	s.auditar(u.nome, ipDe(r), "Trocou a própria senha")
	responde(w, 200, map[string]any{"Ok": true})
}

func (s *SOC) derrubarOutras(r *http.Request, id int64) {
	k := ""
	if c, err := r.Cookie("__Host-soc"); err == nil {
		k = hashTxt(c.Value)
	}
	s.ses.derrubarMenos(id, k)
}

// Primeiro passo da troca do celular: mostra o QR novo. O celular antigo só deixa de valer quando o novo é confirmado.
func (s *SOC) apiMeuCelular(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct{ Atual, Codigo string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	if a := s.confirmarEu(u, ipDe(r), p.Atual, p.Codigo, true); a != "" {
		erro(w, 403, a)
		return
	}
	seg, agora := novoSegredo(), time.Now()
	s.troca.mu.Lock()
	if s.troca.m == nil {
		s.troca.m = map[int64]trocaCel{}
	}
	s.troca.m[u.id] = trocaCel{seg, agora.Add(15 * time.Minute)}
	s.troca.mu.Unlock()
	conta, img := qrCelular(u.nome, seg, agora)
	responde(w, 200, map[string]any{"Conta": conta, "Segredo": seg, "Qr": img})
}

func (s *SOC) apiMeuCelularNovo(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct{ Codigo string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	s.troca.mu.Lock()
	t, ok := s.troca.m[u.id]
	s.troca.mu.Unlock()
	if !ok || time.Now().After(t.ate) {
		erro(w, 409, "O prazo de 15 minutos acabou. Comece a troca de novo.")
		return
	}
	k := "s|" + strconv.FormatInt(u.id, 10)
	if !s.tent.tenta(k, 10) {
		erro(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
		return
	}
	passo, desvio, aviso := s.confereCelular(-u.id, t.segredo, p.Codigo, 0, 0) // número negativo: não mistura com o acerto de hora do celular antigo
	if passo == 0 {
		if aviso == "" {
			aviso = "O código não confere. Use a entrada nova do Mais Detect SOC no aplicativo." + horaServidor()
		}
		erro(w, 400, aviso)
		return
	}
	if _, err := s.b.w.Exec("UPDATE usuarios SET segredo = ?, passo = ?, desvio = ? WHERE id = ?", t.segredo, passo, desvio, u.id); err != nil {
		erro(w, 503, "Não consegui gravar.")
		return
	}
	s.tent.acertou(k)
	s.troca.mu.Lock()
	delete(s.troca.m, u.id)
	s.troca.mu.Unlock()
	s.derrubarOutras(r, u.id)
	s.auditar(u.nome, ipDe(r), "Trocou o próprio celular")
	l, _ := s.novasReservas(u.id)
	responde(w, 200, map[string]any{"Ok": true, "Reservas": l})
}

func (s *SOC) apiMinhasReservas(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct{ Atual, Codigo string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	if a := s.confirmarEu(u, ipDe(r), p.Atual, p.Codigo, false); a != "" {
		erro(w, 403, a)
		return
	}
	l, err := s.novasReservas(u.id)
	if err != nil {
		erro(w, 503, "Não consegui gravar.")
		return
	}
	s.auditar(u.nome, ipDe(r), "Gerou códigos de reserva novos")
	responde(w, 200, map[string]any{"Reservas": l})
}

// ---- equipe

func (s *SOC) apiPapel(w http.ResponseWriter, r *http.Request, u *sessao) {
	id := idRota(r)
	var p struct{ Admin bool }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	nome, _ := s.pessoa(id)
	if nome == "" || id == u.id { // ninguém muda o próprio papel: assim sempre sobra um administrador
		erro(w, 400, "Escolha outra pessoa da equipe.")
		return
	}
	if _, err := s.b.w.Exec("UPDATE usuarios SET admin = ? WHERE id = ?", p.Admin, id); err != nil {
		erro(w, 503, "Não consegui gravar.")
		return
	}
	s.ses.derrubar(id)
	papel := "analista"
	if p.Admin {
		papel = "administrador"
	}
	s.auditar(u.nome, ipDe(r), "Mudou o papel de "+nome+" para "+papel)
	responde(w, 200, map[string]any{"Ok": true})
}

// Endereço do painel que serve em outro computador da rede. "localhost" só abre no próprio servidor.
func (s *SOC) basePainel(r *http.Request) string {
	h, porta, err := net.SplitHostPort(r.Host)
	if err != nil {
		h, porta = r.Host, strconv.Itoa(s.cfg.PortaPainel)
	}
	if ip := net.ParseIP(h); strings.EqualFold(h, "localhost") || (ip != nil && ip.IsLoopback()) {
		// Não envia nada: só pergunta ao Windows qual placa ele usaria.
		if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
			h = c.LocalAddr().(*net.UDPAddr).IP.String()
			c.Close()
		}
	}
	return "https://" + net.JoinHostPort(h, porta)
}
