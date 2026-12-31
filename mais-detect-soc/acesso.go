package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const voltasSenha = 600_000

// ---- limite de tentativas, por endereço e por usuário

// No IPv6 uma só pessoa tem milhões de endereços: conta a rede inteira dela.
func redeDe(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap().WithZone(""); a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

type tentativa struct {
	n   int
	ate time.Time
}
type tentativas struct {
	mu sync.Mutex
	m  map[string]*tentativa
}

func (t *tentativas) bloqueado(k string, max int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.m[k]
	return x != nil && time.Now().Before(x.ate) && x.n >= max
}
func (t *tentativas) falhou(k string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.m[k]
	if x == nil || time.Now().After(x.ate) {
		if len(t.m) > 20000 {
			return
		}
		x = &tentativa{ate: time.Now().Add(10 * time.Minute)}
		t.m[k] = x
	}
	x.n++
}

// Conta a tentativa já na chegada: pedidos ao mesmo tempo não passam do limite. Quem acerta tem a sua devolvida.
func (t *tentativas) tenta(k string, max int) bool {
	if t.bloqueado(k, max) {
		return false
	}
	t.falhou(k)
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.m[k]
	return x != nil && x.n <= max
}
func (t *tentativas) acertou(k string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if x := t.m[k]; x != nil && x.n > 0 {
		x.n--
	}
}
func (t *tentativas) limpar() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, x := range t.m {
		if time.Now().After(x.ate) {
			delete(t.m, k)
		}
	}
}

// ---- sessões da equipe (só na memória: reiniciar o SOC pede novo login)

type sessao struct {
	id       int64
	nome     string
	admin    bool
	fim, uso time.Time
	conf     *atomic.Int64 // última vez que confirmou uma ação com o código do celular
}
type sessoes struct {
	mu sync.Mutex
	m  map[string]*sessao
}

const (
	sessaoMax    = 12 * time.Hour
	sessaoParada = 2 * time.Hour
)

func (s *sessoes) nova(id int64, nome string, admin bool) string {
	t := sorteia(32)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[hashTxt(t)] = &sessao{id, nome, admin, time.Now().Add(sessaoMax), time.Now(), &atomic.Int64{}}
	return t
}
func (s *sessoes) ver(t string) *sessao {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hashTxt(t)
	x := s.m[k]
	if x == nil {
		return nil
	}
	if a := time.Now(); a.After(x.fim) || a.Sub(x.uso) > sessaoParada {
		delete(s.m, k)
		return nil
	}
	x.uso = time.Now()
	c := *x
	return &c
}
func (s *sessoes) sair(t string)     { s.mu.Lock(); delete(s.m, hashTxt(t)); s.mu.Unlock() }
func (s *sessoes) derrubar(id int64) { s.derrubarMenos(id, "") }
func (s *sessoes) derrubarMenos(id int64, fica string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, x := range s.m {
		if x.id == id && k != fica {
			delete(s.m, k)
		}
	}
}
func (s *sessoes) limpar() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, x := range s.m {
		if a := time.Now(); a.After(x.fim) || a.Sub(x.uso) > sessaoParada {
			delete(s.m, k)
		}
	}
}

// ---- senha e código do celular

func hashSenha(senha string) string {
	sal := make([]byte, 16)
	rand.Read(sal)
	k, _ := pbkdf2.Key(sha256.New, senha, sal, voltasSenha, 32)
	return fmt.Sprintf("%d$%s$%s", voltasSenha, hex.EncodeToString(sal), hex.EncodeToString(k))
}
func confereSenha(guardada, senha string) bool {
	p := strings.Split(guardada, "$")
	if len(p) != 3 {
		// Usuário que não existe gasta o mesmo tempo, para não revelar quem existe.
		p = []string{strconv.Itoa(voltasSenha), strings.Repeat("00", 16), strings.Repeat("00", 32)}
	}
	n, _ := strconv.Atoi(p[0])
	sal, _ := hex.DecodeString(p[1])
	certo, _ := hex.DecodeString(p[2])
	k, err := pbkdf2.Key(sha256.New, senha, sal, max(n, 1), 32)
	return err == nil && subtle.ConstantTimeCompare(k, certo) == 1 && guardada != ""
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func codigoCelular(segredo string, passo int64) string {
	k, err := b32.DecodeString(segredo)
	if err != nil {
		return ""
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(passo))
	h := hmac.New(sha1.New, k)
	h.Write(b[:])
	s := h.Sum(nil)
	o := s[19] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:o+4])&0x7fffffff)%1000000)
}

// O relógio do servidor pode estar errado (o caso comum é o fuso). Com um código só, a diferença é um palpite;
// quando o código seguinte confirma a mesma diferença, ela passa a valer para essa pessoa.
const (
	desvioMax   = 26 * 120 // 26 horas, em passos de 30 segundos
	folgaCodigo = 3        // passos aceitos antes e depois: cerca de 1 minuto e meio para cada lado
)

type acerto struct {
	desvio, passo int64
	ate           time.Time
}
type acertos struct {
	mu sync.Mutex
	m  map[int64]acerto
}

func limpaCodigo(cod string) string {
	cod = strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, corta(cod, 40))
	if len(cod) != 6 {
		return ""
	}
	return cod
}

func bateCodigo(segredo, cod string, p, ultimo int64) bool {
	return p > ultimo && subtle.ConstantTimeCompare([]byte(codigoCelular(segredo, p)), []byte(cod)) == 1
}

// Devolve o passo usado (0 = errado) e a diferença de hora, em passos. O mesmo código não vale duas vezes.
func confereCodigo(segredo, cod string, agora, ultimo, desvio int64) (int64, int64) {
	if cod = limpaCodigo(cod); cod == "" {
		return 0, 0
	}
	if d, ok := naFolga(segredo, cod, agora, ultimo); ok {
		if desvio == 0 || (d >= -1 && d <= 1) {
			return agora + d, 0
		}
		return agora + d, d // a hora continua errada, só que na beira da folga: guarda a diferença
	}
	if desvio != 0 {
		if d, ok := naFolga(segredo, cod, agora+desvio, ultimo); ok {
			return agora + desvio + d, desvio + d
		}
	}
	return 0, 0
}

// Procura o código em volta de um passo, do mais perto para o mais longe.
func naFolga(segredo, cod string, p, ultimo int64) (int64, bool) {
	for d := int64(0); d <= folgaCodigo; d++ {
		for _, x := range []int64{-d, d} {
			if bateCodigo(segredo, cod, p+x, ultimo) {
				return x, true
			}
		}
	}
	return 0, false
}

// Confere o código e, se só a hora estiver errada, diz de quanto é a diferença e pede o código seguinte para confirmar.
func (s *SOC) confereCelular(id int64, segredo, cod string, ultimo, desvio int64) (passo, novo int64, aviso string) {
	agora := time.Now().Unix() / 30
	if passo, novo = confereCodigo(segredo, cod, agora, ultimo, desvio); passo > 0 {
		return passo, novo, ""
	}
	if cod = limpaCodigo(cod); cod == "" {
		return 0, 0, ""
	}
	s.acertos.mu.Lock()
	defer s.acertos.mu.Unlock()
	if a, ok := s.acertos.m[id]; ok && time.Now().Before(a.ate) {
		// O código pode virar entre um pedido e outro, e aí a diferença medida sai com um passo a menos.
		if d, ok := naFolga(segredo, cod, agora+a.desvio, max(ultimo, a.passo)); ok {
			delete(s.acertos.m, id)
			return agora + a.desvio + d, a.desvio + d, ""
		}
	}
	for d := int64(folgaCodigo + 1); d <= desvioMax; d++ {
		for _, x := range []int64{d, -d} {
			if bateCodigo(segredo, cod, agora+x, ultimo) {
				if s.acertos.m == nil {
					s.acertos.m = map[int64]acerto{}
				}
				s.acertos.m[id] = acerto{x, agora + x, time.Now().Add(5 * time.Minute)}
				return 0, 0, "A hora deste servidor está " + textoDesvio(x) + " em relação ao celular. Para confirmar, espere aparecer o próximo código e digite."
			}
		}
	}
	return 0, 0, ""
}

func textoDesvio(d int64) string {
	lado := "atrasada"
	if d < 0 {
		d, lado = -d, "adiantada"
	}
	m := (d + 1) / 2
	switch {
	case m < 60:
		return fmt.Sprintf("%d min %s", m, lado)
	case m%60 == 0:
		return fmt.Sprintf("%d h %s", m/60, lado)
	}
	return fmt.Sprintf("%d h %d min %s", m/60, m%60, lado)
}

func horaServidor() string {
	return " Este servidor marca " + time.Now().Format("15:04:05 de 02/01, fuso -07:00") + "."
}

func ipDe(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *SOC) auditar(usuario, ip, texto string) {
	s.b.w.Exec("INSERT INTO auditoria(quando, usuario, ip, texto) VALUES(?,?,?,?)", time.Now().UnixMilli(), usuario, ip, corta(texto, 500))
}

// ---- convites: é assim que cada pessoa cria a própria senha e liga o celular

// Para quem já existe, refaz diz o que o convite troca. O que se perdeu para de valer agora; o que não se perdeu continua sendo pedido.
func criarConvite(b *Banco, nome string, admin, novo bool, refaz int) (string, error) {
	nome = strings.TrimSpace(nome)
	if nome == "" || len(nome) > 60 {
		return "", errors.New("nome de usuário inválido")
	}
	seg, c := novoSegredo(), sorteia(16)
	h, ate, agora := hashTxt(c), time.Now().Add(48*time.Hour).UnixMilli(), time.Now().UnixMilli()
	if novo {
		_, err := b.w.Exec("INSERT INTO usuarios(nome, admin, segredo, convite, conviteate, criado) VALUES(?,?,?,?,?,?)", nome, admin, seg, h, ate, agora)
		if err != nil {
			return "", errors.New("já existe um usuário com esse nome")
		}
		return c, nil
	}
	var id int64
	var temSenha bool
	if b.r.QueryRow("SELECT id, senha <> '' FROM usuarios WHERE nome = ?", nome).Scan(&id, &temSenha) != nil {
		return "", errors.New("usuário não encontrado")
	}
	if !temSenha { // ainda não terminou o convite anterior: faz tudo
		refaz = refazTudo
	}
	q, a := "UPDATE usuarios SET refaz = ?, convite = ?, conviteate = ?", []any{refaz, h, ate}
	if refaz != refazCelular {
		q += ", senha = ''"
	}
	if refaz != refazSenha {
		q, a = q+", segredo = ?, passo = 0, desvio = 0", append(a, seg)
		if _, err := b.w.Exec("DELETE FROM reservas WHERE usuario = ?", id); err != nil {
			return "", err
		}
	}
	r, err := b.w.Exec(q+" WHERE id = ?", append(a, id)...)
	if err != nil {
		return "", err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return "", errors.New("usuário não encontrado")
	}
	return c, nil
}

type convite struct {
	id            int64
	nome, segredo string
	desde         time.Time
	admin         bool
	senha         string
	passo, desvio int64
	refaz         int
}

func (s *SOC) lerConvite(c string) (*convite, error) {
	v := &convite{}
	if len(c) != 32 {
		return nil, errors.New("convite")
	}
	var ate int64
	err := s.b.r.QueryRow("SELECT id, nome, segredo, admin, conviteate, senha, passo, desvio, refaz FROM usuarios WHERE convite = ? AND conviteate > ?", hashTxt(c), time.Now().UnixMilli()).Scan(&v.id, &v.nome, &v.segredo, &v.admin, &ate, &v.senha, &v.passo, &v.desvio, &v.refaz)
	v.desde = time.UnixMilli(ate).Add(-48 * time.Hour)
	return v, err
}

func (s *SOC) verConvite(w http.ResponseWriter, r *http.Request) {
	var p struct{ Convite string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	k := "e|" + ipDe(r)
	if s.tent.bloqueado(k, 10) {
		erro(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
		return
	}
	v, err := s.lerConvite(p.Convite)
	if err != nil {
		s.tent.falhou(k)
		erro(w, 404, "Este convite não vale mais. Peça outro ao administrador.")
		return
	}
	if v.refaz == refazSenha { // o celular continua o mesmo, e a chave dele não aparece de novo
		responde(w, 200, map[string]any{"Usuario": v.nome, "Refaz": v.refaz})
		return
	}
	conta, img := qrCelular(v.nome, v.segredo, v.desde)
	responde(w, 200, map[string]any{"Usuario": v.nome, "Conta": conta, "Segredo": v.segredo, "Qr": img, "Refaz": v.refaz})
}

func (s *SOC) usarConvite(w http.ResponseWriter, r *http.Request) {
	var p struct{ Convite, Senha, Codigo string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	ip := ipDe(r)
	if s.tent.bloqueado("e|"+redeDe(ip), 10) {
		erro(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
		return
	}
	v, err := s.lerConvite(p.Convite)
	if err != nil {
		s.tent.falhou("e|" + redeDe(ip))
		erro(w, 404, "Este convite não vale mais. Peça outro ao administrador.")
		return
	}
	if v.refaz != refazCelular && !senhaBoa(w, p.Senha) {
		return
	}
	if !s.tent.tenta("e|"+redeDe(ip), 10) {
		erro(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
		return
	}
	if v.refaz == refazCelular { // o convite sozinho não basta: a senha continua a mesma
		s.senhaSem <- struct{}{}
		ok := len(p.Senha) <= 200 && confereSenha(v.senha, p.Senha)
		<-s.senhaSem
		if !ok {
			erro(w, 400, "A senha não confere. É a mesma que você já usava. Se também esqueceu a senha, peça para refazer os dois.")
			return
		}
	}
	passo, desvio, aviso := s.confereCelular(v.id, v.segredo, p.Codigo, v.passo, v.desvio)
	if passo == 0 {
		if aviso == "" {
			aviso = "O código do celular não confere. Use a entrada mais nova do Mais Detect SOC no aplicativo e compare a hora." + horaServidor()
		}
		erro(w, 400, aviso)
		return
	}
	h := v.senha
	if v.refaz != refazCelular {
		h = s.guardaSenha(p.Senha)
	}
	res, err := s.b.w.Exec("UPDATE usuarios SET senha = ?, convite = '', conviteate = 0, refaz = 0, passo = ?, desvio = ?, entrou = ? WHERE id = ? AND convite = ?", h, passo, desvio, time.Now().UnixMilli(), v.id, hashTxt(p.Convite))
	if err != nil {
		erro(w, 503, "Não consegui gravar.")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		erro(w, 404, "Este convite já foi usado.")
		return
	}
	s.tent.acertou("e|" + redeDe(ip))
	s.ses.derrubar(v.id)
	s.auditar(v.nome, ip, []string{"Criou a senha e ligou o celular", "Criou uma senha nova", "Ligou um celular novo"}[v.refaz])
	var l []string
	if v.refaz != refazSenha {
		l, _ = s.novasReservas(v.id)
	}
	s.abrirSessao(w, v.id, v.nome, v.admin, l)
}

func (s *SOC) abrirSessao(w http.ResponseWriter, id int64, nome string, admin bool, reservas []string) {
	http.SetCookie(w, &http.Cookie{Name: "__Host-soc", Value: s.ses.nova(id, nome, admin), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	responde(w, 200, map[string]any{"Nome": nome, "Admin": admin, "Reservas": s.quantasReservas(id), "Novas": reservas})
}

func (s *SOC) entrar(w http.ResponseWriter, r *http.Request) {
	var p struct{ Usuario, Senha, Codigo string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	ip := ipDe(r)
	p.Usuario = strings.TrimSpace(p.Usuario)
	ki, ku := "e|"+redeDe(ip), "u|"+strings.ToLower(corta(p.Usuario, 60))
	if !s.tent.tenta(ki, 10) || !s.tent.tenta(ku, 30) {
		erro(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
		return
	}
	var id, passo, desvio, novoDesvio int64
	var nome, senha, seg string
	var admin bool
	s.b.r.QueryRow("SELECT id, nome, admin, senha, segredo, passo, desvio FROM usuarios WHERE nome = ?", p.Usuario).Scan(&id, &nome, &admin, &senha, &seg, &passo, &desvio)
	s.senhaSem <- struct{}{}
	ok := len(p.Senha) <= 200 && confereSenha(senha, p.Senha)
	<-s.senhaSem
	novo, aviso := int64(0), ""
	if ok && limpaReserva(p.Codigo) != "" {
		if s.usaReserva(id, p.Codigo) {
			s.tent.acertou(ki)
			s.tent.acertou(ku)
			s.b.w.Exec("UPDATE usuarios SET entrou = ? WHERE id = ?", time.Now().UnixMilli(), id)
			s.auditar(nome, ip, fmt.Sprintf("Entrou com um código de reserva. Restam %d", s.quantasReservas(id)))
			s.abrirSessao(w, id, nome, admin, nil)
			return
		}
	} else if ok {
		novo, novoDesvio, aviso = s.confereCelular(id, seg, p.Codigo, passo, desvio)
	}
	if novo > 0 {
		// Dois logins com o mesmo código ao mesmo tempo: só um passa.
		res, err := s.b.w.Exec("UPDATE usuarios SET passo = ?, desvio = ?, entrou = ? WHERE id = ? AND passo < ?", novo, novoDesvio, time.Now().UnixMilli(), id, novo)
		if err != nil {
			erro(w, 503, "Não consegui gravar.")
			return
		}
		if n, _ := res.RowsAffected(); n != 1 {
			novo = 0
		}
	}
	if novo == 0 {
		quem := "(desconhecido)"
		if nome != "" {
			quem = nome
		}
		s.auditar(quem, ip, "Tentou entrar e não conseguiu")
		if aviso == "" {
			aviso = "Usuário, senha ou código incorreto. Cada código do celular vale uma vez só." + horaServidor()
		}
		erro(w, 401, aviso)
		return
	}
	s.tent.acertou(ki)
	s.tent.acertou(ku)
	s.auditar(nome, ip, "Entrou")
	s.abrirSessao(w, id, nome, admin, nil)
}
