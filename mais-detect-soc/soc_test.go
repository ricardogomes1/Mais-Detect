package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func novoTeste(t testing.TB) *SOC {
	s, err := novoSOC(t.TempDir(), configPadrao())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.parar)
	return s
}

func manda(s *SOC, rota, chave, corpo string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", rota, strings.NewReader(corpo))
	r.Header.Set("Authorization", "Bearer "+chave)
	w := httptest.NewRecorder()
	s.rotasMaquinas().ServeHTTP(w, r)
	return w
}

func ligaMaquina(t testing.TB, s *SOC, guid string) string {
	s.b.w.Exec("INSERT OR IGNORE INTO clientes(id, nome, criado) VALUES(1,'C',0)")
	s.b.w.Exec("INSERT OR IGNORE INTO entradas VALUES(?,1,?)", hashTxt("mds_x"), time.Now().Add(time.Hour).UnixMilli())
	w := manda(s, "/api/v1/entrar", "mds_x", `{"Guid":"`+guid+`","Maquina":"PC"}`)
	i := strings.Index(w.Body.String(), "mdm_")
	if w.Code != 200 || i < 0 {
		t.Fatal(w.Code, w.Body)
	}
	return w.Body.String()[i : i+68]
}

func conta(s *SOC) (n int) { s.b.r.QueryRow("SELECT count(*) FROM eventos").Scan(&n); return }

func TestEnvio(t *testing.T) {
	s := novoTeste(t)
	c := ligaMaquina(t, s, "0123456789abcdef-a")
	ev := `{"Pulso":{"Cpu":500,"Ram":50},"Eventos":[{"Id":"1","Mensagem":"a"},{"Id":"1","Mensagem":"a"},{"Id":2},{"Id":"3","Quando":"2099-01-01T00:00:00Z"}]}`
	for range 2 { // reenviar não duplica
		if w := manda(s, "/api/v1/envio", c, ev); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	if n := conta(s); n != 2 {
		t.Fatal("eventos", n)
	}
	var futuro int
	s.b.r.QueryRow("SELECT count(*) FROM eventos WHERE quando > ?", time.Now().Add(time.Hour).UnixMilli()).Scan(&futuro)
	if futuro != 0 {
		t.Fatal("data no futuro aceita")
	}
	if s.maqs[1].Pulso.Cpu != nil {
		t.Fatal("CPU impossível aceita")
	}
	if manda(s, "/api/v1/envio", c, `{"Eventos":[{]}`).Code != 400 || manda(s, "/api/v1/envio", "x", `{}`).Code != 401 {
		t.Fatal("deveria recusar")
	}
	if manda(s, "/api/v1/envio", c, `{"EstadoHash":"h","Eventos":[],"x":"`+strings.Repeat("a", maxCorpo)+`"}`).Code != 413 {
		t.Fatal("tamanho")
	}
	if !strings.Contains(manda(s, "/api/v1/envio", c, `{"EstadoHash":"h"}`).Body.String(), `"PedirEstado":true`) {
		t.Fatal("não pediu o estado")
	}
	// Ligar de novo troca a chave.
	c2 := ligaMaquina(t, s, "0123456789abcdef-a")
	if manda(s, "/api/v1/envio", c, `{}`).Code != 401 || manda(s, "/api/v1/envio", c2, `{}`).Code != 200 || len(s.maqs) != 1 {
		t.Fatal("chave antiga")
	}
}

func TestTetoDoDia(t *testing.T) {
	s := novoTeste(t)
	c := ligaMaquina(t, s, "0123456789abcdef-b")
	for l := range 6 {
		var b strings.Builder
		for i := range 1000 {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"Id":"%d-%d"}`, l, i)
		}
		if w := manda(s, "/api/v1/envio", c, `{"Eventos":[`+b.String()+`]}`); w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	manda(s, "/api/v1/envio", c, `{"Eventos":[{"Id":"grave","Gravidade":"Critico"}]}`)
	if n := conta(s); n != maxDia+1 || s.maqs[1].descartados != 1000 {
		t.Fatal(n, s.maqs[1].descartados)
	}
}

func TestSemSinal(t *testing.T) {
	s := novoTeste(t)
	c := ligaMaquina(t, s, "0123456789abcdef-c")
	s.inicio = time.Now().Add(-time.Hour)
	s.mu.Lock()
	s.maqs[1].Ultimo = time.Now().Add(-time.Hour).UnixMilli()
	s.maqs[1].Resumo.SO = "Windows Server 2022"
	s.mu.Unlock()
	s.verSemSinal()
	s.verSemSinal()
	manda(s, "/api/v1/envio", c, `{}`)
	time.Sleep(300 * time.Millisecond)
	var g string
	s.b.r.QueryRow("SELECT group_concat(grav) FROM (SELECT grav FROM eventos ORDER BY id)").Scan(&g)
	if g != "2,1" {
		t.Fatal("avisos:", g)
	}
}

func TestPainelFechado(t *testing.T) {
	s := novoTeste(t)
	id, _ := s.b.w.Exec("INSERT INTO usuarios(nome, admin, segredo, criado) VALUES('ana',0,'x',0)")
	n, _ := id.LastInsertId()
	ck := "__Host-soc=" + s.ses.nova(n, "ana", false)
	pede := func(m, r, c, x string) int {
		q := httptest.NewRequest(m, r, strings.NewReader(`{"Nome":"Z"}`))
		q.Header.Set("Cookie", c)
		q.Header.Set("X-Soc", x)
		w := httptest.NewRecorder()
		s.rotasPainel().ServeHTTP(w, q)
		return w.Code
	}
	for _, r := range []string{"eu", "geral", "clientes", "maquinas", "maquinas/1", "eventos", "equipe", "sistema"} {
		if c := pede("GET", "/api/"+r, "", "1"); c != 401 {
			t.Error(r, c)
		}
	}
	for _, r := range [][2]string{{"POST", "clientes"}, {"DELETE", "clientes/1"}, {"POST", "clientes/1/ligar"}, {"POST", "clientes/1/renomear"}, {"DELETE", "maquinas/1"}, {"POST", "maquinas/1/cliente"}, {"GET", "pedidos"}, {"POST", "pedidos/aceitar"}, {"POST", "pedidos/recusar"}, {"POST", "sistema/endereco"}, {"POST", "sistema/aceite"}, {"GET", "equipe"}, {"POST", "equipe"}, {"POST", "equipe/1/convite"}, {"DELETE", "equipe/1"}, {"GET", "sistema"}} {
		if c := pede(r[0], "/api/"+r[1], ck, "1"); c != 403 {
			t.Error("analista pôde", r, c)
		}
	}
	if pede("POST", "/api/sair", ck, "") != 403 || pede("GET", "/api/geral", ck, "1") != 200 {
		t.Error("cabeçalho ou acesso de analista")
	}
}

func TestLimpeza(t *testing.T) {
	s := novoTeste(t)
	tx, _ := s.b.w.Begin()
	for i := range 60000 {
		q := time.Now()
		if i < 5000 {
			q = q.AddDate(0, 0, -100)
		}
		tx.Exec("INSERT INTO eventos(maquina,eid,quando,regra,tipo,grav,acao,msg,origem,usuario) VALUES(1,?,?,0,'t',1,'a',?,'','')", fmt.Sprint(i), q.UnixMilli(), strings.Repeat("x", 100))
	}
	tx.Commit()
	if _, err := s.b.limpar(90, 5120, nil); err != nil || conta(s) != 55000 {
		t.Fatal(err, conta(s))
	}
	if _, err := s.b.limpar(90, 5, nil); err != nil || s.b.usadoMB() > 5 || conta(s) == 0 {
		t.Fatal(err, s.b.usadoMB(), conta(s))
	}
	pasta := t.TempDir()
	if err := s.b.backup(pasta); err != nil {
		t.Fatal(err)
	}
}

func TestCodigoCelular(t *testing.T) { // valores do RFC 6238
	if c := codigoCelular("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59/30); c != "287082" {
		t.Fatal(c)
	}
}

// Com 90 dias de 500 máquinas (2 milhões de eventos), quanto demoram as telas.
func TestVolume(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	s := novoTeste(t)
	const n = 2_000_000
	tx, _ := s.b.w.Begin()
	st, _ := tx.Prepare("INSERT INTO eventos(maquina,eid,quando,regra,tipo,grav,acao,msg,origem,usuario) VALUES(?,?,?,?,?,?,?,?,?,?)")
	ini := time.Now().AddDate(0, 0, -90).UnixMilli()
	for i := range n {
		g := 1
		if x := rand.Intn(100); x < 2 {
			g = 3
		} else if x < 15 {
			g = 2
		}
		ip := fmt.Sprintf("203.0.%d.%d", rand.Intn(250), rand.Intn(250))
		if _, err := st.Exec(rand.Intn(500)+1, sorteia(8), ini+int64(i)*3888, 0, "ForcaBruta", g, "Bloqueou", "O IP "+ip+" errou a senha 12 vezes em 3 minutos e foi bloqueado por 24 horas.", ip, "administrador"); err != nil {
			t.Fatal(err)
		}
	}
	tx.Commit()
	mede := func(nome, onde string, a ...any) {
		i := time.Now()
		l, err := s.eventos(onde, a, 101)
		t.Logf("%s: %d em %v %v", nome, len(l), time.Since(i).Round(time.Millisecond), err)
	}
	i := time.Now()
	s.contagem24h()
	t.Logf("contagem 24 h: %v; disco %.0f MB", time.Since(i).Round(time.Millisecond), s.b.usadoMB())
	mede("últimos", "1")
	mede("alertas", "e.grav >= 2")
	mede("uma máquina", "e.maquina = ?", 7)
	mede("busca que acha", "e.msg LIKE ?", "%203.0.7.9%")
	mede("busca sem nada, tudo", "(e.msg LIKE ? OR e.origem LIKE ?)", "%nada disso%", "%nada disso%")
	mede("busca sem nada, 7 dias", "e.quando > ? AND (e.msg LIKE ? OR e.origem LIKE ?)", time.Now().AddDate(0, 0, -7).UnixMilli(), "%nada disso%", "%nada disso%")
	pede := admin(t, s)
	s.b.w.Exec("INSERT INTO clientes(id, nome, criado) VALUES(1,'C',0)")
	s.b.w.Exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 60) INSERT INTO maquinas(id, cliente, guid, nome, chave, criada) SELECT i, 1, i, 'PC', i, 0 FROM n")
	s.clientes[1] = "C"
	for _, r := range []string{"/api/ips?dias=1", "/api/ips?dias=30", "/api/regras", "/api/relatorio?cliente=1&de=" + time.Now().AddDate(0, 0, -29).Format("2006-01-02") + "&ate=" + time.Now().Format("2006-01-02")} {
		i := time.Now()
		w := pede("GET", r, "")
		t.Logf("%s: %d em %v", r, w.Code, time.Since(i).Round(time.Millisecond))
	}
}

func pedeEntrada(s *SOC, chave, guid, nome, cliente string) *httptest.ResponseRecorder {
	return manda(s, "/api/v1/pedir", chave, fmt.Sprintf(`{"Guid":%q,"Maquina":%q,"Cliente":%q}`, guid, nome, cliente))
}

func admin(t *testing.T, s *SOC) func(m, r, corpo string) *httptest.ResponseRecorder {
	x, err := s.b.w.Exec("INSERT INTO usuarios(nome, admin, segredo, criado) VALUES('adm',1,'x',0)")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := x.LastInsertId()
	ck := "__Host-soc=" + s.ses.nova(n, "adm", true)
	return func(m, r, corpo string) *httptest.ResponseRecorder {
		q := httptest.NewRequest(m, r, strings.NewReader(corpo))
		q.Header.Set("Cookie", ck)
		q.Header.Set("X-Soc", "1")
		w := httptest.NewRecorder()
		s.rotasPainel().ServeHTTP(w, q)
		return w
	}
}

func TestEntraSozinha(t *testing.T) {
	s := novoTeste(t)
	k := func(c string) string { return "mdm_" + strings.Repeat(c, 64) }
	for _, x := range [][3]string{{"a", "guid-000000000001", "Clínica Boa"}, {"b", "guid-000000000002", " CLÍNICA  boa "}, {"c", "guid-000000000003", ""}} {
		if w := pedeEntrada(s, k(x[0]), x[1], "PC-"+x[0], x[2]); w.Code != 200 || !strings.Contains(w.Body.String(), "aceita") {
			t.Fatal(w.Code, w.Body)
		}
		if w := manda(s, "/api/v1/envio", k(x[0]), `{}`); w.Code != 200 {
			t.Fatal("envio", w.Code)
		}
	}
	if len(s.clientes) != 2 || len(s.maqs) != 3 {
		t.Fatal(s.clientes, len(s.maqs))
	}
	if pedeEntrada(s, "mdm_curta", "guid-000000000009", "X", "").Code != 400 || manda(s, "/api/v1/envio", k("d"), `{}`).Code != 401 {
		t.Fatal("deveria recusar")
	}
	adm := admin(t, s)
	var alvo, dela, id int64
	for i, n := range s.clientes {
		if n == semCliente {
			alvo = i
		}
	}
	for _, m := range s.maqs {
		if m.Nome == "PC-a" {
			id, dela = m.ID, m.Cliente
		}
	}
	if w := adm("POST", fmt.Sprintf("/api/maquinas/%d/cliente", id), fmt.Sprintf(`{"Cliente":%d}`, alvo)); w.Code != 200 || s.maqs[id].Cliente != alvo || dela == alvo {
		t.Fatal(w.Code, w.Body)
	}
	// Ligou de novo: mesma máquina, no cliente para onde a equipe mudou, e a chave antiga para de valer.
	pedeEntrada(s, k("e"), "guid-000000000001", "PC-a", "Clínica Boa")
	if len(s.maqs) != 3 || s.maqs[id].Cliente != alvo || manda(s, "/api/v1/envio", k("a"), `{}`).Code != 401 || manda(s, "/api/v1/envio", k("e"), `{}`).Code != 200 {
		t.Fatal("religar")
	}
	for i := range novasRedeDia + 5 {
		pedeEntrada(s, fmt.Sprintf("mdm_%064x", i), fmt.Sprintf("guid-de-enchente-%d", i), "F", "Falso")
	}
	// Passou da cota do dia: espera a equipe, e a máquina já conhecida continua entrando.
	if len(s.maqs) != novasRedeDia || len(s.pedidos) != 8 {
		t.Fatal("limite por IP:", len(s.maqs), len(s.pedidos))
	}
	if w := pedeEntrada(s, k("f"), "guid-000000000001", "PC-a", ""); !strings.Contains(w.Body.String(), "aceita") || s.maqs[id].Cliente != alvo {
		t.Fatal(w.Body)
	}
}

func TestAceite(t *testing.T) {
	s := novoTeste(t)
	s.pin = "ABC"
	adm := admin(t, s)
	if w := adm("POST", "/api/sistema/aceite", `{"Pedir":true}`); w.Code != 200 || !s.cfg.PedirAceite {
		t.Fatal(w.Code, w.Body)
	}
	for e, c := range map[string]int{"https://200.1.2.3/": 200, "soc.x.com.br": 200, "": 400, "a b": 400, "1.2.3.4:9443": 400, "x\"&y": 400} {
		if w := adm("POST", "/api/sistema/endereco", fmt.Sprintf(`{"Endereco":%q}`, e)); w.Code != c {
			t.Fatal(e, w.Code, w.Body)
		}
	}
	if c, _ := lerConfig(s.pasta); !c.PedirAceite || c.EnderecoPublico == "" {
		t.Fatal("config não gravada")
	}
	a, b := "mdm_"+strings.Repeat("a", 64), "mdm_"+strings.Repeat("b", 64)
	pedeEntrada(s, a, "guid-000000000001", "PC1", "Loja")
	pedeEntrada(s, b, "guid-000000000002", "PC2", "Loja")
	if len(s.maqs) != 0 || len(s.pedidos) != 2 || manda(s, "/api/v1/envio", a, `{}`).Code != 401 {
		t.Fatal("entrou sem aceite")
	}
	if !strings.Contains(adm("GET", "/api/pedidos", "").Body.String(), codigoConferir("ABC", a)) {
		t.Fatal("código")
	}
	adm("POST", "/api/clientes", `{"Nome":"Loja"}`)
	adm("POST", "/api/pedidos/aceitar", fmt.Sprintf(`{"Ids":[%q],"Cliente":1}`, hashTxt(a)[:16]))
	adm("POST", "/api/pedidos/recusar", fmt.Sprintf(`{"Ids":[%q]}`, hashTxt(b)[:16]))
	if !strings.Contains(pedeEntrada(s, a, "guid-000000000001", "PC1", "Loja").Body.String(), "aceita") || manda(s, "/api/v1/envio", a, `{}`).Code != 200 || pedeEntrada(s, b, "guid-000000000002", "PC2", "").Code != 403 {
		t.Fatal("aceite ou recusa")
	}
}

func TestHoraErrada(t *testing.T) {
	s := novoTeste(t)
	pede := func(rota string, c map[string]string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(c)
		q := httptest.NewRequest("POST", rota, bytes.NewReader(b))
		q.Header.Set("X-Soc", "1")
		w := httptest.NewRecorder()
		s.rotasPainel().ServeHTTP(w, q)
		return w
	}
	agora := func() int64 { return time.Now().Unix() / 30 }
	for i, dif := range []int64{0, 5, 120, -360, 360, 26*120 - 3} { // celular adiantado ou atrasado: 0, 2,5 min, 1 h, 3 h...
		s.tent = tentativas{m: map[string]*tentativa{}}
		nome, senha := fmt.Sprintf("p%d", i), "senha-bem-comprida"
		c, err := criarConvite(s.b, nome, true, true, refazTudo)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := s.lerConvite(c)
		cel := func(d int64) string { return codigoCelular(v.segredo, agora()+dif+d) }
		usa := func(cod string) *httptest.ResponseRecorder {
			return pede("/api/convite/usar", map[string]string{"Convite": c, "Senha": senha, "Codigo": cod})
		}
		if dif != 0 {
			primeiro := cel(0)
			for range 2 { // o mesmo código de novo não confirma nada
				if w := usa(primeiro); w.Code != 400 || !strings.Contains(w.Body.String(), "A hora deste servidor está") {
					t.Fatal(dif, w.Code, w.Body)
				}
			}
		}
		if dif != 0 && i%2 == 0 { // o código virou entre um pedido e outro
			for k, a := range s.acertos.m {
				a.desvio--
				s.acertos.m[k] = a
			}
		}
		prox := cel(1)
		if w := usa(prox[:3] + " " + prox[3:]); w.Code != 200 {
			t.Fatal(dif, w.Code, w.Body)
		}
		entra := func(cod string) *httptest.ResponseRecorder {
			return pede("/api/entrar", map[string]string{"Usuario": nome, "Senha": senha, "Codigo": cod})
		}
		if w := entra(prox); w.Code != 401 {
			t.Fatal("código repetido entrou", dif, w.Code)
		}
		if _, err := s.b.w.Exec("UPDATE usuarios SET passo = passo - 5 WHERE nome = ?", nome); err != nil {
			t.Fatal(err)
		}
		if w := entra(cel(0)); w.Code != 200 {
			t.Fatal("entrada seguinte", dif, w.Code, w.Body)
		}
		// Acertaram a hora do servidor, com o celular certo
		s.b.w.Exec("UPDATE usuarios SET passo = 0 WHERE nome = ?", nome)
		if w := entra(codigoCelular(v.segredo, agora())); w.Code != 200 {
			t.Fatal("hora acertada", dif, w.Code, w.Body)
		}
		var d int64
		if s.b.r.QueryRow("SELECT desvio FROM usuarios WHERE nome = ?", nome).Scan(&d); d != 0 {
			t.Fatal("desvio ficou", d)
		}
	}
	// Senha errada nunca fala da hora
	if w := pede("/api/entrar", map[string]string{"Usuario": "p2", "Senha": "outra", "Codigo": "123456"}); w.Code != 401 || strings.Contains(w.Body.String(), "em relação") {
		t.Fatal(w.Body)
	}
	for d, q := range map[int64]string{120: "1 h atrasada", -360: "3 h adiantada", 5: "3 min atrasada", 190: "1 h 35 min atrasada"} {
		if textoDesvio(d) != q {
			t.Fatal(textoDesvio(d), q)
		}
	}
}

// Até 1 minuto e meio de diferença entra direto; mais que isso, pede o código seguinte.
func TestFolgaDoCodigo(t *testing.T) {
	seg := b32.EncodeToString([]byte("12345678901234567890"))
	const agora = 60_000_000
	for d := int64(-5); d <= 5; d++ {
		p, desvio := confereCodigo(seg, codigoCelular(seg, agora+d), agora, 0, 0)
		if dentro := d >= -3 && d <= 3; (p == agora+d) != dentro || desvio != 0 {
			t.Fatal(d, p, desvio)
		}
	}
	// Quem tem a diferença guardada em 2 minutos não a perde quando o código cai na beira da folga
	if p, d := confereCodigo(seg, codigoCelular(seg, agora+3), agora, 0, 4); p != agora+3 || d != 3 {
		t.Fatal(p, d)
	}
	if p, _ := confereCodigo(seg, codigoCelular(seg, agora-2), agora, agora-2, 0); p != 0 {
		t.Fatal("código usado valeu de novo")
	}
}

// Muitas tentativas ao mesmo tempo não passam do limite.
func TestTentativasJuntas(t *testing.T) {
	s := novoTeste(t)
	var g sync.WaitGroup
	var passou atomic.Int64
	for range 200 {
		g.Add(1)
		go func() {
			defer g.Done()
			if s.tent.tenta("e|1", 10) {
				passou.Add(1)
			}
		}()
	}
	if g.Wait(); passou.Load() != 10 {
		t.Fatal(passou.Load())
	}
	for range 50 { // quem acerta não gasta o limite
		if !s.tent.tenta("e|2", 10) {
			t.Fatal("bloqueou quem acerta")
		}
		s.tent.acertou("e|2")
	}
}

// Máquina que muda de cliente leva os casos; caso reaberto lembra das origens e das outras máquinas.
func TestCasoAcompanha(t *testing.T) {
	velho := time.Local
	time.Local = time.FixedZone("BRT", -3*3600)
	t.Cleanup(func() { time.Local = velho }) // depois de o SOC do teste parar
	s := novoTeste(t)
	ad := admin(t, s)
	c1, c2 := ligaMaquina(t, s, "guid-1111-1111-1111"), ligaMaquina(t, s, "guid-2222-2222-2222")
	ev := `{"Maquina":"PC","Pulso":{},"Eventos":[{"Id":"%s","Quando":"` + time.Now().Format(time.RFC3339) + `","Regra":3,"Tipo":"Regra","Gravidade":"Critico","Acao":"Bloqueou","Mensagem":"x","Origem":"45.1.2.3"}]}`
	for i, c := range []string{c1, c2} {
		if w := manda(s, "/api/v1/envio", c, fmt.Sprintf(ev, fmt.Sprint("e", i))); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	l := s.casosAbertos()
	if len(l) != 1 || l[0].Maquinas != 2 {
		t.Fatal(len(l))
	}
	caso, maq := l[0].Id, l[0].Maquina
	rota := fmt.Sprintf("/api/incidentes/%d", caso)
	if w := ad("POST", rota, `{"Fazer":"encerrar","Resultado":"Resolvido"}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := ad("POST", rota, `{"Fazer":"reabrir"}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if i := s.inc.abertos[caso]; len(i.maqs) != 2 || !i.origens["45.1.2.3"] {
		t.Fatal(i.maqs, i.origens)
	}
	var novo struct{ Id int64 }
	json.Unmarshal(ad("POST", "/api/clientes", `{"Nome":"Outro"}`).Body.Bytes(), &novo)
	if w := ad("POST", fmt.Sprintf("/api/maquinas/%d/cliente", maq), fmt.Sprintf(`{"Cliente":%d}`, novo.Id)); w.Code != 200 {
		t.Fatal(w.Body)
	}
	var cli int64
	if s.b.r.QueryRow("SELECT cliente FROM incidentes WHERE id = ?", caso).Scan(&cli); cli != novo.Id || s.casosAbertos()[0].NomeCliente != "Outro" {
		t.Fatal(cli, novo.Id)
	}
	// O dia do relatório é o do servidor, não o de Londres
	hoje := time.Now()
	noite := time.Date(hoje.Year(), hoje.Month(), hoje.Day(), 22, 30, 0, 0, time.Local).AddDate(0, 0, -1)
	s.b.w.Exec("UPDATE eventos SET quando = ?", noite.UnixMilli())
	d := noite.Format("2006-01-02")
	var r struct {
		Dias []struct {
			Dia       string
			Bloqueios int
		}
	}
	json.Unmarshal(ad("GET", fmt.Sprintf("/api/relatorio?cliente=%d&de=%s&ate=%s", novo.Id, d, d), "").Body.Bytes(), &r)
	if len(r.Dias) != 1 || r.Dias[0].Bloqueios != 1 {
		t.Fatal(r)
	}
}

func TestBancoAntigo(t *testing.T) {
	p := t.TempDir()
	b, _ := abrirBanco(p)
	b.w.Exec("ALTER TABLE usuarios DROP COLUMN desvio")
	b.w.Exec("INSERT INTO usuarios(nome, admin, segredo, criado) VALUES('velho',1,'x',0)")
	b.fechar()
	b, err := abrirBanco(p)
	if err != nil {
		t.Fatal(err)
	}
	defer b.fechar()
	d := int64(9)
	if err := b.r.QueryRow("SELECT desvio FROM usuarios WHERE nome='velho'").Scan(&d); err != nil || d != 0 {
		t.Fatal(err, d)
	}
}

func TestOrdens(t *testing.T) {
	s := novoTeste(t)
	c := ligaMaquina(t, s, "0123456789abcdef-o")
	c2 := ligaMaquina(t, s, "0123456789abcdef-p")
	conv, _ := criarConvite(s.b, "ana", false, true, refazTudo)
	var seg string
	s.b.r.QueryRow("SELECT segredo FROM usuarios WHERE nome = 'ana'").Scan(&seg)
	_ = conv
	u := &sessao{id: 1, nome: "ana", conf: &atomic.Int64{}}
	pede := func(maq int, corpo string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/", strings.NewReader(corpo))
		r.SetPathValue("id", strconv.Itoa(maq))
		w := httptest.NewRecorder()
		s.apiNovaOrdem(w, r, u)
		return w
	}
	passo := time.Now().Unix()/30 - 1
	cod := func() string { passo++; return codigoCelular(seg, passo) }
	iso := func(cod string) string {
		return `{"Tipo":"isolar","Motivo":"teste do isolamento","Codigo":"` + cod + `","Par":{"Horas":4,"Nome":"não vai"}}`
	}
	if w := pede(1, iso("")); w.Code != 409 || !strings.Contains(w.Body.String(), "0.28.0") {
		t.Fatal("máquina antiga", w.Code, w.Body)
	}
	manda(s, "/api/v1/envio", c, `{"Acoes":false}`)
	if w := pede(1, iso("")); w.Code != 409 || !strings.Contains(w.Body.String(), "não aceita") {
		t.Fatal("recusa", w.Code, w.Body)
	}
	manda(s, "/api/v1/envio", c, `{"Acoes":true}`)
	if w := pede(1, iso("000")); w.Code != 403 {
		t.Fatal("sem código", w.Code, w.Body)
	}
	if w := pede(1, `{"Tipo":"rodar","Motivo":"xxx"}`); w.Code != 400 {
		t.Fatal("ação fora da lista", w.Code)
	}
	// A máquina espera; a ordem chega na hora.
	veio := make(chan string, 1)
	go func() { veio <- manda(s, "/api/v1/ordens", c, `{"Ultima":0}`).Body.String() }()
	time.Sleep(50 * time.Millisecond)
	co := cod()
	w := pede(1, iso(co))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var o Ordem
	json.Unmarshal(w.Body.Bytes(), &o)
	select {
	case b := <-veio:
		if !strings.Contains(b, `"Tipo":"isolar"`) || !strings.Contains(b, `{"Horas":4}`) {
			t.Fatal(b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a ordem não chegou")
	}
	if w := pede(1, iso(co)); w.Code != 403 {
		t.Fatal("o mesmo código valeu duas vezes")
	}
	res := fmt.Sprintf(`{"Itens":[{"Id":%d,"Estado":"Feita","Texto":"pronto","Isolada":%d}]}`, o.Id, time.Now().Add(time.Hour).UnixMilli())
	manda(s, "/api/v1/resultado", c2, res) // outra máquina não mexe na ordem alheia
	if l, _ := s.lerOrdens("id = ?", []any{o.Id}, 1); l[0].Fim != 0 {
		t.Fatal("ordem alheia")
	}
	manda(s, "/api/v1/resultado", c, res)
	l, _ := s.lerOrdens("id = ?", []any{o.Id}, 1)
	if l[0].Estado != oFeita || l[0].Texto != "pronto" || s.maqs[1].Isolada == 0 || len(s.ord.ativas) != 0 {
		t.Fatalf("%+v", l[0])
	}
	// Ação comum: um código vale 5 minutos. Consulta não pede nada e não vai ao banco.
	u.conf.Store(time.Now().UnixMilli())
	if w := pede(1, `{"Tipo":"liberar","Motivo":"acabou"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := pede(1, `{"Tipo":"listar","Par":{"Que":"programas"}}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var n int
	s.b.r.QueryRow("SELECT count(*) FROM ordens").Scan(&n)
	if n != 2 {
		t.Fatal("no banco:", n)
	}
	// Quem perdeu a resposta recebe de novo; quem já recebeu, não.
	for range 2 {
		if b := manda(s, "/api/v1/ordens", c, `{"Ultima":`+strconv.FormatInt(o.Id, 10)+`}`).Body.String(); strings.Count(b, `"Tipo"`) != 2 {
			t.Fatal(b)
		}
	}
	s.ord.mu.Lock()
	for _, x := range s.ord.ativas[1] {
		x.Entregue, x.Noticia, x.Criada = 1, 1, 1
	}
	s.ord.mu.Unlock()
	s.rotinaOrdens()
	if len(s.ord.ativas) != 0 || len(s.ord.leves) != 0 {
		t.Fatal("ordem sem notícia não venceu")
	}
	// Parar o serviço solta quem espera.
	go func() { veio <- manda(s, "/api/v1/ordens", c, `{"Ultima":9999999999999}`).Body.String() }()
	time.Sleep(50 * time.Millisecond)
	s.dispensarEspera()
	select {
	case <-veio:
	case <-time.After(2 * time.Second):
		t.Fatal("ficou preso")
	}
}

func TestIncidentes(t *testing.T) {
	s := novoTeste(t)
	pede := admin(t, s)
	s.b.w.Exec("UPDATE usuarios SET senha = 'x'")
	a, b := ligaMaquina(t, s, "guid-aaaaaaaaaaaaaaaaaaaaaaaa"), ligaMaquina(t, s, "guid-bbbbbbbbbbbbbbbbbbbbbbbb")
	n := 0
	ev := func(chave, tipo, grav, origem string, regra int) {
		t.Helper()
		n++
		c := fmt.Sprintf(`{"Maquina":"PC","Versao":"0.18.0","Acoes":true,"Pulso":{"Sentinela":true},"Eventos":[{"Id":"e%d","Quando":"%s","Regra":%d,"Tipo":"%s","Gravidade":"%s","Acao":"Avisou","Mensagem":"m","Origem":"%s"}]}`, n, time.Now().Format(time.RFC3339Nano), regra, tipo, grav, origem)
		if w := manda(s, "/api/v1/envio", chave, c); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	confere := func(q string, casos int) []*Incidente {
		t.Helper()
		l := s.casosAbertos()
		if len(l) != casos {
			t.Fatalf("%s: %d casos, esperava %d", q, len(l), casos)
		}
		return l
	}
	ev(a, "ForcaBruta", "Info", "203.0.113.9", 0)
	confere("só informação", 0)
	ev(a, "Regra", "Alerta", "203.0.113.9", 38)
	i := confere("alerta abre", 1)[0]
	if i.Grav != 2 || i.Alertas != 1 {
		t.Fatalf("%+v", i)
	}
	ev(a, "Ransomware", "Critico", "", 0)
	i = confere("mesma máquina junta", 1)[0]
	if i.Grav != 3 || i.Tipo != "Ransomware" || i.Alertas != 2 || i.Origem != "203.0.113.9" {
		t.Fatalf("%+v", i)
	}
	ev(a, "ForcaBruta", "Info", "203.0.113.9", 0) // mesma origem entra na linha do tempo
	ev(a, "ForcaBruta", "Info", "198.51.100.1", 0)
	ev(b, "Regra", "Alerta", "203.0.113.9", 38) // outra máquina, mesma origem de fora
	i = confere("mesma origem junta", 1)[0]
	if i.Maquinas != 2 {
		t.Fatal(i.Maquinas)
	}
	var liga int
	s.b.r.QueryRow("SELECT count(*) FROM eventos WHERE incidente = ?", i.Id).Scan(&liga)
	if liga != 5 { // o de antes, o alerta, o crítico, o da mesma origem e o da outra máquina
		t.Fatal("eventos no caso:", liga)
	}
	ev(b, "Configuração", "Alerta", "", 0)
	ev(b, "SOC", "Alerta", "", 0)
	confere("configuração não abre", 1)
	r := fmt.Sprintf("/api/incidentes/%d", i.Id)
	for _, x := range []struct {
		c   string
		cod int
	}{{`{"Fazer":"dono","Usuario":"ninguem"}`, 400}, {`{"Fazer":"dono","Usuario":"adm"}`, 200}, {`{"Fazer":"passo","Passo":"senha","Feito":true}`, 200}, {`{"Fazer":"passo","Passo":"A1"}`, 400}, {`{"Fazer":"nota","Texto":"liguei"}`, 200}, {`{"Fazer":"encerrar","Resultado":"x"}`, 400}, {`{"Fazer":"encerrar","Resultado":"Falso positivo","Silenciar":true}`, 200}, {`{"Fazer":"passo","Passo":"senha"}`, 409}} {
		if w := pede("POST", r, x.c); w.Code != x.cod {
			t.Fatal(x.c, w.Code, w.Body)
		}
	}
	confere("encerrado", 0)
	if w := pede("GET", r, ""); !strings.Contains(w.Body.String(), "liguei") || !strings.Contains(w.Body.String(), `"senha":{"Quem":"adm"`) {
		t.Fatal(w.Body)
	}
	ev(a, "Ransomware", "Critico", "", 0)
	confere("silenciado", 0)
	ev(b, "Ransomware", "Critico", "", 0)
	confere("o silêncio é só daquela máquina", 1)
	// reiniciar o serviço não perde os casos
	var v SOC
	v.b = s.b
	if err := v.carregarIncidentes(); err != nil || len(v.inc.abertos) != 1 || len(v.inc.silencio) != 1 {
		t.Fatal(err, len(v.inc.abertos), len(v.inc.silencio))
	}
	// sinal: abre como médio e a volta encerra
	pede("POST", fmt.Sprintf("/api/incidentes/%d", confere("", 1)[0].Id), `{"Fazer":"encerrar","Resultado":"Resolvido"}`)
	ev(b, "Sinal", "Alerta", "", 0)
	if x := confere("sem sinal", 1)[0]; x.Grav != 1 {
		t.Fatal(x.Grav)
	}
	ev(b, "Sinal", "Info", "", 0)
	confere("voltou", 0)
}

func TestVarias(t *testing.T) {
	s := novoTeste(t)
	pede := admin(t, s)
	a, b := ligaMaquina(t, s, "guid-aaaaaaaaaaaaaaaaaaaaaaaa"), ligaMaquina(t, s, "guid-bbbbbbbbbbbbbbbbbbbbbbbb")
	ligaMaquina(t, s, "guid-cccccccccccccccccccccccc") // versão antiga: fica de fora
	for i, k := range []string{a, b} {
		c := fmt.Sprintf(`{"Maquina":"PC","Versao":"0.18.0","Acoes":true,"Pulso":{"Sentinela":true,"Cpu":10,"Ram":20,"Disco":30,"Enviado":5000,"Regras":"AOD-A"},"Eventos":[{"Id":"e","Quando":"%s","Tipo":"ForcaBruta","Gravidade":"Info","Acao":"Bloqueou","Mensagem":"m","Origem":"203.0.113.%d"}]}`, time.Now().Format(time.RFC3339Nano), i)
		if w := manda(s, "/api/v1/envio", k, c); w.Code != 200 {
			t.Fatal(w.Body)
		}
	}
	if w := pede("POST", "/api/varias", `{"Tipo":"isolar","Motivo":"teste"}`); w.Code != 400 {
		t.Fatal("isolar em massa", w.Code)
	}
	if w := pede("POST", "/api/varias", `{"Tipo":"regra","Par":{"Regra":2,"Estagio":"Ativado"},"Motivo":"teste","Codigo":"000000"}`); w.Code != 403 {
		t.Fatal("sem código", w.Code, w.Body)
	}
	s.ses.mu.Lock()
	for _, x := range s.ses.m {
		x.conf.Store(time.Now().UnixMilli())
	}
	s.ses.mu.Unlock()
	// Desligar regra pede o código mesmo com a pessoa já confirmada; as outras mudanças, não.
	if w := pede("POST", "/api/varias", `{"Tipo":"regra","Par":{"Regra":2,"Estagio":"Desligado"},"Motivo":"teste"}`); w.Code != 403 {
		t.Fatal("desligou sem código", w.Code, w.Body)
	}
	w := pede("POST", "/api/varias", `{"Tipo":"bloquearip","Par":{"Ip":"198.51.100.7","Horas":24},"Motivo":"teste"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"Pedidas":2`) || !strings.Contains(w.Body.String(), `"Fora":1`) {
		t.Fatal(w.Code, w.Body)
	}
	if w := pede("GET", "/api/ordens", ""); strings.Count(w.Body.String(), `"NoLote":2`) != 1 || strings.Count(w.Body.String(), `"Titulo"`) != 1 {
		t.Fatal(w.Body)
	}
	if w := pede("GET", "/api/avisos", ""); !strings.Contains(w.Body.String(), `"Ordens":1`) {
		t.Fatal(w.Body)
	}
	if w := pede("GET", "/api/ips?dias=1", ""); !strings.Contains(w.Body.String(), "203.0.113.1") {
		t.Fatal(w.Body)
	}
	if w := pede("GET", "/api/regras", ""); strings.Count(w.Body.String(), "AOD-A") != 2 {
		t.Fatal(w.Body)
	}
	s.clientes[1] = "C"
	h := time.Now().Format("2006-01-02")
	if w := pede("GET", "/api/relatorio?cliente=1&de="+h+"&ate="+h, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"Bloqueios":2`) {
		t.Fatal(w.Code, w.Body)
	}
	s.gravarPulsos(true)
	var d float64
	var e int64
	s.b.r.QueryRow("SELECT disco, enviado FROM medidas LIMIT 1").Scan(&d, &e)
	if d != 30 || e != 5000 {
		t.Fatal(d, e)
	}
}

// Máquinas falsas, criadas de fora, enchem o disco: o histórico dos clientes fica.
func TestDiscoCheioDeFora(t *testing.T) {
	s := novoTeste(t)
	s.cfg.TetoDiscoMB = 100
	real := ligaMaquina(t, s, "guid-real-aaaaaaaaaaaaaaaa")
	for l := range 5 {
		var b strings.Builder
		for i := range 1000 {
			fmt.Fprintf(&b, `,{"Id":"%d-%d","Mensagem":"m"}`, l, i)
		}
		manda(s, "/api/v1/envio", real, `{"Eventos":[`+b.String()[1:]+`]}`)
	}
	grande := strings.Repeat("x", 200<<10)
	falsa := func(i int) string { return fmt.Sprintf("mdm_%064x", i) }
	for i := range 30 {
		pedeEntrada(s, falsa(i), fmt.Sprintf("guid-de-enchente-%d", i), "F", "Falso")
		manda(s, "/api/v1/envio", falsa(i), `{"EstadoHash":"h","Estado":{"x":"`+grande+`"}}`)
	}
	enche := func(maq, n int) {
		if _, err := s.b.w.Exec("WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM k WHERE i < ?) INSERT INTO eventos(maquina,eid,quando,regra,tipo,grav,acao,msg,origem,usuario) SELECT ?, 'z'||i||random(), ?, 0, 't', 1, 'a', ?, '', '' FROM k", n, maq, time.Now().UnixMilli(), grande[:2000]); err != nil {
			t.Fatal(err)
		}
	}
	enche(3, 50000)
	if s.b.usadoMB() < 100 {
		t.Fatal("o teste não encheu:", s.b.usadoMB())
	}
	s.cheio.Store(true)
	if manda(s, "/api/v1/envio", falsa(0), `{}`).Code != 503 || manda(s, "/api/v1/envio", real, `{}`).Code != 200 {
		t.Fatal("com o disco cheio só a máquina nova espera")
	}
	if _, err := s.b.limpar(90, 100, s.estreantes()); err != nil {
		t.Fatal(err)
	}
	var n int
	s.b.r.QueryRow("SELECT count(*) FROM eventos WHERE maquina = 1").Scan(&n)
	if n != 5000 || s.b.usadoMB() > 95 {
		t.Fatal("eventos de verdade:", n, "uso:", s.b.usadoMB())
	}
	// Estado grande demais não é guardado nem pedido de novo.
	w := manda(s, "/api/v1/envio", real, `{"EstadoHash":"g","Estado":{"x":"`+grande+grande+`"}}`)
	if w.Code != 200 || strings.Contains(manda(s, "/api/v1/envio", real, `{"EstadoHash":"g"}`).Body.String(), `"PedirEstado":true`) {
		t.Fatal(w.Code, w.Body)
	}
	if redeDe("2001:db8:1:2:3::9") != redeDe("2001:db8:1:2::1") || redeDe("::ffff:10.0.0.1") != "10.0.0.1" {
		t.Fatal("rede")
	}
	// Passados os dias de máquina nova, quem tem mais eventos perde primeiro.
	enche(2, 60000)
	s.b.limpar(90, 100, nil)
	if s.b.r.QueryRow("SELECT count(*) FROM eventos WHERE maquina = 1").Scan(&n); n != 5000 || s.b.usadoMB() > 95 {
		t.Fatal("divisão:", n, s.b.usadoMB())
	}
}
