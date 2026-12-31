package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type navegador struct {
	t  *testing.T
	s  *SOC
	ck string
}

func (n *navegador) pede(m, rota string, c any) (int, map[string]any) {
	b, _ := json.Marshal(c)
	q := httptest.NewRequest(m, rota, bytes.NewReader(b))
	q.Host = "localhost:9444"
	q.Header.Set("X-Soc", "1")
	q.Header.Set("Cookie", n.ck)
	w := httptest.NewRecorder()
	n.s.rotasPainel().ServeHTTP(w, q)
	if x := w.Header().Get("Set-Cookie"); x != "" {
		n.ck, _, _ = strings.Cut(x, ";")
	}
	r := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &r)
	return w.Code, r
}
func (n *navegador) certo(m, rota string, c any) map[string]any {
	n.t.Helper()
	cod, r := n.pede(m, rota, c)
	if cod != 200 {
		n.t.Fatal(rota, cod, r)
	}
	return r
}
func (n *navegador) errado(quer int, m, rota string, c any) {
	n.t.Helper()
	if cod, r := n.pede(m, rota, c); cod != quer {
		n.t.Fatal(rota, cod, "queria", quer, r)
	}
}

type mp = map[string]any

func TestAcesso(t *testing.T) {
	s := novoTeste(t)
	ag := func(seg string, d int64) string { return codigoCelular(seg, time.Now().Unix()/30+d) }
	livre := func() { s.tent = tentativas{m: map[string]*tentativa{}}; s.b.w.Exec("UPDATE usuarios SET passo = 0") }
	const sen, sen2 = "senha-bem-comprida", "outra-senha-comprida"
	link, _ := criarConvite(s.b, "ana", true, true, refazTudo)
	ana, bia, fora := &navegador{t: t, s: s}, &navegador{t: t, s: s}, &navegador{t: t, s: s}
	seg := ana.certo("POST", "/api/convite/ver", mp{"Convite": link})["Segredo"].(string)
	res := ana.certo("POST", "/api/convite/usar", mp{"Convite": link, "Senha": sen, "Codigo": ag(seg, 0)})["Novas"].([]any)
	if len(res) != 10 {
		t.Fatal(res)
	}
	r0 := res[0].(string)
	var claro int
	s.b.r.QueryRow("SELECT count(*) FROM reservas WHERE hash = ? OR hash LIKE ?", r0, "%"+limpaReserva(r0)+"%").Scan(&claro)
	if claro != 0 {
		t.Fatal("código de reserva guardado às claras")
	}
	// Código de reserva: só com a senha, uma vez, só de quem é
	fora.errado(401, "POST", "/api/entrar", mp{"Usuario": "ana", "Senha": "errada", "Codigo": r0})
	fora.certo("POST", "/api/entrar", mp{"Usuario": "ana", "Senha": sen, "Codigo": strings.ToUpper(r0)})
	fora.errado(401, "POST", "/api/entrar", mp{"Usuario": "ana", "Senha": sen, "Codigo": r0})
	if n := fora.certo("GET", "/api/eu", nil)["Reservas"]; n != 9.0 {
		t.Fatal(n)
	}
	// Celular perdido: troca com código de reserva; o antigo vale até o novo ser confirmado, e as outras sessões caem
	fora.errado(403, "POST", "/api/eu/celular", mp{"Atual": "errada", "Codigo": res[1]})
	novo := fora.certo("POST", "/api/eu/celular", mp{"Atual": sen, "Codigo": res[1]})["Segredo"].(string)
	fora.errado(400, "POST", "/api/eu/celular/novo", mp{"Codigo": ag(seg, 0)})
	livre()
	fora.certo("POST", "/api/eu/celular/novo", mp{"Codigo": ag(novo, 0)})
	ana.errado(401, "GET", "/api/eu", nil)
	fora.certo("GET", "/api/eu", nil)
	livre()
	ana.errado(401, "POST", "/api/entrar", mp{"Usuario": "ana", "Senha": sen, "Codigo": ag(seg, 0)})
	ana.errado(401, "POST", "/api/entrar", mp{"Usuario": "ana", "Senha": sen, "Codigo": res[2]})
	ana.certo("POST", "/api/entrar", mp{"Usuario": "ana", "Senha": sen, "Codigo": ag(novo, 0)})
	// Senha: pede a atual e o celular
	livre()
	ana.errado(403, "POST", "/api/eu/senha", mp{"Atual": sen, "Nova": sen2, "Codigo": "000000"})
	ana.errado(400, "POST", "/api/eu/senha", mp{"Atual": sen, "Nova": "curta", "Codigo": ag(novo, 0)})
	ana.certo("POST", "/api/eu/senha", mp{"Atual": sen, "Nova": sen2, "Codigo": ag(novo, 0)})
	fora.errado(401, "GET", "/api/eu", nil)

	// Equipe
	c := ana.certo("POST", "/api/equipe", mp{"Nome": "bia"})
	if b := c["Base"].(string); strings.Contains(b, "localhost") || !strings.HasSuffix(b, ":9444") {
		t.Fatal("link que só abre no servidor", b)
	}
	sb := bia.certo("POST", "/api/convite/ver", mp{"Convite": c["Convite"]})["Segredo"].(string)
	livre()
	bia.certo("POST", "/api/convite/usar", mp{"Convite": c["Convite"], "Senha": sen, "Codigo": ag(sb, 0)})
	var id int64
	s.b.r.QueryRow("SELECT id FROM usuarios WHERE nome = 'bia'").Scan(&id)
	rota := fmt.Sprintf("/api/equipe/%d/", id)
	bia.errado(403, "POST", rota+"papel", mp{"Admin": true})
	// Só o celular: a senha de sempre continua sendo pedida
	c = ana.certo("POST", rota+"convite", mp{"Refaz": refazCelular})
	bia.errado(401, "GET", "/api/eu", nil)
	livre()
	bia.errado(401, "POST", "/api/entrar", mp{"Usuario": "bia", "Senha": sen, "Codigo": ag(sb, 0)})
	sb = bia.certo("POST", "/api/convite/ver", mp{"Convite": c["Convite"]})["Segredo"].(string)
	bia.errado(400, "POST", "/api/convite/usar", mp{"Convite": c["Convite"], "Senha": sen2, "Codigo": ag(sb, 0)})
	bia.certo("POST", "/api/convite/usar", mp{"Convite": c["Convite"], "Senha": sen, "Codigo": ag(sb, 0)})
	// Só a senha: o celular de sempre continua sendo pedido, e a chave dele não aparece
	livre()
	c = ana.certo("POST", rota+"convite", mp{"Refaz": refazSenha})
	if v := bia.certo("POST", "/api/convite/ver", mp{"Convite": c["Convite"]}); v["Segredo"] != nil {
		t.Fatal("mostrou a chave do celular")
	}
	bia.errado(400, "POST", "/api/convite/usar", mp{"Convite": c["Convite"], "Senha": sen2, "Codigo": "000000"})
	bia.certo("POST", "/api/convite/usar", mp{"Convite": c["Convite"], "Senha": sen2, "Codigo": ag(sb, 0)})
	if n := bia.certo("GET", "/api/eu", nil)["Reservas"]; n != 10.0 {
		t.Fatal("perdeu as reservas", n)
	}
	bia.errado(404, "POST", "/api/convite/ver", mp{"Convite": c["Convite"]})
	// Papel; ninguém muda o próprio
	ana.certo("POST", rota+"papel", mp{"Admin": true})
	var eu int64
	s.b.r.QueryRow("SELECT id FROM usuarios WHERE nome = 'ana'").Scan(&eu)
	ana.errado(400, "POST", fmt.Sprintf("/api/equipe/%d/papel", eu), mp{"Admin": false})
	ana.certo("GET", "/api/equipe", nil)
	ana.certo("DELETE", fmt.Sprintf("/api/equipe/%d", id), mp{})
	if s.quantasReservas(id) != 0 {
		t.Fatal("sobraram reservas de quem saiu")
	}
}

// No servidor: escolha por número, sem comando.
func TestRecuperar(t *testing.T) {
	s := novoTeste(t)
	n := &navegador{t: t, s: s}
	link, _ := criarConvite(s.b, "ana", true, true, refazTudo)
	seg := n.certo("POST", "/api/convite/ver", mp{"Convite": link})["Segredo"].(string)
	cod := func() string { return codigoCelular(seg, time.Now().Unix()/30) }
	n.certo("POST", "/api/convite/usar", mp{"Convite": link, "Senha": "senha-bem-comprida", "Codigo": cod()})
	faz := func(t string) (string, string, error) {
		var o bytes.Buffer
		l, err := escolherAcesso(s.pasta, strings.NewReader(t), &o)
		_, c, _ := strings.Cut(l, "#convite=")
		return c, o.String(), err
	}
	if _, _, err := faz("1\n9\n"); err == nil {
		t.Fatal("aceitou escolha que não existe")
	}
	if _, _, err := faz(""); err == nil {
		t.Fatal("sem escolha")
	}
	n.certo("GET", "/api/eu", nil)
	c, tela, err := faz("x\n7\n1\n1\n")
	if err != nil || !strings.Contains(tela, "1. ana (administrador") {
		t.Fatal(err, tela)
	}
	v := n.certo("POST", "/api/convite/ver", mp{"Convite": c})
	seg = v["Segredo"].(string)
	n.certo("POST", "/api/convite/usar", mp{"Convite": c, "Senha": "senha-nova-comprida", "Codigo": cod()})
	if c, _, err = faz("2\nruth\n"); err != nil {
		t.Fatal(err)
	}
	if u := n.certo("POST", "/api/convite/ver", mp{"Convite": c})["Usuario"]; u != "ruth" {
		t.Fatal(u)
	}
	if err := convidar(s.pasta, "anna", false); err == nil || !strings.Contains(err.Error(), "ana, ruth") {
		t.Fatal(err)
	}
}
