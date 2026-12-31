package main

import (
	"log"
	"net/http"
	"strconv"
	"time"
)

// Telas que olham muitas máquinas de uma vez: a mesma ordem para várias, IPs bloqueados, regras e relatório do cliente.

// Só o que faz sentido repetir em várias máquinas. Isolar ou reiniciar em massa fica de fora de propósito.
var emVarias = map[string]bool{"bloquearip": true, "desbloquearip": true, "regra": true}

func (s *SOC) apiVarias(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct {
		Tipo, Motivo, Codigo string
		Par                  params
		Maquinas             []int64
		Cliente              int64 // 0 com Maquinas vazia = todas
	}
	if !lerCorpo(w, r, 256<<10, &p) {
		return
	}
	if !emVarias[p.Tipo] {
		erro(w, 400, "Esta ação é pedida em uma máquina por vez.")
		return
	}
	t := acoes[p.Tipo]
	alvo, err := t.confere(&p.Par)
	if err != nil {
		erro(w, 400, err.Error())
		return
	}
	motivo := curto(p.Motivo, 300)
	if len([]rune(motivo)) < 3 {
		erro(w, 400, "Escreva o motivo.")
		return
	}
	quer := map[int64]bool{}
	for _, id := range p.Maquinas {
		quer[id] = true
	}
	var vao []int64
	fora := 0
	s.mu.RLock()
	for id, m := range s.maqs {
		if (len(quer) > 0 && !quer[id]) || (p.Cliente > 0 && m.Cliente != p.Cliente) {
			continue
		}
		if aoVivo(m) && m.Acoes == acoesSim {
			vao = append(vao, id)
		} else {
			fora++
		}
	}
	onde := "todos os clientes"
	if p.Cliente > 0 {
		onde = s.clientes[p.Cliente]
	}
	s.mu.RUnlock()
	if len(vao) == 0 {
		erro(w, 409, "Nenhuma dessas máquinas está conectada e aceitando ações do SOC.")
		return
	}
	if sempre := pedeSempre(p.Tipo, &p.Par); sempre || !u.confirmado() {
		if av := s.confirmarCelular(u, ipDe(r), p.Codigo); av != "" {
			erro(w, 403, av)
			return
		}
		if sempre {
			u.conf.Store(0)
		}
	}
	lote, feitas := int64(0), 0
	for _, id := range vao {
		o, err := s.novaOrdemLote(id, p.Tipo, alvo, p.Par, motivo, u.nome, &lote)
		if err != nil {
			fora++
			continue
		}
		lote, feitas = o.Lote, feitas+1
	}
	if feitas == 0 {
		erro(w, 503, "Não consegui gravar o pedido.")
		return
	}
	s.auditar(u.nome, ipDe(r), t.titulo+": "+alvo+", em "+strconv.Itoa(feitas)+" máquinas ("+onde+"). Motivo: "+motivo)
	responde(w, 200, map[string]any{"Lote": lote, "Pedidas": feitas, "Fora": fora})
}

// ---- IPs bloqueados

func (s *SOC) apiIps(w http.ResponseWriter, r *http.Request, u *sessao) {
	dias, _ := strconv.Atoi(r.URL.Query().Get("dias"))
	dias = min(max(dias, 1), 30)
	type ip struct {
		Ip, Motivo      string
		Maquinas, Vezes int
		Ultimo          int64
		UmaMaquina      int64
		Nome, Cliente   string
	}
	l := []ip{}
	rs, err := s.b.r.Query(`SELECT origem, count(DISTINCT maquina), count(*), max(quando), msg, maquina FROM eventos
		WHERE quando > ? AND acao LIKE 'Bloque%' AND origem <> '' GROUP BY origem ORDER BY max(quando) DESC LIMIT 1000`, time.Now().AddDate(0, 0, -dias).UnixMilli())
	if err != nil {
		log.Printf("ips: %v", err)
		erro(w, 503, "Banco ocupado.")
		return
	}
	for rs.Next() {
		var x ip
		rs.Scan(&x.Ip, &x.Maquinas, &x.Vezes, &x.Ultimo, &x.Motivo, &x.UmaMaquina)
		if ipValido(x.Ip) {
			l = append(l, x)
		}
	}
	rs.Close()
	s.mu.RLock()
	for i := range l {
		if m := s.maqs[l[i].UmaMaquina]; m != nil {
			l[i].Nome, l[i].Cliente = m.Nome, s.clientes[m.Cliente]
		}
	}
	s.mu.RUnlock()
	ped, _ := s.lerOrdens("tipo IN ('bloquearip','desbloquearip') AND (lote = 0 OR lote = id)", nil, 100)
	pt := s.paraTela(ped)
	s.contarLotes(pt)
	responde(w, 200, map[string]any{"Automaticos": l, "Pedidos": pt, "Dias": dias})
}

func ipValido(t string) bool { _, err := ipOrdem(t); return err == nil }

// ---- regras

func (s *SOC) apiRegras(w http.ResponseWriter, r *http.Request, u *sessao) {
	cli, _ := strconv.ParseInt(r.URL.Query().Get("cliente"), 10, 64)
	type maq struct {
		Id            int64
		Nome, Cliente string
		Regras        string
		Pode          bool
	}
	ms := []maq{}
	s.mu.RLock()
	for _, m := range s.maqs {
		if cli > 0 && m.Cliente != cli {
			continue
		}
		ms = append(ms, maq{m.ID, m.Nome, s.clientes[m.Cliente], m.Pulso.Regras, aoVivo(m) && m.Acoes == acoesSim})
	}
	s.mu.RUnlock()
	vez := map[int]int{}
	q, a := "SELECT regra, count(*) FROM eventos WHERE quando > ? AND regra > 0 AND tipo <> 'Configuração'", []any{time.Now().AddDate(0, 0, -7).UnixMilli()}
	if cli > 0 {
		q, a = q+" AND maquina IN (SELECT id FROM maquinas WHERE cliente = ?)", append(a, cli)
	}
	if rs, err := s.b.r.Query(q+" GROUP BY regra", a...); err == nil {
		for rs.Next() {
			var n, c int
			rs.Scan(&n, &c)
			vez[n] = c
		}
		rs.Close()
	}
	responde(w, 200, map[string]any{"Maquinas": ms, "Vezes": vez})
}

// ---- relatório de um cliente

func (s *SOC) apiRelatorio(w http.ResponseWriter, r *http.Request, u *sessao) {
	q := r.URL.Query()
	cli, _ := strconv.ParseInt(q.Get("cliente"), 10, 64)
	de, e1 := time.ParseInLocation("2006-01-02", q.Get("de"), time.Local)
	ate, e2 := time.ParseInLocation("2006-01-02", q.Get("ate"), time.Local)
	if e1 != nil || e2 != nil || ate.Before(de) || ate.Sub(de) > 100*24*time.Hour {
		erro(w, 400, "Escolha um período de até 100 dias.")
		return
	}
	a, b := de.UnixMilli(), ate.AddDate(0, 0, 1).UnixMilli()
	ms := []maqResp{}
	s.mu.RLock()
	nome := s.clientes[cli]
	for _, m := range s.maqs {
		if m.Cliente == cli {
			ms = append(ms, s.paraResp(m))
		}
	}
	s.mu.RUnlock()
	if nome == "" {
		erro(w, 404, "Cliente não encontrado.")
		return
	}
	type dia struct {
		Dia                          string
		Bloqueios, Alertas, Criticos int
	}
	type item struct {
		Regra int
		Tipo  string
		Vezes int
	}
	ds, ts := map[string]*dia{}, []item{}
	const doCliente = " AND maquina IN (SELECT id FROM maquinas WHERE cliente = ?)"
	_, fuso := de.Zone() // o dia é o deste servidor
	rs, err := s.b.r.Query("SELECT date(quando/1000 + ?,'unixepoch'), sum(acao LIKE 'Bloque%'), sum(grav = 2), sum(grav = 3) FROM eventos WHERE quando >= ? AND quando < ?"+doCliente+" GROUP BY 1", fuso, a, b, cli)
	if err != nil {
		log.Printf("relatório: %v", err)
		erro(w, 503, "Banco ocupado.")
		return
	}
	for rs.Next() {
		x := &dia{}
		rs.Scan(&x.Dia, &x.Bloqueios, &x.Alertas, &x.Criticos)
		ds[x.Dia] = x
	}
	rs.Close()
	todos := []*dia{}
	for d := de; !d.After(ate); d = d.AddDate(0, 0, 1) {
		k := d.Format("2006-01-02")
		if ds[k] == nil {
			ds[k] = &dia{Dia: k}
		}
		todos = append(todos, ds[k])
	}
	if rs, err := s.b.r.Query("SELECT regra, CASE WHEN regra > 0 THEN 'Regra' ELSE tipo END, count(*) FROM eventos WHERE quando >= ? AND quando < ? AND (grav >= 2 OR acao LIKE 'Bloque%') AND tipo NOT IN ('SOC','Configuração')"+doCliente+" GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 12", a, b, cli); err == nil {
		for rs.Next() {
			var x item
			rs.Scan(&x.Regra, &x.Tipo, &x.Vezes)
			ts = append(ts, x)
		}
		rs.Close()
	}
	inc, _ := s.lerIncidentes("cliente = ? AND aberto >= ? AND aberto < ?", []any{cli, a, b}, 300)
	s.nomesInc(inc)
	ord, _ := s.lerOrdens("criada >= ? AND criada < ? AND estado = 'Feita'"+doCliente, []any{a, b, cli}, 300)
	responde(w, 200, map[string]any{"Cliente": nome, "Maquinas": ms, "Dias": todos, "Tipos": ts, "Incidentes": inc, "Ordens": s.paraTela(ord), "Feito": time.Now().UnixMilli(), "GuardarDias": s.cfg.GuardarDias})
}
