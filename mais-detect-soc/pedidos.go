package main

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Máquina que só conhece o endereço do SOC entra sozinha, no cliente com o nome dado na instalação dela.
// Com PedirAceite, espera alguém da equipe. A espera fica só na memória: a máquina repete o pedido a cada meio minuto, então nada se perde se o SOC reiniciar.
type pedidoMaq struct {
	Id, Guid, Nome, Versao, Sugestao, Ip, Codigo string
	Desde, Visto                                 int64
	hash                                         string
}

const (
	maxPedidos   = 1000
	maxPedidosIP = 200
	maxMaquinas  = 3000 // a porta fica na internet: isto limita o estrago de quem inventar máquinas
	novasRedeDia = 300  // por dia, do mesmo endereço, entram sozinhas; as outras esperam a equipe aceitar
	novasDia     = 600  // por dia, de qualquer lugar
	diasNova     = 7    // por esse tempo a máquina que entrou sozinha é a primeira a perder espaço se o disco encher
	semCliente   = "Sem cliente"
)

var reChave = regexp.MustCompile(`^mdm_[0-9a-f]{64}$`)

// O mesmo código aparece na máquina. Se alguém estiver no meio do caminho com outro certificado, os dois saem diferentes.
func codigoConferir(pin, chave string) string {
	h := sha256.Sum256([]byte(pin + "|" + chave))
	c := base32.StdEncoding.EncodeToString(h[:])[:8]
	return c[:4] + "-" + c[4:]
}

func (s *SOC) pedirEntrada(w http.ResponseWriter, r *http.Request) {
	chave, ip := portador(r), ipDe(r)
	var p struct{ Guid, Maquina, Versao, Cliente string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	p.Guid, p.Maquina, p.Versao, p.Cliente = corta(strings.ToLower(p.Guid), 64), corta(p.Maquina, 64), corta(p.Versao, 20), corta(strings.TrimSpace(p.Cliente), 80)
	if !reChave.MatchString(chave) || len(p.Guid) < 16 || p.Maquina == "" {
		erro(w, 400, "Falta a identificação da máquina.")
		return
	}
	h, agora := hashTxt(chave), time.Now().UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.chaves[h]; ok {
		if m := s.maqs[id]; m != nil {
			responde(w, 200, map[string]any{"Estado": "aceita", "Cliente": s.clientes[m.Cliente]})
			return
		}
	}
	if s.recusados[h] > 0 {
		erro(w, 403, "Pedido recusado pela equipe do SOC.")
		return
	}
	codigo := codigoConferir(s.pin, chave)
	if !s.cfg.PedirAceite && s.cabeSozinha(p.Guid, ip, agora) {
		s.entrarSozinha(w, p.Guid, p.Maquina, p.Versao, p.Cliente, ip, h, codigo, agora)
		return
	}
	q := s.pedidos[h]
	if q == nil {
		doIp := 0
		for k, v := range s.pedidos {
			if v.Ip == ip {
				if v.Guid == p.Guid { // ligou de novo: vale o último pedido
					delete(s.pedidos, k)
					continue
				}
				doIp++
			}
		}
		if len(s.pedidos) >= maxPedidos || doIp >= maxPedidosIP {
			erro(w, 429, "Pedidos demais esperando.")
			return
		}
		q = &pedidoMaq{Id: h[:16], hash: h, Desde: agora, Codigo: codigo}
		s.pedidos[h] = q
	}
	q.Guid, q.Nome, q.Versao, q.Sugestao, q.Ip, q.Visto = p.Guid, p.Maquina, p.Versao, p.Cliente, ip, agora
	responde(w, 200, map[string]any{"Estado": "aguardando"})
}

func (m *Maquina) estreante(agora int64) bool {
	return m.sozinha != "" && agora-m.criada < diasNova*86400_000
}

func (s *SOC) estreantes() []int64 {
	var l []int64
	agora := time.Now().UnixMilli()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for id, m := range s.maqs {
		if m.estreante(agora) {
			l = append(l, id)
		}
	}
	return l
}

// Quem passa da cota do dia não é recusado: fica na lista para a equipe aceitar. Chamar com s.mu travado.
func (s *SOC) cabeSozinha(guid, ip string, agora int64) bool {
	rede, daRede, todas := redeDe(ip), 0, 0
	for _, m := range s.maqs {
		if m.Guid == guid {
			return true
		}
		if m.sozinha != "" && agora-m.criada < 86400_000 {
			todas++
			if m.sozinha == rede {
				daRede++
			}
		}
	}
	if len(s.maqs) < maxMaquinas && todas < novasDia && daRede < novasRedeDia {
		return true
	}
	if hoje := time.Now().Format("2006-01-02"); s.avisoCota != hoje {
		s.avisoCota = hoje
		s.auditar("SOC", ip, "Máquinas novas demais em um dia: as próximas esperam a equipe aceitar")
	}
	return false
}

// Chamar com s.mu travado.
func (s *SOC) entrarSozinha(w http.ResponseWriter, guid, nome, versao, sugestao, ip, h, codigo string, agora int64) {
	var cliente int64
	for _, m := range s.maqs {
		if m.Guid == guid { // já conhecida: continua no cliente em que está, mesmo que a equipe a tenha mudado
			cliente = m.Cliente
			break
		}
	}
	novo, nova := "", cliente == 0
	if cliente == 0 {
		sugestao = strings.Join(strings.Fields(sugestao), " ")
		if sugestao == "" {
			sugestao = semCliente
		}
		for id, n := range s.clientes {
			if strings.EqualFold(n, sugestao) {
				cliente = id
				break
			}
		}
		if cliente == 0 {
			res, err := s.b.w.Exec("INSERT INTO clientes(nome, criado) VALUES(?,?)", sugestao, agora)
			if err != nil {
				log.Printf("cliente novo: %v", err)
				erro(w, 503, "Não consegui gravar.")
				return
			}
			cliente, _ = res.LastInsertId()
			s.clientes[cliente] = sugestao
			novo = " (cliente novo)"
		}
	}
	if err := s.registrarMaquina(cliente, guid, nome, versao, ip, h, agora); err != nil {
		log.Printf("entrada de máquina: %v", err)
		erro(w, 503, "Não consegui gravar.")
		return
	}
	rede := ""
	if nova {
		rede = redeDe(ip)
	}
	s.marcarEntrada(h, rede, codigo)
	s.auditar("SOC", ip, corta("Entrou sozinha: "+nome+", no cliente "+s.clientes[cliente]+novo, 300))
	responde(w, 200, map[string]any{"Estado": "aceita", "Cliente": s.clientes[cliente]})
}

// Guarda como a máquina entrou. Chamar com s.mu travado, depois de registrarMaquina.
func (s *SOC) marcarEntrada(h, rede, codigo string) {
	if m := s.maqs[s.chaves[h]]; m != nil {
		if rede != "" {
			m.sozinha = rede
		}
		m.codigo = codigo
		if _, err := s.b.w.Exec("UPDATE maquinas SET sozinha = ?, codigo = ? WHERE id = ?", m.sozinha, codigo, m.ID); err != nil {
			log.Printf("entrada de máquina: %v", err)
		}
	}
}

// Leva a máquina para outro cliente, com o histórico dela.
func (s *SOC) apiMudarCliente(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct{ Cliente int64 }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	s.mu.Lock()
	m, nome := s.maqs[idRota(r)], s.clientes[p.Cliente]
	if m == nil || nome == "" {
		s.mu.Unlock()
		erro(w, 404, "Máquina ou cliente não encontrado.")
		return
	}
	_, err := s.b.w.Exec("UPDATE maquinas SET cliente = ? WHERE id = ?", p.Cliente, m.ID)
	maq, id := m.Nome, m.ID
	if err == nil {
		m.Cliente = p.Cliente
	}
	s.mu.Unlock()
	if err != nil {
		erro(w, 409, "Não consegui mudar. Confira se essa máquina já não está nesse cliente.")
		return
	}
	s.mudarCasos(id, p.Cliente)
	s.auditar(u.nome, ipDe(r), "Mudou a máquina "+maq+" para o cliente "+nome)
	responde(w, 200, map[string]any{"Ok": true})
}

func (s *SOC) apiAceite(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct{ Pedir bool }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	if err := s.mudarConfig(func(c *Config) { c.PedirAceite = p.Pedir }); err != nil {
		erro(w, 503, "Não consegui gravar.")
		return
	}
	t := "Máquina nova volta a entrar sozinha no SOC"
	if p.Pedir {
		t = "Máquina nova passa a esperar a equipe aceitar"
	}
	s.auditar(u.nome, ipDe(r), t)
	responde(w, 200, map[string]any{"Ok": true})
}

// Relê o arquivo antes: o que foi mudado à mão nele continua.
func (s *SOC) mudarConfig(f func(*Config)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := lerConfig(s.pasta)
	if err != nil {
		log.Printf("config.json: %v", err)
		return err
	}
	f(&c)
	if err = gravarConfig(s.pasta, c); err != nil {
		log.Printf("config.json: %v", err)
		return err
	}
	f(&s.cfg)
	return nil
}

// Pedido de máquina que parou de chamar some em 1 hora; a recusa vale por 24 horas.
func (s *SOC) limparPedidos() {
	agora := time.Now().UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, q := range s.pedidos {
		if agora-q.Visto > 3600_000 {
			delete(s.pedidos, k)
		}
	}
	for k, t := range s.recusados {
		if agora-t > 24*3600_000 {
			delete(s.recusados, k)
		}
	}
}

func (s *SOC) apiPedidos(w http.ResponseWriter, r *http.Request, u *sessao) {
	l := []pedidoMaq{}
	s.mu.RLock()
	for _, q := range s.pedidos {
		l = append(l, *q)
	}
	s.mu.RUnlock()
	sort.Slice(l, func(i, j int) bool { return l[i].Desde > l[j].Desde || l[i].Desde == l[j].Desde && l[i].Id < l[j].Id })
	responde(w, 200, l)
}

func (s *SOC) apiAceitar(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct {
		Ids     []string
		Cliente int64
	}
	if !lerCorpo(w, r, 65536, &p) {
		return
	}
	quer := map[string]bool{}
	for _, i := range p.Ids {
		quer[i] = true
	}
	agora := time.Now().UnixMilli()
	var nomes []string
	s.mu.Lock()
	cliente, tem := s.clientes[p.Cliente]
	falhou := false
	if tem {
		for k, q := range s.pedidos {
			if !quer[q.Id] {
				continue
			}
			if err := s.registrarMaquina(p.Cliente, q.Guid, q.Nome, q.Versao, q.Ip, q.hash, agora); err != nil {
				log.Printf("aceitar máquina: %v", err)
				falhou = true
				continue
			}
			s.marcarEntrada(k, "", q.Codigo)
			delete(s.pedidos, k)
			nomes = append(nomes, q.Nome)
		}
	}
	s.mu.Unlock()
	switch {
	case !tem:
		erro(w, 400, "Escolha o cliente.")
	case falhou:
		erro(w, 503, "Não consegui gravar todas. Tente de novo.")
	case len(nomes) == 0:
		erro(w, 404, "Esse pedido não está mais na lista. A máquina pede de novo sozinha em até 1 minuto.")
	default:
		sort.Strings(nomes)
		s.auditar(u.nome, ipDe(r), corta(fmt.Sprintf("Aceitou no cliente %s: %s", cliente, strings.Join(nomes, ", ")), 900))
		responde(w, 200, map[string]any{"Ok": true, "Quantas": len(nomes)})
	}
}

func (s *SOC) apiRecusar(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct{ Ids []string }
	if !lerCorpo(w, r, 65536, &p) {
		return
	}
	quer := map[string]bool{}
	for _, i := range p.Ids {
		quer[i] = true
	}
	var nomes []string
	s.mu.Lock()
	for k, q := range s.pedidos {
		if quer[q.Id] {
			delete(s.pedidos, k)
			s.recusados[k] = time.Now().UnixMilli()
			nomes = append(nomes, q.Nome+" ("+q.Ip+")")
		}
	}
	s.mu.Unlock()
	if len(nomes) > 0 {
		sort.Strings(nomes)
		s.auditar(u.nome, ipDe(r), corta("Recusou a entrada de "+strings.Join(nomes, ", "), 900))
	}
	responde(w, 200, map[string]any{"Ok": true})
}

var reEndereco = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$`)

// Aceita colado do navegador, com https:// ou barra no fim. A porta fica no config.json.
func limparEndereco(e string) (string, bool) {
	e = strings.TrimSpace(e)
	e = strings.TrimPrefix(strings.TrimPrefix(e, "https://"), "http://")
	e = strings.TrimSuffix(e, "/")
	return e, reEndereco.MatchString(e)
}

func (s *SOC) apiEndereco(w http.ResponseWriter, r *http.Request, u *sessao) {
	var p struct{ Endereco string }
	if !lerCorpo(w, r, 4096, &p) {
		return
	}
	e, ok := limparEndereco(p.Endereco)
	if !ok {
		erro(w, 400, "Informe só o IP ou o nome do servidor, sem porta. Exemplo: 200.10.20.30 ou soc.suaempresa.com.br.")
		return
	}
	if err := s.mudarConfig(func(c *Config) { c.EnderecoPublico = e }); err != nil {
		erro(w, 503, "Não consegui gravar o endereço.")
		return
	}
	s.auditar(u.nome, ipDe(r), "Mudou o endereço do SOC para "+e)
	responde(w, 200, map[string]any{"Ok": true, "Endereco": e})
}

func (s *SOC) endereco() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.EnderecoPublico
}

func (s *SOC) pedirAceite() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.PedirAceite
}
