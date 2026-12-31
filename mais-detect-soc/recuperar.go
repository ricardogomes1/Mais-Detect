package main

import (
	"bufio"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type alguem struct {
	nome   string
	admin  bool
	senha  bool
	entrou int64
}

func listarUsuarios(d *sql.DB) ([]alguem, error) {
	rs, err := d.Query("SELECT nome, admin, senha <> '', entrou FROM usuarios ORDER BY nome")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var l []alguem
	for rs.Next() {
		var a alguem
		if err := rs.Scan(&a.nome, &a.admin, &a.senha, &a.entrou); err != nil {
			return nil, err
		}
		l = append(l, a)
	}
	return l, rs.Err()
}

// Recupera o acesso no próprio servidor, sem comando para digitar: mostra as pessoas, a escolha é por número e o navegador abre no lugar certo.
// Quem chega aqui já é administrador do Windows deste servidor.
func recuperar(pasta string) error {
	foi, err := elevar("recuperar")
	if foi || err != nil {
		return err
	}
	link, err := escolherAcesso(pasta, os.Stdin, os.Stdout)
	if err == nil && link != "" {
		fmt.Println("\nAbrindo o navegador. Se não abrir, copie este endereço e abra neste servidor (vale 48 horas, uma vez só):")
		fmt.Println("  " + link)
		if e := ligarServico(); e != nil {
			fmt.Println("Aviso: o serviço Mais Detect SOC não está ligado.", e)
		}
		esperarPainel(link)
		abrirNavegador(link)
	}
	if err != nil {
		fmt.Println("\nNão deu certo:", err)
	}
	fmt.Print("\nAperte Enter para fechar.")
	bufio.NewReader(os.Stdin).ReadString('\n')
	return nil
}

func esperarPainel(link string) {
	h := strings.TrimPrefix(link, "https://")
	h, _, _ = strings.Cut(h, "/")
	for range 20 {
		if c, err := net.DialTimeout("tcp", h, time.Second); err == nil {
			c.Close()
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func escolherAcesso(pasta string, entrada io.Reader, saida io.Writer) (string, error) {
	cfg, err := lerConfig(pasta)
	if err != nil {
		return "", err
	}
	b, err := abrirBanco(pasta)
	if err != nil {
		return "", err
	}
	defer b.fechar()
	l, err := listarUsuarios(b.r)
	if err != nil {
		return "", err
	}
	le := bufio.NewReader(entrada)
	pergunta := func(t string) (string, error) {
		fmt.Fprint(saida, t)
		x, err := le.ReadString('\n')
		if x = strings.TrimSpace(x); x == "" && err != nil {
			return "", errors.New("nenhuma escolha")
		}
		return x, nil
	}
	fmt.Fprintln(saida, "RECUPERAR O ACESSO AO MAIS DETECT SOC")
	fmt.Fprintln(saida, "\nQuem perdeu a senha ou o celular?")
	for i, a := range l {
		papel, quando := "analista", "nunca entrou"
		if a.admin {
			papel = "administrador"
		}
		if a.entrou > 0 {
			quando = "entrou em " + time.UnixMilli(a.entrou).Format("02/01/2006 15:04")
		}
		fmt.Fprintf(saida, "  %d. %s (%s, %s)\n", i+1, a.nome, papel, quando)
	}
	fmt.Fprintf(saida, "  %d. Criar um administrador novo\n", len(l)+1)
	n := 0
	for n < 1 || n > len(l)+1 {
		x, err := pergunta("\nDigite o número e aperte Enter: ")
		if err != nil {
			return "", err
		}
		n, _ = strconv.Atoi(x)
	}
	var nome, c string
	refaz, oque := refazTudo, "senha e celular"
	if n == len(l)+1 {
		if nome, err = pergunta("Nome do usuário novo: "); err != nil {
			return "", err
		}
		if c, err = criarConvite(b, nome, true, true, refazTudo); err != nil {
			return "", err
		}
		oque = "administrador novo"
	} else {
		a := l[n-1]
		nome = a.nome
		if a.senha {
			x, err := pergunta("\nO que " + nome + " perdeu?\n  1. A senha e o celular\n  2. Só o celular\n  3. Só a senha\nDigite o número e aperte Enter: ")
			if err != nil {
				return "", err
			}
			switch x {
			case "1":
			case "2":
				refaz, oque = refazCelular, "celular"
			case "3":
				refaz, oque = refazSenha, "senha"
			default:
				return "", errors.New("escolha 1, 2 ou 3. Nada foi mudado")
			}
		}
		if c, err = criarConvite(b, nome, a.admin, false, refaz); err != nil {
			return "", err
		}
	}
	b.w.Exec("INSERT INTO auditoria(quando, usuario, ip, texto) VALUES(?,?,?,?)", time.Now().UnixMilli(), "Servidor", "", corta("Recuperação feita no próprio servidor para "+nome+": "+oque, 500))
	return fmt.Sprintf("https://localhost:%d/#convite=%s", cfg.PortaPainel, c), nil
}
