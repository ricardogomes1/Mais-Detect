package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
)

func sair(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "Erro:", err)
		os.Exit(1)
	}
}

// Comandos: instalar, desinstalar, convite <usuario>, rodar, versao. Sem comando, aberto pelo Windows, é o serviço.
func main() {
	pasta := os.Getenv("MAISDETECT_SOC_DADOS")
	if pasta == "" {
		pasta = pastaPadrao()
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "versao":
		fmt.Println(Versao)
	case "rodar":
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt)
		p := make(chan struct{})
		go func() { <-ch; close(p) }()
		sair(rodar(pasta, p))
	case "convite":
		nome := "admin"
		if len(os.Args) > 2 {
			nome = os.Args[2]
		}
		sair(convidar(pasta, nome))
	case "primeiro": // usado pelo instalador: 0 quando ainda ninguém criou a senha
		b, err := abrirBanco(pasta)
		sair(err)
		n := 0
		b.r.QueryRow("SELECT count(*) FROM usuarios WHERE senha <> ''").Scan(&n)
		b.fechar()
		if n > 0 {
			os.Exit(2)
		}
	case "servico":
		log.SetOutput(&arqLog{arq: pasta + "/soc.log"})
		sair(servico(pasta))
	case "instalar":
		end := ""
		if len(os.Args) > 2 {
			end = os.Args[2]
		}
		sair(instalar(pasta, end))
	case "desinstalar":
		sair(desinstalar(pasta))
	default:
		fmt.Println("Mais Detect SOC", Versao)
		fmt.Println("Use Instalar-SOC.cmd para instalar. Comandos: rodar, convite <usuario>, versao, instalar <endereco>, desinstalar.")
	}
}

// Link de acesso para um administrador novo, ou para quem perdeu a senha ou o celular. Só roda no próprio servidor, como administrador.
func convidar(pasta, nome string) error {
	cfg, err := lerConfig(pasta)
	if err != nil {
		return err
	}
	b, err := abrirBanco(pasta)
	if err != nil {
		return err
	}
	defer b.fechar()
	c, err := criarConvite(b, nome, true, false)
	if err != nil {
		if c, err = criarConvite(b, nome, true, true); err != nil {
			return err
		}
	}
	fmt.Printf("https://localhost:%d/#convite=%s\n", cfg.PortaPainel, c)
	return nil
}
