package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

const Versao = "0.4.1"

type Config struct {
	PortaMaquinas   int    // recebe os dados das máquinas (aberta para a internet)
	PortaPainel     int    // telas da equipe
	EnderecoPublico string // endereço que as máquinas dos clientes usam, sem https:// nem porta
	GuardarDias     int
	TetoDiscoMB     int
	TetoMemoriaMB   int
	PastaBackup     string // vazio = pasta backup dentro dos dados
	Intervalo       int    // segundos entre sinais de vida
	PedirAceite     bool   // true = máquina nova espera alguém da equipe aceitar
}

func configPadrao() Config {
	return Config{PortaMaquinas: 9443, PortaPainel: 9444, GuardarDias: 90, TetoDiscoMB: 5120, TetoMemoriaMB: 150, Intervalo: 60}
}

func pastaPadrao() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "MaisDetectSOC")
	}
	return "./dados"
}

func faixa(v *int, min, max, padrao int) {
	if *v < min || *v > max {
		*v = padrao
	}
}

func lerConfig(pasta string) (Config, error) {
	c := configPadrao()
	b, err := os.ReadFile(filepath.Join(pasta, "config.json"))
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if len(b) > 3 && b[0] == 0xEF { // o Bloco de Notas pode gravar com BOM
		b = b[3:]
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	p := configPadrao()
	faixa(&c.PortaMaquinas, 1, 65535, p.PortaMaquinas)
	faixa(&c.PortaPainel, 1, 65535, p.PortaPainel)
	faixa(&c.GuardarDias, 1, 3650, p.GuardarDias)
	faixa(&c.TetoDiscoMB, 100, 10_000_000, p.TetoDiscoMB)
	faixa(&c.TetoMemoriaMB, 50, 100_000, p.TetoMemoriaMB)
	faixa(&c.Intervalo, 15, 600, p.Intervalo)
	return c, nil
}

func gravarConfig(pasta string, c Config) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	// Troca de uma vez: queda de energia no meio da gravação não deixa o arquivo pela metade.
	arq := filepath.Join(pasta, "config.json")
	if err := os.WriteFile(arq+".novo", b, 0o600); err != nil {
		return err
	}
	return os.Rename(arq+".novo", arq)
}
