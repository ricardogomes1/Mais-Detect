package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	nomeSvc  = "MaisDetectSOC"
	contaSvc = `NT SERVICE\` + nomeSvc // conta própria do serviço, sem poder de administrador
)

type servicoWin struct{ pasta string }

func (s *servicoWin) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	parar, fim := make(chan struct{}), make(chan error, 1)
	go func() { fim <- rodar(s.pasta, parar) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-fim:
			if err != nil {
				(&arqLog{arq: s.pasta + "/soc.log"}).Write([]byte(time.Now().Format("2006/01/02 15:04:05") + " Parou: " + err.Error() + "\n"))
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending, WaitHint: 20000}
				close(parar)
				select {
				case <-fim:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func servico(pasta string) error {
	windows.SetPriorityClass(windows.CurrentProcess(), windows.BELOW_NORMAL_PRIORITY_CLASS) // cede a vez para as outras ferramentas do servidor
	return svc.Run(nomeSvc, &servicoWin{pasta})
}

func sistema(prog string, args ...string) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	b, err := exec.Command(filepath.Join(dir, prog), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v %s", prog, err, strings.TrimSpace(string(b)))
	}
	return nil
}

func pararSvc(s *mgr.Service) error {
	s.Control(svc.Stop)
	for i := 0; i < 60; i++ {
		q, err := s.Query()
		if err != nil || q.State == svc.Stopped {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("o serviço não parou em 30 segundos")
}

func instalar(pasta, endereco string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("rode como administrador")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	destDir := filepath.Join(os.Getenv("ProgramFiles"), "MaisDetectSOC")
	dest := filepath.Join(destDir, "MaisDetectSOC.exe")
	eu, err := os.Executable()
	if err != nil {
		return err
	}
	s, err := m.OpenService(nomeSvc)
	novo := err != nil
	if !novo {
		if err := pararSvc(s); err != nil {
			s.Close()
			return err
		}
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	if !strings.EqualFold(eu, dest) {
		b, err := os.ReadFile(eu)
		if err != nil {
			return err
		}
		for i := 0; ; i++ { // o Windows pode segurar o arquivo por alguns segundos depois de o serviço parar
			if err = os.WriteFile(dest, b, 0o755); err == nil {
				break
			}
			if i > 20 {
				return err
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	if err := os.MkdirAll(pasta, 0o700); err != nil {
		return err
	}
	cfg, err := lerConfig(pasta)
	if err != nil {
		return fmt.Errorf("config.json: %w", err)
	}
	if endereco != "" { // opcional: o normal é informar na tela Sistema
		e, ok := limparEndereco(endereco)
		if !ok {
			return errors.New("informe só o IP ou o nome, sem porta")
		}
		cfg.EnderecoPublico = e
	}
	if err := gravarConfig(pasta, cfg); err != nil {
		return err
	}
	if novo {
		s, err = m.CreateService(nomeSvc, dest, mgr.Config{DisplayName: "Mais Detect SOC", Description: "Recebe os dados do Mais Detect de todos os clientes.", StartType: mgr.StartAutomatic, DelayedAutoStart: true, ServiceStartName: contaSvc}, "servico")
		if err != nil {
			return err
		}
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 10 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}, {Type: mgr.ServiceRestart, Delay: 2 * time.Minute}}, 86400)
	s.SetRecoveryActionsOnNonCrashFailures(true)
	if err := sistema("icacls.exe", pasta, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", contaSvc+":(OI)(CI)M", "/Q"); err != nil {
		return err
	}
	// O que já está dentro passa a herdar só essas permissões.
	if err := sistema("icacls.exe", filepath.Join(pasta, "*"), "/reset", "/T", "/Q"); err != nil {
		return err
	}
	// Cria o certificado antes de ligar, para este servidor confiar nele.
	if _, _, err := certificado(pasta, cfg.EnderecoPublico); err != nil {
		return err
	}
	if err := sistema("certutil.exe", "-f", "-addstore", "Root", filepath.Join(pasta, "certificado.pem")); err != nil {
		fmt.Println("Aviso: o navegador deste servidor vai mostrar um aviso de certificado.", err)
	}
	regra := func(nome string, porta int, extra ...string) {
		sistema("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name="+nome)
		a := append([]string{"advfirewall", "firewall", "add", "rule", "name=" + nome, "dir=in", "action=allow", "protocol=TCP", fmt.Sprintf("localport=%d", porta), "program=" + dest}, extra...)
		if err := sistema("netsh.exe", a...); err != nil {
			fmt.Printf("Aviso: libere a porta %d no firewall. %v\n", porta, err)
		}
	}
	regra("Mais Detect SOC - maquinas", cfg.PortaMaquinas)
	regra("Mais Detect SOC - painel", cfg.PortaPainel, "remoteip=LocalSubnet")
	if err := s.Start(); err != nil {
		return err
	}
	for i := 0; i < 20; i++ {
		time.Sleep(500 * time.Millisecond)
		if q, err := s.Query(); err == nil && q.State == svc.Stopped {
			b, _ := os.ReadFile(filepath.Join(pasta, "soc.log"))
			l := strings.Split(strings.TrimSpace(string(b)), "\n")
			return errors.New("o serviço não ficou ligado. " + l[len(l)-1])
		}
	}
	fmt.Println("Mais Detect SOC", Versao, "instalado e ligado.")
	return nil
}

// Tira o serviço. Os dados ficam na pasta, para uma reinstalação.
func desinstalar(pasta string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("rode como administrador")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(nomeSvc)
	if err != nil {
		return errors.New("o Mais Detect SOC não está instalado")
	}
	defer s.Close()
	if err := pararSvc(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return err
	}
	for _, n := range []string{"maquinas", "painel"} {
		sistema("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=Mais Detect SOC - "+n)
	}
	// Só o nosso certificado, pela impressão digital SHA-1 que o certutil aceita.
	if h := sha1Cert(pasta); h != "" {
		sistema("certutil.exe", "-delstore", "Root", h)
	}
	fmt.Println("Mais Detect SOC removido. Os dados continuam em", pasta)
	return nil
}

func elevado() bool { return windows.GetCurrentProcessToken().IsElevated() }

func abre(verbo, arq, args string) error {
	v, _ := windows.UTF16PtrFromString(verbo)
	a, err := windows.UTF16PtrFromString(arq)
	if err != nil {
		return err
	}
	var p *uint16
	if args != "" {
		if p, err = windows.UTF16PtrFromString(args); err != nil {
			return err
		}
	}
	return windows.ShellExecute(0, v, a, p, nil, windows.SW_NORMAL)
}

// Sem permissão de administrador, abre de novo pedindo. true = a outra janela cuida do resto.
func elevar(cmd string) (bool, error) {
	if elevado() {
		return false, nil
	}
	eu, err := os.Executable()
	if err != nil {
		return false, err
	}
	if err := abre("runas", eu, cmd); err != nil {
		return false, errors.New("precisa da permissão de administrador do Windows")
	}
	return true, nil
}

func abrirNavegador(link string) { abre("open", link, "") }

func ligarServico() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(nomeSvc)
	if err != nil {
		return err
	}
	defer s.Close()
	if q, err := s.Query(); err != nil || q.State != svc.Stopped {
		return err
	}
	return s.Start()
}
