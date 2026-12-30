package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/net/netutil"
)

// Certificado próprio, conferido pela impressão digital (pin) em cada máquina. RSA porque o Server 2012 dos clientes não aceita os outros com folga.
func certificado(pasta, endereco string) (tls.Certificate, string, error) {
	fc, fk := filepath.Join(pasta, "certificado.pem"), filepath.Join(pasta, "chave.pem")
	if _, err := os.Stat(fc); os.IsNotExist(err) {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		sn, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		t := x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "Mais Detect SOC"}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
			DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}}
		if h, _ := os.Hostname(); h != "" {
			t.DNSNames = append(t.DNSNames, h)
		}
		if ip := net.ParseIP(endereco); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else if endereco != "" {
			t.DNSNames = append(t.DNSNames, endereco)
		}
		if as, err := net.InterfaceAddrs(); err == nil {
			for _, a := range as {
				if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
					t.IPAddresses = append(t.IPAddresses, n.IP)
				}
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, &t, &t, &k.PublicKey, k)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		if err := os.WriteFile(fk, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
		if err := os.WriteFile(fc, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
	}
	c, err := tls.LoadX509KeyPair(fc, fk)
	if err != nil {
		return c, "", err
	}
	h := sha256.Sum256(c.Certificate[0])
	return c, strings.ToUpper(hex.EncodeToString(h[:])), nil
}

func rodar(pasta string, parar <-chan struct{}) error {
	if err := os.MkdirAll(pasta, 0o700); err != nil {
		return err
	}
	cfg, err := lerConfig(pasta)
	if err != nil {
		return fmt.Errorf("config.json: %w", err)
	}
	// O teto do Go cobre só a memória dele; metade fica de folga para o resto.
	debug.SetMemoryLimit(int64(cfg.TetoMemoriaMB) << 20 / 2)
	debug.SetGCPercent(50)
	if runtime.NumCPU() > 2 {
		runtime.GOMAXPROCS(2)
	}
	cert, pin, err := certificado(pasta, cfg.EnderecoPublico)
	if err != nil {
		return fmt.Errorf("certificado: %w", err)
	}
	s, err := novoSOC(pasta, cfg)
	if err != nil {
		return err
	}
	s.pin = pin
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	mudo := log.New(io.Discard, "", 0) // robôs batendo na porta não enchem o log
	mk := func(h http.Handler, t *tls.Config) *http.Server {
		return &http.Server{Handler: h, TLSConfig: t, ErrorLog: mudo, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
	}
	tm := tc.Clone()
	tm.NextProtos = []string{"http/1.1"}
	srvs := []struct {
		s     *http.Server
		porta int
		max   int
	}{{mk(s.rotasMaquinas(), tm), cfg.PortaMaquinas, 3000}, {mk(s.rotasPainel(), tc), cfg.PortaPainel, 200}}
	falha := make(chan error, 2)
	var abertos []*http.Server
	for _, x := range srvs {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", x.porta))
		if err != nil {
			for _, a := range abertos {
				a.Close()
			}
			s.parar()
			return fmt.Errorf("a porta %d já está em uso por outro programa: %w", x.porta, err)
		}
		abertos = append(abertos, x.s)
		go func() { falha <- x.s.ServeTLS(netutil.LimitListener(l, x.max), "", "") }()
	}
	log.Printf("Mais Detect SOC %s ligado: máquinas na porta %d, painel na porta %d", Versao, cfg.PortaMaquinas, cfg.PortaPainel)
	var ret error
	select {
	case <-parar:
	case ret = <-falha:
	}
	s.dispensarEspera()
	ctx, c := context.WithTimeout(context.Background(), 8*time.Second)
	defer c()
	for _, a := range abertos {
		if a.Shutdown(ctx) != nil {
			a.Close()
		}
	}
	s.parar()
	log.Print("Mais Detect SOC desligado")
	return ret
}

// Log do serviço, com teto de 2 MB e uma cópia.
type arqLog struct {
	arq string
	f   *os.File
	n   int64
}

func (a *arqLog) Write(b []byte) (int, error) {
	if a.f == nil || a.n > 2<<20 {
		if a.f != nil {
			a.f.Close()
			os.Rename(a.arq, a.arq+".1")
		}
		f, err := os.OpenFile(a.arq, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return len(b), nil
		}
		a.f, a.n = f, 0
		if i, err := f.Stat(); err == nil {
			a.n = i.Size()
		}
	}
	a.n += int64(len(b))
	return a.f.Write(b)
}
