package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
)

func sha1Cert(pasta string) string {
	b, err := os.ReadFile(filepath.Join(pasta, "certificado.pem"))
	if err != nil {
		return ""
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return ""
	}
	h := sha1.Sum(p.Bytes)
	return hex.EncodeToString(h[:])
}
