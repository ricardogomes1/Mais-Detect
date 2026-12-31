//go:build !windows

package main

import "errors"

var soWindows = errors.New("só funciona no Windows")

func servico(string) error          { return soWindows }
func instalar(string, string) error { return soWindows }
func desinstalar(string) error      { return soWindows }

func elevado() bool               { return true }
func elevar(string) (bool, error) { return false, nil }
func ligarServico() error         { return nil }
func abrirNavegador(string)       {}
